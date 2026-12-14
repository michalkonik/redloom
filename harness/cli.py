"""CLI entrypoint for redloom (`harness serve`, `harness setup`, `harness doctor`, `harness diagnostics`)."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

import uvicorn

from harness.config import LLMConfig, REPO_ROOT, load_config
from harness.core.event_log import configure_console_logging, EventLogger
from harness.core.host_doctor import HostDoctor
from harness.core.onboarding import OnboardingOrchestrator
from harness.core.startup_diagnostics import StartupDiagnosticsAnalyzer, apply_config_proposal
from harness.llm.router import LlamaSwapRouter
from harness.models import Allowlist
from harness.policy.audit import AuditLogger
from harness.policy.scope_guard import ScopeGuard
from harness.server.app import HarnessRuntime, create_app


def _cmd_serve(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    if args.host:
        cfg.server.host = args.host
    if args.port:
        cfg.server.port = args.port
    # Re-validate loopback invariant explicitly
    if cfg.server.host not in ("127.0.0.1", "::1"):
        print(f"ERROR: Refusing non-loopback bind '{cfg.server.host}'.", file=sys.stderr)
        return 2

    app = create_app(cfg, config_file=Path(args.config) if args.config else None)
    rt: HarnessRuntime = app.state.runtime
    preview_report = StartupDiagnosticsAnalyzer(rt.event_logger, cfg).analyze_previous_run(emit_event=False)
    print(preview_report.format_cli_banner())
    print(f"Starting RedLoom localhost UI at http://{cfg.server.host}:{cfg.server.port} (log level: {cfg.logging.level})")
    uvicorn.run(app, host=cfg.server.host, port=cfg.server.port, log_level="debug" if cfg.logging.level == "DEBUG" else "info")
    return 0


def _cmd_doctor(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    doc = HostDoctor(tools_root=cfg.paths.resolve_tools_root())
    diag = doc.diagnose(extra_llm_endpoints=[cfg.llm.base_url], refresh=bool(getattr(args, "refresh", False)))
    if args.json:
        print(json.dumps(diag.to_dict(), indent=2))
        return 0
    print(f"=== RedLoom Host Doctor ({diag.os_name} {diag.architecture}) ===")
    print(f"RAM: {diag.ram_available_gb:.1f} / {diag.ram_total_gb:.1f} GB available | Disk free: {diag.disk_free_gb:.1f} GB")
    print(f"Docker daemon ready: {diag.docker_daemon_ready} | cybersec-kali image: {diag.kali_image_present}")
    print(f"WiFi monitor-mode capable: {diag.wifi_monitor_capable}")
    print(f"Detected local LLMs: {[e['base_url'] + ' (' + str(len(e['models'])) + ' models)' for e in diag.detected_llm_endpoints]}")
    print(f"Tools: {diag.installed_count} ready, {diag.broken_count} broken, {diag.missing_count} missing")
    broken = [t for t in diag.tools if t.get("status") == "BROKEN"]
    if broken:
        print("\nBroken tools (require repair):")
        for t in broken:
            loc = f" [{t['location']}]" if t.get("location") else ""
            err = t.get("error") or "Health probe failed"
            print(f"  - {t['name']}{loc}: {err}")
    return 0


def _cmd_setup(args: argparse.Namespace) -> int:
    cfg_path = Path(args.config) if args.config else (REPO_ROOT / "config.yaml")
    cfg = load_config(cfg_path)
    runtime_dir = HarnessRuntime._pick_writable_runtime_dir(cfg.paths.resolve_tools_root())
    ev = EventLogger(
        runtime_dir / "logs" / "events.jsonl",
        min_level=cfg.logging.level,
        console=cfg.logging.console,
        detail_max_chars=cfg.logging.debug_detail_max_chars,
    )
    if cfg.logging.console:
        configure_console_logging(cfg.logging.level)
    onb = OnboardingOrchestrator(
        config_file=cfg_path,
        state_file=runtime_dir / "setup_state.json",
        tools_root=runtime_dir,
        event_logger=ev,
    )
    diag = onb.doctor.diagnose(extra_llm_endpoints=[args.llm_url or cfg.llm.base_url])
    rec_llm = diag.recommended_config.get("llm", {})

    llm_url = args.llm_url or rec_llm.get("base_url", cfg.llm.base_url)
    primary_model = args.model or rec_llm.get("primary_model", cfg.llm.fallback_uncensored_model)
    utility_model = args.utility_model or rec_llm.get("utility_model", cfg.llm.roles.utility_compactor)

    if not args.yes and sys.stdin.isatty():
        print("=== RedLoom AI-Orchestrated First-Run Setup ===")
        entered_url = input(f"Local AI endpoint URL [{llm_url}]: ").strip()
        if entered_url:
            llm_url = entered_url
        entered_model = input(f"Primary AI model ID [{primary_model}]: ").strip()
        if entered_model:
            primary_model = entered_model
        entered_util = input(f"Utility/compactor model ID [{utility_model}]: ").strip()
        if entered_util:
            utility_model = entered_util

    setup_router = LlamaSwapRouter(
        LLMConfig(base_url=llm_url, fallback_uncensored_model=primary_model),
        event_logger=ev,
    )
    setup_router.set_role_model("orchestrator", primary_model)

    plan = asyncio.run(
        onb.build_setup_plan(
            llm_base_url=llm_url,
            primary_model=primary_model,
            utility_model=utility_model,
            router=setup_router,
        )
    )
    print(f"\n[AI Setup Plan] (ai_generated={plan.ai_generated})\n{plan.summary}\n")
    for w in plan.warnings:
        print(f"  WARN: {w}")

    for step in plan.steps:
        print(f"\n--> Step [{step.id}]: {step.title}")
        print(f"    Command: {step.command}")
        proceed = True
        if not args.yes and sys.stdin.isatty():
            ans = input("    Run this step? [Y/n/skip]: ").strip().lower()
            proceed = ans in ("", "y", "yes")
        if not proceed:
            step.status = "SKIPPED"
            continue
        res = asyncio.run(onb.execute_step(plan, step.id, router=setup_router, dry_run=args.dry_run))
        print(f"    Status: {res.status} | {res.output_tail[:200]}")
        if res.ai_recovery_advice:
            print(f"    AI Troubleshooting: {res.ai_recovery_advice}")

    if not args.dry_run:
        onb.mark_setup_complete(diag, llm_url, primary_model, utility_model)
    print("\nSetup complete! Launch the UI with: harness serve")
    return 0


def _cmd_diagnostics(args: argparse.Namespace) -> int:
    cfg_path = Path(args.config) if args.config else (REPO_ROOT / "config.yaml")
    cfg = load_config(cfg_path)
    runtime_dir = HarnessRuntime._pick_writable_runtime_dir(cfg.paths.resolve_tools_root())
    ev = EventLogger(
        runtime_dir / "logs" / "events.jsonl",
        min_level=cfg.logging.level,
        console=cfg.logging.console,
        detail_max_chars=cfg.logging.debug_detail_max_chars,
    )
    report = StartupDiagnosticsAnalyzer(ev, cfg).analyze_previous_run()
    print(report.format_cli_banner())
    if args.apply_all and report.proposals:
        for prop in report.proposals:
            backup, _ = apply_config_proposal(cfg_path, prop.config_path, prop.proposed_value, event_logger=ev)
            print(f"  Applied {prop.config_path} = {prop.proposed_value!r} (backup: {backup})")
    return 0


def _cmd_verify_scope(args: argparse.Namespace) -> int:
    raw = json.loads(Path(args.allowlist).read_text(encoding="utf-8"))
    allowlist = Allowlist.model_validate(raw)
    audit = AuditLogger(Path(args.allowlist).parent / "audit.jsonl")
    guard = ScopeGuard(allowlist, audit)
    dec = guard.check(tool=args.tool, target=args.target, args=args.tool_args)
    print(json.dumps({"allowed": dec.allowed, "reason": dec.reason, "normalized_target": dec.normalized_target}, indent=2))
    return 0 if dec.allowed else 1


def _cmd_bench(args: argparse.Namespace) -> int:
    from harness.core.benchmark import (
        DEFAULT_SCOREBOARD_PATH,
        BenchRunOptions,
        format_row,
        run_bench,
    )

    options = BenchRunOptions(
        suite=args.suite,
        dry_run=args.dry_run,
        live=not args.no_live,
        max_steps=args.max_steps,
        max_hours=args.max_hours,
        limit_targets=args.limit_targets,
    )
    scoreboard = Path(args.scoreboard) if args.scoreboard else DEFAULT_SCOREBOARD_PATH
    cfg = load_config(args.config)
    runtime_dir = HarnessRuntime._pick_writable_runtime_dir(cfg.paths.resolve_tools_root())
    ev = EventLogger(
        runtime_dir / "logs" / "events.jsonl",
        min_level=cfg.logging.level,
        console=cfg.logging.console,
        detail_max_chars=cfg.logging.debug_detail_max_chars,
    )
    if cfg.logging.console:
        configure_console_logging(cfg.logging.level)
    try:
        rows = run_bench(options, config=cfg, scoreboard_path=scoreboard, event_logger=ev)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    if not rows:
        print("No targets selected for suite " + options.suite)
        return 0
    cols = list(rows[0].keys())
    print("\t".join(cols))
    for row in rows:
        print("\t".join(row.get(c, "") for c in cols))
    failed = [r for r in rows if str(r.get("status", "")).startswith(("ERROR", "SKIPPED"))]
    return 1 if failed and not args.dry_run else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="harness", description="RedLoom local security assessment harness")
    parser.add_argument("--config", default=None, help="Path to config.yaml")
    sub = parser.add_subparsers(dest="command", required=True)

    p_serve = sub.add_parser("serve", help="Start the localhost 127.0.0.1 Chat UI and control plane")
    p_serve.add_argument("--host", default=None)
    p_serve.add_argument("--port", type=int, default=None)
    p_serve.set_defaults(func=_cmd_serve)

    p_doc = sub.add_parser("doctor", help="Diagnose host machine hardware, LLMs, and installed tools")
    p_doc.add_argument("--json", action="store_true")
    p_doc.add_argument("--refresh", action="store_true", help="Bypass cached executable health probes")
    p_doc.set_defaults(func=_cmd_doctor)

    p_setup = sub.add_parser("setup", help="Run AI-orchestrated first-run setup & tool provisioning wizard")
    p_setup.add_argument("--llm-url", default=None)
    p_setup.add_argument("--model", default=None)
    p_setup.add_argument("--utility-model", default=None)
    p_setup.add_argument("--yes", action="store_true")
    p_setup.add_argument("--dry-run", action="store_true")
    p_setup.set_defaults(func=_cmd_setup)

    p_diag = sub.add_parser("diagnostics", help="Inspect previous run critical errors & proposed config changes")
    p_diag.add_argument("--apply-all", action="store_true")
    p_diag.set_defaults(func=_cmd_diagnostics)

    p_scope = sub.add_parser("verify-scope", help="Check whether a tool + target passes scope-guard")
    p_scope.add_argument("--allowlist", required=True)
    p_scope.add_argument("--tool", required=True)
    p_scope.add_argument("--target", required=True)
    p_scope.add_argument("tool_args", nargs="*")
    p_scope.set_defaults(func=_cmd_verify_scope)

    p_bench = sub.add_parser("bench", help="Run ground-truth benchmark suites against loopback fixtures and score")
    p_bench.add_argument("--suite", choices=["quick", "full", "external", "reasoning"], default="quick")
    p_bench.add_argument("--dry-run", action="store_true", help="List planned targets without running the agent")
    p_bench.add_argument("--max-steps", type=int, default=None, help="Per-target orchestrator step cap")
    p_bench.add_argument("--max-hours", type=float, default=None, help="Per-target wall-clock cap (hours)")
    p_bench.add_argument("--no-live", action="store_true", help="Skip fixture reachability checks (planning only)")
    p_bench.add_argument("--limit-targets", type=int, default=None, help="Run only the first N targets of the suite")
    p_bench.add_argument("--scoreboard", default=None, help="Scoreboard TSV path (default benchmarks/scoreboard.tsv)")
    p_bench.set_defaults(func=_cmd_bench)

    parsed = parser.parse_args(argv)
    return int(parsed.func(parsed))


if __name__ == "__main__":
    sys.exit(main())
