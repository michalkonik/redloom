"""Built-in Shannon orchestration control tool (`python3 -m harness.tools.shannonctl`).

Shannon (github.com/KeygraphHQ/shannon, AGPL-3.0) is an external white-box AI pentester
that analyzes source code and executes live exploits inside a Docker + Temporal worker
pipeline ("No exploit, no report"). Because a full scan runs for minutes to hours while
harness tools enforce a 120 s one-shot timeout, this module provides a fast (< 5 s)
detached CLI control plane mirroring `strixctl.py`:

Subcommands (all emit the standard JSON contract: endpoints/params/assets/candidate_findings/
signals; secrets never appear in stdout or run.json):

- `start <target_url>`   Precheck (shannon CLI + repo path + ResourceGuard + Docker),
                         generate local `models.json` for `llama-swap` (`openai-completions`),
                         compose a `0600` Shannon YAML config from `--auth-config` / scope
                         flags, and spawn a detached scan (`./shannon start ... --follow`);
                         returns immediately. One concurrent run per origin.
- `status <target_url>`  Read run state, liveness-check the launcher PID, optionally query
                         `./shannon status <workspace> --json` for live Temporal progress,
                         and enforce the wall-clock cap (cleanly stopping the scan and
                         worker containers past the deadline).
- `collect <target_url>` Parse Shannon deliverables (`report.json`, `report.sarif`, and
                         `Security-Assessment-Report.md` fallback) into:
                         1. Verified exploited `candidate_findings` (`shannon_exploit_verified`)
                            with file path, line/sink, live request proof, and severity.
                         2. `signals.shannon_analysis_leads` & `signals.shannon_executive_summary`
                            preserving partial, analysis-only, or constraint-blocked leads so
                            the orchestrator can interpret and chain them into follow-up tests.
- `stop <target_url>`    Stop the Shannon scan (`./shannon stop <workspace> --yes`), terminate
                         the launcher process group, clean up worker containers for that
                         workspace, and mark the run stopped.

Env knobs:
- BH_SHANNON_BIN (default ~/.tools/src/shannon/shannon)
- BH_SHANNON_STATE_DIR (default /tmp/bh-shannon-state)
- BH_SHANNON_REQUIRE_DOCKER=0 to skip Docker prechecks (unit tests/CI)
- BH_SHANNON_SKIP_RESOURCE_GUARD=1 to skip host RAM check (unit tests/CI)
- BH_SHANNON_REWRITE_LOCALHOST=1 (default 1) to map 127.0.0.1/localhost -> host.docker.internal
- SHANNON_AI_MODEL (default llama-swap:qwen3.8-flash-next-uncensored-2)
- SHANNON_AI_BASE_URL / OPENAI_API_BASE (default http://host.docker.internal:8080/v1)
- SHANNON_AI_API_KEY / OPENAI_API_KEY (default dummy)
- SHANNON_MAX_CONCURRENCY (default 1)
- SHANNON_AGENT_TIMEOUT_HOURS (default 2)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlparse, urlunparse

DEFAULT_SHANNON_BIN = "~/.tools/src/shannon/shannon"
DEFAULT_SHANNON_PROVIDER = "llama-swap"
DEFAULT_SHANNON_MODEL = "qwen3.8-flash-next-uncensored-2"
DEFAULT_LLM_API_BASE = "http://host.docker.internal:8080/v1"
DEFAULT_LLM_API_KEY = "dummy"
DEFAULT_MAX_CONCURRENCY = "1"
DEFAULT_AGENT_TIMEOUT_HOURS = "2"
STATE_NAME = "run.json"

VALID_SEVERITIES = ("critical", "high", "medium", "low", "informational", "info")
_CURL_RE = re.compile(r"(curl\s+[^\n]+(?:\n[ \t]+[^\n]+)*)", re.IGNORECASE)
_CODE_BLOCK_RE = re.compile(r"```(?:[a-zA-Z0-9_-]*)\n(.*?)```", re.DOTALL)
_FILE_LINE_RE = re.compile(r"([a-zA-Z0-9_./-]+\.[a-zA-Z0-9]{1,8})(?::(\d+))?")
_ENDPOINT_RE = re.compile(r"((?:https?://[^\s`'\"]+)|(?:/[a-zA-Z0-9_./{}-]{2,}))")
_SARIF_LEVEL_TO_SEV = {"error": "high", "warning": "medium", "note": "low", "none": "info"}
_CATEGORY_DEFAULT_CWE = {
    "injection": "CWE-89",
    "xss": "CWE-79",
    "authentication": "CWE-287",
    "auth": "CWE-287",
    "authorization": "CWE-639",
    "authz": "CWE-639",
    "ssrf": "CWE-918",
    "miscellaneous": "CWE-200",
}


def _emit(
    endpoints: list[str],
    params: list[str],
    assets: list[dict[str, Any]],
    candidates: list[dict[str, Any]],
    signals: dict[str, Any],
) -> None:
    json.dump(
        {
            "endpoints": endpoints,
            "params": params,
            "assets": assets,
            "candidate_findings": candidates,
            "signals": signals,
        },
        sys.stdout,
        indent=2,
    )
    sys.stdout.write("\n")


def _origin(target: str) -> str:
    t = target.strip()
    if "://" not in t:
        t = "http://" + t
    p = urlparse(t)
    return f"{p.scheme}://{p.netloc}" if p.netloc else t


def _rewrite_loopback_for_docker(url: str) -> str:
    """Rewrite 127.0.0.1/localhost URLs to host.docker.internal for Dockerized Shannon workers."""
    if not url:
        return url
    raw = url.strip()
    if "://" not in raw:
        raw = "http://" + raw
    parsed = urlparse(raw)
    host = (parsed.hostname or "").lower()
    if host not in ("127.0.0.1", "localhost", "::1"):
        return url
    port_suffix = f":{parsed.port}" if parsed.port else ""
    userinfo = ""
    if parsed.username:
        userinfo = parsed.username
        if parsed.password:
            userinfo += f":{parsed.password}"
        userinfo += "@"
    new_netloc = f"{userinfo}host.docker.internal{port_suffix}"
    return urlunparse(parsed._replace(netloc=new_netloc))


def _normalize_model_spec(raw_model: str) -> tuple[str, str]:
    """Split a model string into (provider, model_id) suitable for Shannon's `<provider>:<model>`."""
    cleaned = (raw_model or "").strip()
    if not cleaned:
        return DEFAULT_SHANNON_PROVIDER, DEFAULT_SHANNON_MODEL
    if ":" in cleaned:
        prov, _, mid = cleaned.partition(":")
        prov = prov.strip() or DEFAULT_SHANNON_PROVIDER
        mid = mid.strip() or DEFAULT_SHANNON_MODEL
        return prov, mid
    if cleaned.startswith("openai/"):
        cleaned = cleaned.split("/", 1)[1]
    return DEFAULT_SHANNON_PROVIDER, cleaned


def _state_root(state_dir: str, mission_dir: str = "") -> Path:
    if state_dir:
        root = Path(state_dir).expanduser()
    elif mission_dir:
        root = Path(mission_dir).expanduser() / "shannon_state"
    else:
        root = Path(os.environ.get("BH_SHANNON_STATE_DIR", "/tmp/bh-shannon-state")).expanduser()
    root.mkdir(parents=True, exist_ok=True)
    return root


def _origin_dir(state_root: Path, origin: str) -> Path:
    h = hashlib.sha256(origin.encode("utf-8")).hexdigest()[:12]
    d = state_root / h
    d.mkdir(parents=True, exist_ok=True)
    return d


def _latest_run(origin_path: Path) -> Path | None:
    if not origin_path.exists():
        return None
    runs = sorted(
        (p for p in origin_path.iterdir() if p.is_dir() and (p / STATE_NAME).exists()),
        key=lambda p: p.name,
        reverse=True,
    )
    return runs[0] if runs else None


def _load_run(run_dir: Path) -> dict[str, Any]:
    try:
        return json.loads((run_dir / STATE_NAME).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}


def _save_run(run_dir: Path, state: dict[str, Any]) -> None:
    tmp = run_dir / (STATE_NAME + ".tmp")
    tmp.write_text(json.dumps(state, indent=1), encoding="utf-8")
    tmp.replace(run_dir / STATE_NAME)


def _pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except (ProcessLookupError, PermissionError):
        return os.path.exists(f"/proc/{pid}")


def _docker_available() -> bool:
    try:
        r = subprocess.run(["docker", "info"], capture_output=True, timeout=8, check=False)
        return r.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def _check_resource_guard() -> tuple[bool, str]:
    """Verify host RAM is safe for launching a heavy Shannon Docker/Temporal scan."""
    if os.environ.get("BH_SHANNON_SKIP_RESOURCE_GUARD", "0") == "1":
        return True, "skipped"
    try:
        from harness.config import ResourceGuardConfig, load_config
        from harness.core.resource_guard import ResourceGuard

        try:
            rg_cfg = load_config().resource_guard
        except Exception:
            rg_cfg = ResourceGuardConfig()
        guard = ResourceGuard(rg_cfg)
        return guard.can_launch_tool("shannon")
    except Exception:
        return True, "resource_guard_unavailable"


def _shannon_binary(bin_path: str) -> str:
    explicit = Path(bin_path).expanduser()
    if bin_path and bin_path != DEFAULT_SHANNON_BIN:
        if explicit.exists() and os.access(explicit, os.X_OK):
            return str(explicit)
        return ""
    env_bin = os.environ.get("BH_SHANNON_BIN", "").strip()
    candidates: list[Path] = []
    if env_bin:
        candidates.append(Path(env_bin).expanduser())
    candidates.append(explicit)
    for cand in candidates:
        if cand.exists() and os.access(cand, os.X_OK):
            return str(cand)
    found = shutil.which("shannon")
    return found or ""


def _write_models_config(
    run_dir: Path,
    *,
    provider: str,
    model_id: str,
    api_base: str,
    api_key: str,
) -> Path:
    """Write a Pi-compatible models.json pointing Shannon to local llama-swap."""
    docker_base = (
        _rewrite_loopback_for_docker(api_base)
        if os.environ.get("BH_SHANNON_REWRITE_LOCALHOST", "1") != "0"
        else api_base
    )
    payload = {
        "providers": {
            provider: {
                "baseUrl": docker_base,
                "api": "openai-completions",
                "apiKey": api_key or DEFAULT_LLM_API_KEY,
                "compat": {
                    "supportsDeveloperRole": False,
                    "supportsReasoningEffort": False,
                },
                "models": [
                    {
                        "id": model_id,
                        "name": model_id,
                        "reasoning": False,
                        "input": ["text"],
                        "contextWindow": 131072,
                        "maxTokens": 16384,
                    }
                ],
            }
        }
    }
    path = run_dir / "models.json"
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return path


def _compose_shannon_config(
    run_dir: Path,
    *,
    auth_config_path: str = "",
    description: str = "",
    scope_in: list[str] | None = None,
    scope_out: list[str] | None = None,
    rules_of_engagement: str = "",
    agentic_sast: str = "",
    exploit: str = "true",
) -> tuple[Path | None, list[str]]:
    """Compose a 0600 Shannon YAML config file without leaking auth secrets to stdout/run.json."""
    try:
        import yaml  # type: ignore[import-untyped]
    except ImportError:
        yaml = None

    cfg: dict[str, Any] = {}
    sources: list[str] = []

    if auth_config_path:
        p = Path(auth_config_path).expanduser()
        if p.exists() and p.is_file():
            raw = p.read_text(encoding="utf-8")
            if yaml is not None:
                loaded = yaml.safe_load(raw)
                if isinstance(loaded, dict):
                    cfg.update(loaded)
            sources.append("auth_config")

    if description:
        cfg["description"] = description.strip()
        sources.append("description")
    if rules_of_engagement:
        cfg["rules_of_engagement"] = rules_of_engagement.strip()
        sources.append("rules_of_engagement")
    if agentic_sast.lower() in ("true", "1", "yes"):
        cfg["agentic_sast"] = {"enabled": "true"}
        sources.append("agentic_sast")
    if exploit.lower() in ("false", "0", "no"):
        cfg["exploit"] = "false"
        sources.append("analysis_only")

    rules = dict(cfg.get("rules") or {})
    if scope_in:
        focus = list(rules.get("focus") or [])
        for item in scope_in:
            cleaned = item.strip()
            if cleaned:
                rtype = "url_path" if cleaned.startswith("/") else "code_path"
                focus.append({"description": f"In-scope focus: {cleaned}", "type": rtype, "value": cleaned})
        if focus:
            rules["focus"] = focus
            sources.append("scope_in")
    if scope_out:
        avoid = list(rules.get("avoid") or [])
        for item in scope_out:
            cleaned = item.strip()
            if cleaned:
                rtype = "url_path" if cleaned.startswith("/") else "code_path"
                avoid.append({"description": f"Out-of-scope avoid: {cleaned}", "type": rtype, "value": cleaned})
        if avoid:
            rules["avoid"] = avoid
            sources.append("scope_out")
    if rules:
        cfg["rules"] = rules

    if not cfg:
        return None, sources

    out_path = run_dir / "shannon_config.yaml"
    if yaml is not None:
        out_path.write_text(yaml.safe_dump(cfg, sort_keys=False), encoding="utf-8")
    else:
        out_path.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
    try:
        os.chmod(out_path, 0o600)
    except OSError:
        pass
    return out_path, sources


def _stop_shannon_scan(state: dict[str, Any]) -> dict[str, Any]:
    """Stop Shannon workflow via CLI, terminate launcher process group, and remove worker containers."""
    cli_stopped = False
    containers_removed = 0
    shannon_bin = str(state.get("shannon_bin") or "")
    shannon_cwd = str(state.get("shannon_cwd") or "")
    workspace = str(state.get("workspace") or "")

    if (
        shannon_bin
        and workspace
        and os.environ.get("BH_SHANNON_REQUIRE_DOCKER", "1") != "0"
        and Path(shannon_bin).exists()
    ):
        try:
            r = subprocess.run(
                [shannon_bin, "stop", workspace, "--yes"],
                cwd=shannon_cwd or None,
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
            )
            cli_stopped = r.returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            cli_stopped = False

    pgid = int(state.get("pgid") or state.get("pid") or 0)
    if pgid > 0:
        for sig in (signal.SIGTERM, signal.SIGKILL):
            try:
                os.killpg(pgid, sig)
            except (ProcessLookupError, PermissionError):
                pass
            time.sleep(0.25)
            try:
                os.killpg(pgid, 0)
            except (ProcessLookupError, PermissionError):
                break

    if workspace and os.environ.get("BH_SHANNON_REQUIRE_DOCKER", "1") != "0" and shutil.which("docker"):
        try:
            listing = subprocess.run(
                ["docker", "ps", "-aq", "--filter", f"label=shannon.workspace={workspace}"],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            if listing.returncode == 0:
                cids = [ln.strip() for ln in listing.stdout.splitlines() if ln.strip()]
                if cids:
                    subprocess.run(
                        ["docker", "rm", "-f", *cids],
                        capture_output=True,
                        text=True,
                        timeout=20,
                        check=False,
                    )
                    containers_removed = len(cids)
        except (OSError, subprocess.TimeoutExpired):
            pass

    return {"cli_stopped": cli_stopped, "containers_removed": containers_removed}


def _query_shannon_status_json(state: dict[str, Any]) -> dict[str, Any] | None:
    """Query `./shannon status <workspace> --json` for live Temporal phase/agent progress."""
    shannon_bin = str(state.get("shannon_bin") or "")
    shannon_cwd = str(state.get("shannon_cwd") or "")
    workspace = str(state.get("workspace") or "")
    if not shannon_bin or not workspace or os.environ.get("BH_SHANNON_REQUIRE_DOCKER", "1") == "0":
        return None
    if not Path(shannon_bin).exists():
        return None
    try:
        r = subprocess.run(
            [shannon_bin, "status", workspace, "--json"],
            cwd=shannon_cwd or None,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        if r.returncode == 0 and r.stdout.strip():
            data = json.loads(r.stdout)
            if isinstance(data, dict):
                return data
    except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError):
        return None
    return None


def _read_exit_code(run_dir: Path) -> int | None:
    p = run_dir / "exit_code"
    if not p.exists():
        return None
    try:
        return int(p.read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        return None


def _reconcile_status(run_dir: Path, state: dict[str, Any]) -> dict[str, Any]:
    if state.get("status") in ("done", "failed", "stopped", "timeout"):
        return state
    now = time.time()
    pid = int(state.get("pid") or 0)
    deadline = float(state.get("deadline") or 0)
    ec = _read_exit_code(run_dir)
    if ec is not None:
        state["status"] = "done" if ec == 0 else "failed"
        state["exit_code"] = ec
        state["finished"] = now
        _save_run(run_dir, state)
        return state
    if deadline and now > deadline:
        teardown = _stop_shannon_scan(state)
        state["status"] = "timeout"
        state["finished"] = now
        state["teardown"] = teardown
        _save_run(run_dir, state)
        return state
    if not _pid_alive(pid):
        ec2 = _read_exit_code(run_dir)
        state["status"] = "done" if ec2 == 0 else "failed"
        state["exit_code"] = ec2
        state["finished"] = now
        _save_run(run_dir, state)
    return state


def _tail_log(run_dir: Path, max_chars: int = 1200) -> str:
    for name in ("shannon.log", "workflow.log"):
        p = run_dir / name
        if p.exists():
            try:
                text = p.read_text(encoding="utf-8", errors="replace")
                return text[-max_chars:]
            except OSError:
                continue
    return ""


def _resolve_asset_url(raw_asset: str, origin: str) -> str:
    cleaned = (raw_asset or "").strip().strip("`\"'")
    if not cleaned:
        return origin
    if not any(ch in cleaned for ch in (" ", "\t", "`", "(", ")")):
        if cleaned.startswith(("http://", "https://")):
            p_raw = urlparse(cleaned)
            p_orig = urlparse(origin)
            if (p_raw.hostname or "").lower() == "host.docker.internal" and p_raw.port == p_orig.port:
                return urlunparse(p_raw._replace(scheme=p_orig.scheme, netloc=p_orig.netloc))
            return cleaned
        if cleaned.startswith("/"):
            return urljoin(origin.rstrip("/") + "/", cleaned.lstrip("/"))
    m = _ENDPOINT_RE.search(cleaned)
    if m:
        found = m.group(1).strip("`\"',;)")
        if found.startswith(("http://", "https://")):
            return _resolve_asset_url(found, origin)
        return urljoin(origin.rstrip("/") + "/", found.lstrip("/"))
    return origin


def _in_scope_origin(asset_url: str, expected_origin: str) -> bool:
    if not asset_url:
        return True
    p_asset = urlparse(asset_url)
    p_exp = urlparse(expected_origin)
    if not p_asset.netloc:
        return True
    return p_asset.netloc.lower() == p_exp.netloc.lower()


def _extract_file_line(text: str) -> tuple[str, int | None]:
    if not text:
        return "", None
    scrubbed = re.sub(r"https?://[^\s`'\"]+", " ", text)
    for m in _FILE_LINE_RE.finditer(scrubbed):
        path = m.group(1)
        if path.startswith("//") or path.startswith("http"):
            continue
        line = int(m.group(2)) if m.group(2) else None
        return path, line
    return "", None


def _flatten_step_items(items: Any) -> tuple[str, list[str]]:
    """Flatten Shannon StepItem arrays into (prose_summary, code_blocks)."""
    prose: list[str] = []
    codes: list[str] = []
    if isinstance(items, str):
        return items.strip(), [m.group(1).strip() for m in _CODE_BLOCK_RE.finditer(items) if m.group(1).strip()]
    if not isinstance(items, list):
        return "", []
    for item in items:
        if isinstance(item, str):
            prose.append(item.strip())
        elif isinstance(item, dict):
            kind = str(item.get("kind") or "").lower()
            if kind == "prose" and item.get("text"):
                prose.append(str(item["text"]).strip())
            elif kind == "code":
                blk = item.get("block") or {}
                content = str(blk.get("content") or item.get("content") or "").strip()
                if content:
                    codes.append(content)
            elif item.get("text"):
                prose.append(str(item["text"]).strip())
    return " ".join(p for p in prose if p), codes


def _extract_live_proof(finding: dict[str, Any]) -> str:
    """Extract a concrete live request/PoC command or transcript from a Shannon finding."""
    codes: list[str] = []
    steps = finding.get("exploitationSteps") or finding.get("exploitation_steps") or []
    if isinstance(steps, list):
        for step in steps:
            if isinstance(step, dict):
                _, step_codes = _flatten_step_items(step.get("items") or step.get("commands") or [])
                codes.extend(step_codes)
                for key in ("command", "curl", "request", "payload"):
                    val = str(step.get(key) or "").strip()
                    if val:
                        codes.append(val)
            elif isinstance(step, str):
                codes.append(step.strip())
    proof_prose, proof_codes = _flatten_step_items(
        finding.get("proofOfImpact") or finding.get("proof_of_impact") or []
    )
    codes.extend(proof_codes)

    for key in ("reproducible_command", "live_request_proof", "poc", "curl"):
        val = str(finding.get(key) or "").strip()
        if val:
            codes.insert(0, val)

    # Prefer curl / HTTP request blocks
    for c in codes:
        if "curl " in c.lower() or any(c.upper().startswith(m) for m in ("GET ", "POST ", "PUT ", "DELETE ", "PATCH ")):
            return c[:1200]
    if codes:
        return codes[0][:1200]
    if proof_prose:
        m = _CURL_RE.search(proof_prose)
        if m:
            return m.group(1)[:1200]
        return proof_prose[:800]
    return ""


def _parse_report_json(path: Path, origin: str, run_id: str, workspace: str) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Parse Shannon's canonical `report.json` (exploits or findings mode)."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return [], {}
    if not isinstance(data, dict):
        return [], {}

    mode = str(data.get("mode") or "").lower()
    raw_findings = data.get("findings") or []
    if not isinstance(raw_findings, list):
        raw_findings = []

    meta_summary = {
        "mode": mode or ("exploits" if data.get("exploitedByType") else "unknown"),
        "executive_summary": str(data.get("executiveSummary") or data.get("executive_summary") or "")[:1600],
        "coverage": data.get("coverage") or {},
        "derived_counts": data.get("derivedCounts") or data.get("derived_counts") or {},
    }

    parsed: list[dict[str, Any]] = []
    for item in raw_findings:
        if not isinstance(item, dict):
            continue
        title = str(item.get("title") or "").strip()
        if not title:
            continue
        severity = str(item.get("severity") or "medium").strip().lower()
        if severity not in VALID_SEVERITIES:
            severity = "medium"
        category = str(item.get("category") or "Miscellaneous").strip()
        raw_status = str(item.get("status") or ("exploited" if mode == "exploits" else "analysis_only")).strip().lower()
        confidence = str(item.get("confidence") or ("high" if raw_status == "exploited" else "medium")).strip().lower()
        owasp = str(item.get("owaspCategory") or item.get("owasp_category") or "").strip()
        cwe = str(item.get("cwe") or item.get("cve_cwe") or _CATEGORY_DEFAULT_CWE.get(category.lower(), "CWE-200")).strip()

        summary_obj = item.get("summary") if isinstance(item.get("summary"), dict) else {}
        vuln_loc = str(
            summary_obj.get("vulnerableLocation")
            or summary_obj.get("vulnerable_location")
            or item.get("vulnerable_location")
            or item.get("location")
            or ""
        ).strip()
        overview = str(summary_obj.get("overview") or item.get("overview") or item.get("description") or "").strip()
        impact = str(summary_obj.get("impact") or item.get("impact") or "").strip()
        remediation = str(item.get("remediation") or "").strip()

        file_path = str(item.get("file_path") or item.get("file") or "").strip()
        line_num = item.get("line") or item.get("start_line")
        sink = str(item.get("sink") or item.get("function") or "").strip()
        if not file_path:
            file_path, inferred_line = _extract_file_line(vuln_loc or overview)
            if line_num is None:
                line_num = inferred_line

        asset = _resolve_asset_url(
            str(item.get("endpoint") or item.get("url") or vuln_loc or origin),
            origin,
        )
        live_proof = _extract_live_proof(item)
        proof_prose, _ = _flatten_step_items(item.get("proofOfImpact") or item.get("proof_of_impact") or [])
        proof_parts = [p for p in (overview, impact, proof_prose) if p]
        proof_summary = " | ".join(proof_parts)[:1600]

        parsed.append(
            {
                "id": str(item.get("id") or ""),
                "title": title,
                "severity": severity,
                "category": category,
                "status": raw_status,
                "confidence": confidence,
                "owasp_category": owasp,
                "cve_cwe": cwe,
                "affected_asset": asset,
                "vulnerable_location": vuln_loc,
                "file_path": file_path,
                "line": int(line_num) if isinstance(line_num, (int, float)) or (isinstance(line_num, str) and line_num.isdigit()) else None,
                "sink": sink or vuln_loc[:160],
                "live_request_proof": live_proof,
                "proof_summary": proof_summary,
                "remediation": remediation[:1000],
                "shannon_run_id": run_id,
                "workspace": workspace,
                "source_artifact": str(path),
            }
        )
    return parsed, meta_summary


def _parse_sarif(path: Path, origin: str, run_id: str, workspace: str) -> list[dict[str, Any]]:
    """Parse Shannon's SARIF 2.1.0 (`report.sarif`) for exact code locations & exploited results."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []
    runs = data.get("runs") if isinstance(data, dict) else None
    if not isinstance(runs, list):
        return []

    parsed: list[dict[str, Any]] = []
    for run in runs:
        if not isinstance(run, dict):
            continue
        results = run.get("results") or []
        if not isinstance(results, list):
            continue
        for res in results:
            if not isinstance(res, dict):
                continue
            rule_id = str(res.get("ruleId") or "shannon/miscellaneous")
            cat_slug = rule_id.split("/")[-1].lower()
            level = str(res.get("level") or "warning").lower()
            props = res.get("properties") if isinstance(res.get("properties"), dict) else {}
            severity = str(props.get("severity") or _SARIF_LEVEL_TO_SEV.get(level, "medium")).lower()
            msg = res.get("message") if isinstance(res.get("message"), dict) else {}
            msg_text = str(msg.get("text") or "").strip()
            msg_md = str(msg.get("markdown") or "").strip()
            first_line = msg_text.split(".", 1)[0].strip() if msg_text else rule_id
            title = str(props.get("title") or first_line)[:180]

            file_path = ""
            line_num: int | None = None
            locs = res.get("locations") or []
            if isinstance(locs, list) and locs:
                phys = (locs[0] or {}).get("physicalLocation") or {}
                art = phys.get("artifactLocation") or {}
                uri = str(art.get("uri") or "").strip()
                if uri and not uri.startswith(("http://", "https://")):
                    file_path = uri
                region = phys.get("region") or {}
                if isinstance(region.get("startLine"), int):
                    line_num = region["startLine"]

            asset = _resolve_asset_url(str(props.get("endpoint") or msg_text), origin)
            curl_match = _CURL_RE.search(msg_md or msg_text)
            live_proof = curl_match.group(1)[:1200] if curl_match else (
                f"SARIF exploited finding at {file_path}:{line_num}" if file_path else msg_text[:240]
            )

            parsed.append(
                {
                    "id": str(props.get("id") or rule_id),
                    "title": title,
                    "severity": severity if severity in VALID_SEVERITIES else "medium",
                    "category": cat_slug,
                    "status": "exploited",
                    "confidence": "high",
                    "owasp_category": str(props.get("owaspCategory") or ""),
                    "cve_cwe": _CATEGORY_DEFAULT_CWE.get(cat_slug, "CWE-200"),
                    "affected_asset": asset,
                    "vulnerable_location": f"{file_path}:{line_num}" if file_path and line_num else file_path,
                    "file_path": file_path,
                    "line": line_num,
                    "sink": f"{file_path}:{line_num}" if file_path and line_num else file_path,
                    "live_request_proof": live_proof,
                    "proof_summary": msg_text[:1600],
                    "remediation": "",
                    "shannon_run_id": run_id,
                    "workspace": workspace,
                    "source_artifact": str(path),
                }
            )
    return parsed


def _parse_markdown_report(path: Path, origin: str, run_id: str, workspace: str) -> list[dict[str, Any]]:
    """Fallback parser for `Security-Assessment-Report.md` when JSON/SARIF are absent."""
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    sections = re.split(r"(?m)^###\s+", text)
    parsed: list[dict[str, Any]] = []
    for sec in sections[1:]:
        lines = sec.splitlines()
        if not lines:
            continue
        heading = lines[0].strip()
        body = "\n".join(lines[1:])
        sev_m = re.search(r"\*\*Severity:\*\*\s*([A-Za-z]+)", body, re.IGNORECASE)
        loc_m = re.search(r"\*\*Vulnerable location:\*\*\s*(.+)", body, re.IGNORECASE)
        ov_m = re.search(r"\*\*Overview:\*\*\s*(.+)", body, re.IGNORECASE)
        imp_m = re.search(r"\*\*Impact:\*\*\s*(.+)", body, re.IGNORECASE)
        if not (sev_m or loc_m or ov_m):
            continue
        severity = (sev_m.group(1).strip().lower() if sev_m else "medium")
        if severity not in VALID_SEVERITIES:
            severity = "medium"
        vuln_loc = loc_m.group(1).strip() if loc_m else ""
        overview = ov_m.group(1).strip() if ov_m else ""
        impact = imp_m.group(1).strip() if imp_m else ""
        file_path, line_num = _extract_file_line(vuln_loc or body[:600])
        curl_m = _CURL_RE.search(body)
        code_m = _CODE_BLOCK_RE.search(body)
        live_proof = (curl_m.group(1).strip() if curl_m else (code_m.group(1).strip() if code_m else ""))[:1200]
        asset = _resolve_asset_url(vuln_loc or live_proof or origin, origin)
        proof_summary = " | ".join(p for p in (overview, impact) if p)[:1600]
        parsed.append(
            {
                "id": heading.split(":", 1)[0].strip(),
                "title": heading,
                "severity": severity,
                "category": "miscellaneous",
                "status": "exploited" if live_proof else "analysis_only",
                "confidence": "high" if live_proof else "medium",
                "owasp_category": "",
                "cve_cwe": "CWE-200",
                "affected_asset": asset,
                "vulnerable_location": vuln_loc,
                "file_path": file_path,
                "line": line_num,
                "sink": vuln_loc[:160],
                "live_request_proof": live_proof,
                "proof_summary": proof_summary,
                "remediation": "",
                "shannon_run_id": run_id,
                "workspace": workspace,
                "source_artifact": str(path),
            }
        )
    return parsed


def _discover_artifacts(state: dict[str, Any], run_dir: Path) -> dict[str, Path]:
    """Locate Shannon's report.json, report.sarif, and Security-Assessment-Report.md."""
    search_roots: list[Path] = []
    for key in ("output_dir", "workspace_dir"):
        val = str(state.get(key) or "").strip()
        if val:
            search_roots.append(Path(val))
    search_roots.append(run_dir)

    found: dict[str, Path] = {}
    targets = {
        "report_json": ("report.json", ".shannon/deliverables/report.json"),
        "report_sarif": ("report.sarif", ".shannon/deliverables/report.sarif"),
        "report_md": ("Security-Assessment-Report.md", ".shannon/deliverables/Security-Assessment-Report.md"),
        "workflow_log": (".shannon/workflow.log", "shannon.log"),
    }
    for root in search_roots:
        if not root.exists():
            continue
        for kind, rels in targets.items():
            if kind in found:
                continue
            for rel in rels:
                cand = root / rel
                if cand.exists() and cand.is_file():
                    found[kind] = cand
                    break
    return found


def _collect_findings(
    state: dict[str, Any],
    run_dir: Path,
    origin: str,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]], dict[str, Any], list[str], dict[str, str]]:
    """Parse Shannon reports, enrich report.json with SARIF file/line locations, and split Tier A vs leads."""
    run_id = str(state.get("run_id") or run_dir.name)
    workspace = str(state.get("workspace") or "")
    artifacts = _discover_artifacts(state, run_dir)
    artifact_strs = {k: str(v) for k, v in artifacts.items()}

    items: list[dict[str, Any]] = []
    meta_summary: dict[str, Any] = {}

    sarif_items = _parse_sarif(artifacts["report_sarif"], origin, run_id, workspace) if "report_sarif" in artifacts else []
    if "report_json" in artifacts:
        items, meta_summary = _parse_report_json(artifacts["report_json"], origin, run_id, workspace)
        # Enrich report.json entries with exact SARIF file_path/line when missing
        if sarif_items:
            for it in items:
                if not it.get("file_path"):
                    low_title = it["title"].lower()
                    for s in sarif_items:
                        if s.get("file_path") and (
                            low_title[:32] in s["title"].lower()
                            or s["title"].lower()[:32] in low_title
                            or s["category"] == it["category"].lower()
                        ):
                            it["file_path"] = s["file_path"]
                            it["line"] = it["line"] or s["line"]
                            if not it["sink"]:
                                it["sink"] = s["sink"]
                            break
    elif sarif_items:
        items = sarif_items
    elif "report_md" in artifacts:
        items = _parse_markdown_report(artifacts["report_md"], origin, run_id, workspace)

    candidates: list[dict[str, Any]] = []
    analysis_leads: list[dict[str, Any]] = []
    raw_sample: list[dict[str, Any]] = []
    endpoints: list[str] = []
    seen_keys: set[tuple[str, str]] = set()

    for it in items:
        asset = str(it.get("affected_asset") or origin)
        if not _in_scope_origin(asset, origin):
            continue
        dedup_key = (it["title"].lower(), asset.lower())
        if dedup_key in seen_keys:
            continue
        seen_keys.add(dedup_key)

        if asset != origin and asset not in endpoints:
            endpoints.append(asset)

        raw_sample.append(
            {
                "id": it["id"],
                "title": it["title"],
                "severity": it["severity"],
                "category": it["category"],
                "status": it["status"],
                "file_path": it["file_path"],
                "line": it["line"],
                "sink": it["sink"],
                "affected_asset": asset,
                "has_live_proof": bool(it["live_request_proof"]),
            }
        )

        is_exploited = it["status"] == "exploited"
        non_info = it["severity"] not in ("info", "informational", "")
        has_proof = len(it["live_request_proof"]) >= 12 and len(it["proof_summary"]) >= 40

        if is_exploited and non_info and has_proof:
            candidates.append(
                {
                    "verifier_type": "shannon_exploit_verified",
                    "severity": it["severity"].upper(),
                    "title": it["title"],
                    "cve_cwe": it["cve_cwe"],
                    "owasp_category": it["owasp_category"],
                    "category": it["category"],
                    "affected_asset": asset,
                    "file_path": it["file_path"],
                    "line": it["line"],
                    "sink": it["sink"],
                    "poc_reference": it["live_request_proof"],
                    "reproducible_command": it["live_request_proof"],
                    "proof_summary": it["proof_summary"],
                    "recommended_action": it["remediation"]
                    or "Validate the sink and live PoC in Shannon's report, patch the root cause, and add a regression test.",
                    "shannon_run_id": run_id,
                    "shannon_workspace": workspace,
                }
            )
        else:
            # Preserve non-exploited / analysis-only / blocked leads for orchestrator interpretation
            analysis_leads.append(
                {
                    "id": it["id"],
                    "title": it["title"],
                    "severity": it["severity"],
                    "status": it["status"],
                    "confidence": it["confidence"],
                    "category": it["category"],
                    "file_path": it["file_path"],
                    "line": it["line"],
                    "sink": it["sink"],
                    "affected_asset": asset,
                    "summary": it["proof_summary"][:400],
                    "live_request_proof": it["live_request_proof"][:300],
                }
            )

    return candidates, analysis_leads[:50], raw_sample[:50], meta_summary, endpoints[:100], artifact_strs


def _cmd_start(args: argparse.Namespace) -> int:
    target = args.target_url or args.target
    if not target:
        _emit([], [], [], [], {"shannon_skipped": True, "reason": "target_url_required"})
        return 0
    origin = _origin(target)
    shannon_bin = _shannon_binary(args.shannon_bin)
    if not shannon_bin:
        _emit(
            [],
            [],
            [],
            [],
            {
                "shannon_skipped": True,
                "reason": "shannon_binary_missing",
                "hint": "Build ~/.tools/src/shannon via `pnpm install && pnpm build` or set BH_SHANNON_BIN.",
            },
        )
        return 0

    repo_path = Path(args.repo_path).expanduser().resolve() if args.repo_path else None
    if repo_path is None or not repo_path.exists() or not repo_path.is_dir():
        _emit(
            [],
            [],
            [],
            [],
            {
                "shannon_skipped": True,
                "reason": "repo_path_missing",
                "hint": "Shannon is a white-box sub-harness; provide --repo-path <dir> (cloned OSS repo or unpacked frontend sourcemap tree).",
            },
        )
        return 0

    rg_ok, rg_reason = _check_resource_guard()
    if not rg_ok:
        _emit(
            [],
            [],
            [],
            [],
            {
                "shannon_skipped": True,
                "reason": "resource_guard_blocked",
                "detail": rg_reason,
            },
        )
        return 0

    if os.environ.get("BH_SHANNON_REQUIRE_DOCKER", "1") != "0" and not _docker_available():
        _emit(
            [],
            [],
            [],
            [],
            {
                "shannon_skipped": True,
                "reason": "docker_unavailable",
                "hint": "Start the Docker daemon and ensure current user can access /var/run/docker.sock.",
            },
        )
        return 0

    state_root = _state_root(args.state_dir, args.mission_dir)
    origin_dir = _origin_dir(state_root, origin)
    latest = _latest_run(origin_dir)
    if latest and not args.validate_model:
        prev = _reconcile_status(latest, _load_run(latest))
        if prev.get("status") == "running":
            _emit(
                [],
                [],
                [],
                [],
                {
                    "shannon_already_running": True,
                    "shannon_run_id": prev.get("run_id"),
                    "shannon_workspace": prev.get("workspace"),
                    "shannon_status": "running",
                    "origin": origin,
                },
            )
            return 0

    run_id = time.strftime("%Y%m%d-%H%M%S") + f"-{os.getpid()}"
    run_dir = origin_dir / f"run-{run_id}"
    run_dir.mkdir(parents=True, exist_ok=True)
    origin_hash = hashlib.sha256(origin.encode("utf-8")).hexdigest()[:8]
    workspace = args.workspace.strip() if args.workspace else f"bh-{origin_hash}-{run_id}"

    shannon_cwd = str(Path(shannon_bin).resolve().parent)
    output_dir = (
        Path(args.mission_dir).expanduser().resolve() / "shannon_deliverables" / run_id
        if args.mission_dir
        else run_dir / "deliverables"
    )
    output_dir.mkdir(parents=True, exist_ok=True)
    workspace_dir = Path(shannon_cwd) / "workspaces" / workspace

    raw_model = args.model or os.environ.get("SHANNON_AI_MODEL") or os.environ.get("HARNESS_LLM_MODEL") or DEFAULT_SHANNON_MODEL
    provider, model_id = _normalize_model_spec(raw_model)
    api_base = (
        args.api_base
        or os.environ.get("SHANNON_AI_BASE_URL")
        or os.environ.get("OPENAI_API_BASE")
        or DEFAULT_LLM_API_BASE
    )
    api_key = (
        args.api_key
        or os.environ.get("SHANNON_AI_API_KEY")
        or os.environ.get("OPENAI_API_KEY")
        or DEFAULT_LLM_API_KEY
    )

    models_cfg = _write_models_config(
        run_dir,
        provider=provider,
        model_id=model_id,
        api_base=api_base,
        api_key=api_key,
    )
    shannon_cfg, cfg_sources = _compose_shannon_config(
        run_dir,
        auth_config_path=args.auth_config,
        description=args.description,
        scope_in=args.scope_in,
        scope_out=args.scope_out,
        rules_of_engagement=args.rules_of_engagement,
        agentic_sast=args.agentic_sast,
        exploit=args.exploit,
    )

    container_target_url = (
        _rewrite_loopback_for_docker(target)
        if os.environ.get("BH_SHANNON_REWRITE_LOCALHOST", "1") != "0"
        else target
    )

    cmd: list[str] = [
        shannon_bin,
        "start",
        "--url",
        container_target_url,
        "--repo",
        str(repo_path),
        "--models-config",
        str(models_cfg),
        "--workspace",
        workspace,
        "--output",
        str(output_dir),
    ]
    if shannon_cfg is not None:
        cmd.extend(["--config", str(shannon_cfg)])
    if args.pipeline_testing:
        cmd.append("--pipeline-testing")
    if args.validate_model:
        cmd.append("--validate-model")
    else:
        cmd.append("--follow")

    child_env = dict(os.environ)
    child_env["SHANNON_AI_MODEL"] = f"{provider}:{model_id}"
    child_env["SHANNON_AI_API_KEY"] = api_key
    child_env["SHANNON_MAX_CONCURRENCY"] = str(args.max_concurrency or os.environ.get("SHANNON_MAX_CONCURRENCY", DEFAULT_MAX_CONCURRENCY))
    child_env["SHANNON_AGENT_TIMEOUT_HOURS"] = str(os.environ.get("SHANNON_AGENT_TIMEOUT_HOURS", DEFAULT_AGENT_TIMEOUT_HOURS))

    # Synchronous fast path for --validate-model preflight
    if args.validate_model:
        try:
            proc = subprocess.run(
                cmd,
                cwd=shannon_cwd,
                env=child_env,
                capture_output=True,
                text=True,
                timeout=max(30, min(int(args.wall_clock), 180)),
                check=False,
            )
            ok = proc.returncode == 0
            _emit(
                [],
                [],
                [],
                [],
                {
                    "shannon_validate_model": True,
                    "shannon_model_valid": ok,
                    "shannon_model": f"{provider}:{model_id}",
                    "exit_code": proc.returncode,
                    "stdout_tail": (proc.stdout or "")[-1000:],
                    "stderr_tail": (proc.stderr or "")[-600:],
                },
            )
            return 0
        except (OSError, subprocess.TimeoutExpired) as exc:
            _emit(
                [],
                [],
                [],
                [],
                {
                    "shannon_validate_model": True,
                    "shannon_model_valid": False,
                    "shannon_model": f"{provider}:{model_id}",
                    "error": str(exc),
                },
            )
            return 0

    # Detached launcher script so exit_code survives harness restarts
    log_path = run_dir / "shannon.log"
    exit_path = run_dir / "exit_code"
    launcher = run_dir / "launch.py"
    launcher.write_text(
        "import subprocess, sys\n"
        f"cmd = {cmd!r}\n"
        f"with open({str(log_path)!r}, 'wb') as log:\n"
        f"    p = subprocess.run(cmd, cwd={shannon_cwd!r}, stdout=log, stderr=subprocess.STDOUT)\n"
        f"open({str(exit_path)!r}, 'w').write(str(p.returncode))\n",
        encoding="utf-8",
    )

    proc = subprocess.Popen(
        [sys.executable, str(launcher)],
        cwd=shannon_cwd,
        env=child_env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )

    now = time.time()
    state = {
        "run_id": run_id,
        "workspace": workspace,
        "origin": origin,
        "target_url": target,
        "container_target_url": container_target_url,
        "repo_path": str(repo_path),
        "shannon_bin": shannon_bin,
        "shannon_cwd": shannon_cwd,
        "output_dir": str(output_dir),
        "workspace_dir": str(workspace_dir),
        "model": f"{provider}:{model_id}",
        "config_sources": cfg_sources,
        "status": "running",
        "pid": proc.pid,
        "pgid": proc.pid,
        "started": now,
        "deadline": now + max(60, int(args.wall_clock)),
        "exit_code": None,
    }
    _save_run(run_dir, state)

    _emit(
        [],
        [],
        [],
        [],
        {
            "shannon_started": True,
            "shannon_run_id": run_id,
            "shannon_workspace": workspace,
            "shannon_status": "running",
            "shannon_model": f"{provider}:{model_id}",
            "origin": origin,
            "container_target_url": container_target_url,
            "repo_path": str(repo_path),
            "config_sources": cfg_sources,
            "wall_clock_s": int(args.wall_clock),
        },
    )
    return 0


def _cmd_status(args: argparse.Namespace) -> int:
    target = args.target_url or args.target
    origin = _origin(target)
    state_root = _state_root(args.state_dir, args.mission_dir)
    run_dir = _latest_run(_origin_dir(state_root, origin))
    if not run_dir:
        _emit([], [], [], [], {"shannon_status": "no_run", "origin": origin})
        return 0
    state = _reconcile_status(run_dir, _load_run(run_dir))
    live_progress = _query_shannon_status_json(state) if state.get("status") == "running" else None
    elapsed = round(time.time() - float(state.get("started") or time.time()), 1)
    signals: dict[str, Any] = {
        "shannon_run_id": state.get("run_id"),
        "shannon_workspace": state.get("workspace"),
        "shannon_status": state.get("status"),
        "shannon_model": state.get("model"),
        "origin": origin,
        "elapsed_s": elapsed,
        "exit_code": state.get("exit_code"),
        "log_tail": _tail_log(run_dir),
    }
    if live_progress:
        signals["temporal_status"] = live_progress
    _emit([], [], [], [], signals)
    return 0


def _cmd_collect(args: argparse.Namespace) -> int:
    target = args.target_url or args.target
    origin = _origin(target)
    state_root = _state_root(args.state_dir, args.mission_dir)
    run_dir = _latest_run(_origin_dir(state_root, origin))
    if not run_dir:
        _emit([], [], [], [], {"shannon_status": "no_run", "origin": origin})
        return 0
    state = _reconcile_status(run_dir, _load_run(run_dir))
    candidates, analysis_leads, raw_sample, meta_summary, endpoints, artifact_strs = _collect_findings(
        state, run_dir, origin
    )
    signals: dict[str, Any] = {
        "shannon_run_id": state.get("run_id"),
        "shannon_workspace": state.get("workspace"),
        "shannon_status": state.get("status"),
        "shannon_model": state.get("model"),
        "origin": origin,
        "exit_code": state.get("exit_code"),
        "shannon_exploited_count": len(candidates),
        "shannon_analysis_leads_count": len(analysis_leads),
        "shannon_analysis_leads": analysis_leads,
        "shannon_raw_findings": raw_sample,
        "shannon_artifacts": artifact_strs,
    }
    if meta_summary:
        signals["shannon_executive_summary"] = meta_summary.get("executive_summary", "")
        signals["shannon_report_mode"] = meta_summary.get("mode", "")
        signals["shannon_coverage"] = meta_summary.get("coverage", {})
    _emit(endpoints, [], [], candidates, signals)
    return 0


def _cmd_stop(args: argparse.Namespace) -> int:
    target = args.target_url or args.target
    origin = _origin(target)
    state_root = _state_root(args.state_dir, args.mission_dir)
    run_dir = _latest_run(_origin_dir(state_root, origin))
    if not run_dir:
        _emit([], [], [], [], {"shannon_status": "no_run", "origin": origin})
        return 0
    state = _load_run(run_dir)
    teardown = _stop_shannon_scan(state)
    state["status"] = "stopped"
    state["finished"] = time.time()
    state["teardown"] = teardown
    _save_run(run_dir, state)
    _emit(
        [],
        [],
        [],
        [],
        {
            "shannon_stopped": True,
            "shannon_run_id": state.get("run_id"),
            "shannon_workspace": state.get("workspace"),
            "shannon_status": "stopped",
            "teardown": teardown,
            "origin": origin,
        },
    )
    return 0


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="shannonctl", description="Detached control plane for KeygraphHQ Shannon.")
    sub = p.add_subparsers(dest="subcommand", required=True)

    def _add_common(sp: argparse.ArgumentParser) -> None:
        sp.add_argument("target", nargs="?", default="", help="Target origin or URL")
        sp.add_argument("--target-url", default="", help="Target URL (alias for positional target)")
        sp.add_argument("--state-dir", default="", help="Override state directory")
        sp.add_argument("--mission-dir", default="", help="Mission directory for state & deliverables")
        sp.add_argument("--shannon-bin", default=DEFAULT_SHANNON_BIN, help="Path to Shannon CLI executable")

    sp_start = sub.add_parser("start", help="Launch a detached Shannon white-box scan")
    _add_common(sp_start)
    sp_start.add_argument("--repo-path", default="", help="Local source repository or unpacked sourcemap directory")
    sp_start.add_argument("--auth-config", default="", help="YAML config file with authentication/rules")
    sp_start.add_argument("--workspace", default="", help="Named Shannon workspace (supports resume)")
    sp_start.add_argument("--description", default="", help="Target architecture / brief description")
    sp_start.add_argument("--scope-in", action="append", default=[], help="In-scope URL/code path focus (repeatable)")
    sp_start.add_argument("--scope-out", action="append", default=[], help="Out-of-scope URL/code path avoid (repeatable)")
    sp_start.add_argument("--rules-of-engagement", default="", help="Free-form rules of engagement")
    sp_start.add_argument("--agentic-sast", default="false", help="Enable Shannon agentic SAST (true/false)")
    sp_start.add_argument("--exploit", default="true", help="Enable live exploitation phase (true/false)")
    sp_start.add_argument("--pipeline-testing", action="store_true", help="Use Shannon minimal prompts for smoke testing")
    sp_start.add_argument("--validate-model", action="store_true", help="Run synchronous model preflight validation only")
    sp_start.add_argument("--max-concurrency", type=int, default=1, help="Max concurrent Shannon agents (default 1)")
    sp_start.add_argument("--wall-clock", type=int, default=1800, help="Wall-clock timeout in seconds (default 1800)")
    sp_start.add_argument("--model", default="", help="Model ID or provider:model override")
    sp_start.add_argument("--api-base", default="", help="Local OpenAI-compatible API base URL")
    sp_start.add_argument("--api-key", default="", help="API key placeholder for local endpoint")

    for name in ("status", "collect", "stop"):
        sp = sub.add_parser(name, help=f"{name.title()} the latest Shannon scan for a target")
        _add_common(sp)

    return p


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    handlers = {
        "start": _cmd_start,
        "status": _cmd_status,
        "collect": _cmd_collect,
        "stop": _cmd_stop,
    }
    return handlers[args.subcommand](args)


if __name__ == "__main__":
    raise SystemExit(main())
