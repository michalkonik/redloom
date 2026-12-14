"""Built-in Strix orchestration control tool (`python3 -m harness.tools.strixctl`).

Strix (github.com/usestrix/strix, Apache-2.0) is an external multi-agent pentest scanner that
runs long (minutes-hours) inside a Docker sandbox — it cannot fit the harness's one-shot
120 s tool contract. This tool is the detached CLI control plane around it: every subcommand
is a fast (< 5 s) one-shot call, and the actual scan runs detached in the background.

Subcommands (all emit the standard JSON contract: endpoints/params/assets/candidate_findings/
signals; secrets never appear in output):

- `start <target>`   precheck (strix binary + ResourceGuard + docker), compose a 0600
                     instruction file with scope/brief/session context, then spawn a detached
                     headless scan (`strix -n -t <target> ...`) per run directory; returns
                     immediately. One concurrent run per origin; a second start is a no-op.
- `status <target>`  read run state, liveness-check the pid, enforce the wall-clock cap
                     (kills the process group and removes labeled Docker sandbox containers
                     past the cap).
- `collect <target>` after completion: ingest `strix_runs/**` findings (`vulnerabilities.json`
                     and fallback JSON artifacts) into structured `candidate_findings`
                     (TIER_A `strix_poc_validated` when the finding ships a non-empty PoC/proof,
                     otherwise kept as raw signals only).
- `stop <target>`    kill the process group, remove labeled Docker sandbox containers, and
                     mark the run stopped.

State lives under `--state-dir` (default env BH_STRIX_STATE_DIR or /tmp/bh-strix-state):
per-origin dir -> newest `run-<id>/run.json` {run_id, status, pid, pgid, started, deadline,
cmd_argv, exit_code}. The spawned command writes `exit_code` as its final act, so status/collect
survive harness restarts.

Env knobs:
- BH_STRIX_BIN (default ~/.tools/venvs/strix/bin/strix)
- BH_STRIX_REQUIRE_DOCKER=0 to skip the docker precheck (unit tests/CI)
- BH_STRIX_SKIP_RESOURCE_GUARD=1 to skip host RAM check (unit tests/CI)
- STRIX_LLM (default openai/qwen3.8-flash-next-uncensored-2)
- LLM_API_BASE (default http://127.0.0.1:8080/v1)
- LLM_API_KEY (default local-llama-swap)
- STRIX_API_TYPE (default chat_completions)
- STRIX_SANDBOX_MEM_LIMIT (default 4g)
- STRIX_DOCKER_SANDBOX_NETWORK (optional Docker network for loopback benchmark containers)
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
from urllib.parse import urljoin, urlparse

USER_AGENT_NOTE = "redloom strixctl"
DEFAULT_STRIX_BIN = "~/.tools/venvs/strix/bin/strix"
DEFAULT_STRIX_LLM = "openai/qwen3.8-flash-next-uncensored-2"
DEFAULT_LLM_API_BASE = "http://127.0.0.1:8080/v1"
DEFAULT_LLM_API_KEY = "dummy"
DEFAULT_STRIX_API_TYPE = "chat_completions"
DEFAULT_LLM_PREFLIGHT_TIMEOUT = "120"
DEFAULT_SANDBOX_MEM_LIMIT = "4g"
DEFAULT_STRIX_IMAGE = "ghcr.io/usestrix/strix-sandbox:1.4.2"

FINDING_SEVERITIES = ("critical", "high", "medium", "low", "informational", "info")
POC_KEYS = (
    "poc_script_code",
    "poc_code",
    "poc_http",
    "poc_url",
    "poc_description",
    "poc",
    "http_request",
    "curl",
    "proof",
    "evidence",
)
URL_KEYS = ("endpoint", "url", "affected_asset", "target", "param", "param_location")
TITLE_KEYS = ("title", "name", "summary", "vulnerability")
DESC_KEYS = ("description", "technical_analysis", "impact", "details", "summary", "proof_summary")
SEV_KEYS = ("severity", "risk", "cvss_severity")
STATE_NAME = "run.json"

_FENCE_RE = re.compile(r"^```[^\n`]*\r?\n(.*?)\r?\n?```$", re.DOTALL)
_CURL_RE = re.compile(r"(curl\s+[^\n]+)", re.IGNORECASE)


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
        t = "https://" + t
    p = urlparse(t)
    return f"{p.scheme}://{p.netloc}" if p.netloc else t


def _state_root(state_dir: str) -> Path:
    root = Path(state_dir).expanduser()
    root.mkdir(parents=True, exist_ok=True)
    return root


def _origin_dir(state_dir: str, origin: str) -> Path:
    h = hashlib.sha256(origin.encode("utf-8")).hexdigest()[:12]
    d = _state_root(state_dir) / h
    d.mkdir(parents=True, exist_ok=True)
    return d


def _latest_run(origin_path: Path) -> Path | None:
    runs = sorted(
        (p for p in origin_path.iterdir() if (p / STATE_NAME).exists()),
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
    try:
        os.kill(pid, 0)
        return True
    except (ProcessLookupError, PermissionError):
        return pid != 0 and os.path.exists(f"/proc/{pid}")


def _cleanup_run_containers(run_id: str) -> int:
    """Stop and remove any Docker sandbox containers labeled for this Strix run."""
    if not run_id or os.environ.get("BH_STRIX_REQUIRE_DOCKER", "1") == "0":
        return 0
    if not shutil.which("docker"):
        return 0
    try:
        listing = subprocess.run(
            ["docker", "ps", "-aq", "--filter", f"label=strix-run-id={run_id}"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        if listing.returncode != 0:
            return 0
        cids = [line.strip() for line in listing.stdout.splitlines() if line.strip()]
        if not cids:
            return 0
        subprocess.run(
            ["docker", "rm", "-f", *cids],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        return len(cids)
    except (OSError, subprocess.TimeoutExpired):
        return 0


def _kill_group(state: dict[str, Any]) -> int:
    pgid = int(state.get("pgid") or state.get("pid") or 0)
    if pgid:
        for sig in (signal.SIGTERM, signal.SIGKILL):
            try:
                os.killpg(pgid, sig)
            except (ProcessLookupError, PermissionError):
                pass
            time.sleep(0.3)
            try:
                os.killpg(pgid, 0)
            except (ProcessLookupError, PermissionError):
                break
    return _cleanup_run_containers(str(state.get("run_id") or ""))


def _docker_available() -> bool:
    try:
        r = subprocess.run(["docker", "info"], capture_output=True, timeout=8, check=False)
        return r.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def _docker_image_available(image: str) -> bool:
    try:
        r = subprocess.run(
            ["docker", "image", "inspect", image],
            capture_output=True,
            timeout=8,
            check=False,
        )
        return r.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def _check_resource_guard() -> tuple[bool, str]:
    """Verify host RAM is safe for launching a heavy Strix Docker sandbox."""
    if os.environ.get("BH_STRIX_SKIP_RESOURCE_GUARD", "0") == "1":
        return True, "skipped"
    try:
        from harness.config import ResourceGuardConfig, load_config
        from harness.core.resource_guard import ResourceGuard

        try:
            rg_cfg = load_config().resource_guard
        except Exception:
            rg_cfg = ResourceGuardConfig()
        guard = ResourceGuard(rg_cfg)
        return guard.can_launch_tool("strix")
    except Exception:
        return True, "resource_guard_unavailable"


def _strix_binary(bin_path: str) -> str:
    explicit = Path(bin_path).expanduser()
    if bin_path and bin_path != DEFAULT_STRIX_BIN:
        return str(explicit) if (explicit.exists() and os.access(explicit, os.X_OK)) else ""
    candidates = [
        explicit,
        Path(DEFAULT_STRIX_BIN).expanduser(),
        Path("~/.venvs/strix/bin/strix").expanduser(),
    ]
    for p in candidates:
        if p.exists() and os.access(p, os.X_OK):
            return str(p)
    found = shutil.which("strix")
    return found or ""


def _read_exit_code(run_dir: Path) -> int | None:
    f = run_dir / "exit_code"
    if f.exists():
        try:
            return int(f.read_text(encoding="utf-8").strip())
        except ValueError:
            return -1
    return None


def _has_artifacts(run_dir: Path) -> bool:
    base = run_dir / "strix_runs"
    try:
        return base.exists() and any(base.rglob("*.json"))
    except OSError:
        return False


def _effective_status(run_dir: Path, state: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    """running|completed|failed|stopped|timeout — refreshing run.json from disk truth."""
    status = str(state.get("status", "unknown"))
    if status in ("completed", "failed", "stopped", "timeout"):
        return status, state
    exit_code = _read_exit_code(run_dir)
    pid = int(state.get("pid") or 0)
    if exit_code is not None:
        state["exit_code"] = exit_code
        elapsed = time.time() - float(state.get("started", time.time()))
        # Strix exits 2 for "findings" but ALSO argparse usage errors exit 2: an early exit
        # 2 with no run artifacts is a startup failure, not a successful scan.
        if exit_code == 2 and elapsed < 30 and not _has_artifacts(run_dir):
            state["status"] = "failed"
            state["failure_note"] = (
                "exit 2 before 30s with no strix_runs artifacts (argparse/startup error, not findings)"
            )
        elif exit_code in (0, 2):
            state["status"] = "completed"
        else:
            state["status"] = "failed"
        status = state["status"]
        _save_run(run_dir, state)
    elif pid and not _pid_alive(pid):
        state["status"] = "failed"
        state["exit_code"] = -1
        status = "failed"
        _cleanup_run_containers(str(state.get("run_id") or ""))
        _save_run(run_dir, state)
    elif time.time() > float(state.get("deadline", time.time() + 1e9)):
        cleaned = _kill_group(state)
        state["status"] = "timeout"
        state["containers_cleaned"] = cleaned
        status = "timeout"
        _save_run(run_dir, state)
    return status, state


# ------------------------------------------------------------------ instruction composition


def _load_session_context(session_file: str, session_headers: list[str]) -> tuple[list[str], list[str]]:
    """Load session headers and cookies from CLI flags and optional JSON vault file.

    Returns (header_lines, cookie_lines). Never printed to stdout or stored in run.json.
    """
    headers: list[str] = [h.strip() for h in session_headers if h and ":" in h]
    cookies: list[str] = []
    if session_file:
        p = Path(session_file).expanduser()
        if p.exists():
            try:
                blob = json.loads(p.read_text(encoding="utf-8"))
                if isinstance(blob, dict):
                    raw_headers = blob.get("headers") or {}
                    if isinstance(raw_headers, dict):
                        for k, v in raw_headers.items():
                            if str(k).strip() and str(v).strip():
                                headers.append(f"{k}: {v}")
                    raw_cookies = blob.get("cookies") or []
                    if isinstance(raw_cookies, dict):
                        for k, v in raw_cookies.items():
                            cookies.append(f"{k}={v}")
                    elif isinstance(raw_cookies, list):
                        for item in raw_cookies:
                            if isinstance(item, dict) and item.get("name"):
                                cookies.append(f"{item['name']}={item.get('value', '')}")
                            elif isinstance(item, str) and "=" in item:
                                cookies.append(item.strip())
            except (OSError, json.JSONDecodeError):
                pass
    return headers, cookies


def _compose_instruction_file(run_dir: Path, target: str, a: argparse.Namespace) -> Path | None:
    """Compose a 0600 Strix instruction markdown file combining brief, scope, and session context."""
    sections: list[str] = []

    if a.instruction_file:
        src = Path(a.instruction_file).expanduser()
        if src.exists():
            sections.append(src.read_text(encoding="utf-8", errors="replace").strip())

    if a.instruction:
        sections.append(f"## Operator Instructions\n{a.instruction.strip()}")

    if a.brief_summary:
        sections.append(f"## Bounty Program Brief Summary\n{a.brief_summary.strip()}")

    scope_in = [s.strip() for raw in (a.scope_in or []) for s in raw.split(",") if s.strip()]
    scope_out = [s.strip() for raw in (a.scope_out or []) for s in raw.split(",") if s.strip()]
    if scope_in or scope_out or target:
        lines = [
            "## Strict Scope & Safety Boundaries",
            f"- Primary authorized target: `{target}`",
            "- Stay strictly within authorized scope. Never perform destructive actions (no data deletion, no account takeover of real third-party users, no DoS/flooding).",
            "- Every reported vulnerability MUST include a reproducible proof-of-concept (curl command or Python PoC script) and concrete observed evidence.",
        ]
        if scope_in:
            lines.append("- Explicitly in-scope assets: " + ", ".join(f"`{x}`" for x in scope_in))
        if scope_out:
            lines.append("- Strictly OUT-OF-SCOPE (do NOT touch): " + ", ".join(f"`{x}`" for x in scope_out))
        sections.append("\n".join(lines))

    headers, cookies = _load_session_context(a.session_file, list(a.session_header or []))
    if headers or cookies:
        lines = [
            "## Authenticated Session Context",
            "Use the following authorized test-account credentials when testing authenticated endpoints:",
        ]
        for h in headers:
            lines.append(f"- Header: `{h}`")
        if cookies:
            lines.append("- Cookie: `" + "; ".join(cookies) + "`")
        sections.append("\n".join(lines))

    if not sections:
        return None

    out_path = run_dir / "strix_instruction.md"
    out_path.write_text("\n\n".join(s for s in sections if s) + "\n", encoding="utf-8")
    try:
        os.chmod(out_path, 0o600)
    except OSError:
        pass
    return out_path


# ------------------------------------------------------------------ findings ingestion


def _strip_code_fence(text: str) -> str:
    raw = (text or "").strip()
    m = _FENCE_RE.match(raw)
    return m.group(1).strip() if m else raw


def _extract_reproducible_command(poc: str, asset: str, method: str) -> str:
    """Extract a concrete reproducible command (curl or PoC snippet) from Strix PoC text."""
    clean = _strip_code_fence(poc)
    m = _CURL_RE.search(clean)
    if m:
        return m.group(1).strip()[:1000]
    if clean:
        return clean[:1000]
    verb = method.upper() if method else "GET"
    return f"curl -i -X {verb} '{asset}'" if asset else ""


def _iter_finding_dicts(blob: Any, depth: int = 0):
    if depth > 6:
        return
    if isinstance(blob, dict):
        keys = {k.lower() for k in blob}
        if (keys & {k.lower() for k in TITLE_KEYS}) and (keys & {"severity", "risk", "cvss_severity"}):
            yield blob
        for v in blob.values():
            yield from _iter_finding_dicts(v, depth + 1)
    elif isinstance(blob, list):
        for v in blob:
            yield from _iter_finding_dicts(v, depth + 1)


def _pick(d: dict[str, Any], keys: tuple[str, ...]) -> Any:
    low = {str(k).lower(): v for k, v in d.items()}
    for k in keys:
        v = low.get(k)
        if isinstance(v, (str, int, float)) and str(v).strip():
            return v
    return None


def _poc_of(d: dict[str, Any]) -> str:
    low = {str(k).lower(): v for k, v in d.items()}
    for k in POC_KEYS:
        val = low.get(k)
        if isinstance(val, str) and len(val.strip()) >= 12:
            return _strip_code_fence(val)[:2000]
    for k in POC_KEYS:
        for dk, dv in low.items():
            if k in dk and isinstance(dv, str) and len(dv.strip()) >= 12:
                return _strip_code_fence(dv)[:2000]
    return ""


def _resolve_asset_url(raw_url: str, origin: str) -> str:
    val = (raw_url or "").strip()
    if not val:
        return ""
    if val.startswith("/"):
        return urljoin(origin.rstrip("/") + "/", val.lstrip("/"))
    return val


def _extract_cve_cwe(d: dict[str, Any]) -> str:
    cve = str(_pick(d, ("cve", "cve_id")) or "").strip()
    cwe = str(_pick(d, ("cwe", "cwe_id")) or "").strip()
    if cve and cwe:
        return f"{cve} / {cwe}"
    return cve or cwe or "CWE-unknown"


def _collect_findings(run_dir: Path, origin: str, run_id: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]], int]:
    """Parse strix_runs/** JSON artifacts under the run dir.

    Returns (tier_a_candidates, raw_findings, scanned_files).
    """
    candidates: list[dict[str, Any]] = []
    raw: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str]] = set()
    scanned = 0
    base = run_dir / "strix_runs"
    if not base.exists():
        return candidates, raw, scanned

    all_json = list(base.rglob("*.json"))
    # Prioritize Strix 1.8.0's canonical vulnerabilities.json before auxiliary files.
    all_json.sort(key=lambda p: (0 if p.name == "vulnerabilities.json" else 1, str(p)))

    for f in all_json[:40]:
        scanned += 1
        try:
            if f.stat().st_size > 2_000_000:
                continue
            blob = json.loads(f.read_text(encoding="utf-8", errors="replace"))
        except (OSError, ValueError):
            continue

        for fd in _iter_finding_dicts(blob):
            title = str(_pick(fd, TITLE_KEYS) or "").strip()[:300]
            sev = str(_pick(fd, SEV_KEYS) or "").strip().lower()
            raw_asset = str(_pick(fd, URL_KEYS) or "").strip()
            url = _resolve_asset_url(raw_asset, origin)
            method = str(_pick(fd, ("method", "http_method")) or "").strip().upper()
            desc = str(_pick(fd, DESC_KEYS) or "").strip()[:800]
            impact = str(_pick(fd, ("impact",)) or "").strip()[:400]
            remediation = str(_pick(fd, ("remediation_steps", "remediation")) or "").strip()[:400]
            poc = _poc_of(fd)

            if not title or sev not in FINDING_SEVERITIES or not url:
                continue

            dedupe_key = (title.lower(), url.lower())
            if dedupe_key in seen_keys:
                continue
            seen_keys.add(dedupe_key)

            entry = {
                "title": title,
                "severity": sev.upper(),
                "affected_asset": url,
                "method": method,
                "cve_cwe": _extract_cve_cwe(fd),
                "strix_run_id": run_id,
                "proof_summary": desc or impact or title,
            }
            raw.append(entry)

            summary_text = desc or impact
            if poc and len(summary_text) >= 40:
                candidates.append(
                    {
                        "verifier_type": "strix_poc_validated",
                        "title": f"[strix] {title}",
                        "affected_asset": url,
                        "method": method,
                        "cve_cwe": _extract_cve_cwe(fd),
                        "severity": sev.upper(),
                        "strix_run_id": run_id,
                        "poc_reference": poc,
                        "reproducible_command": _extract_reproducible_command(poc, url, method),
                        "proof_summary": summary_text,
                        "impact": impact,
                        "remediation": remediation,
                    }
                )

    origin_host = urlparse(origin).netloc.lower().rsplit("@", 1)[-1].split(":")[0]
    candidates = [c for c in candidates if _in_scope(c["affected_asset"], origin_host)][:25]
    return candidates, raw[:50], scanned


def _in_scope(url: str, origin_host: str) -> bool:
    """Exact host or subdomain of the scanned origin only (untrusted external JSON).

    Hostname-suffix semantics: notexample.com must NOT pass for example.com, and a
    scheme-less 'evil.com/x' is parsed as a host, not silently treated as same-origin.
    """
    raw = (url or "").strip()
    if not raw:
        return False
    u = raw if "://" in raw else "https://" + raw
    host = urlparse(u).netloc.lower().rsplit("@", 1)[-1].split(":")[0]
    if not host:
        return False
    # Accept Strix's rewritten host.docker.internal when scanning a loopback target
    if origin_host in ("127.0.0.1", "localhost") and host == "host.docker.internal":
        return True
    return host == origin_host or host.endswith("." + origin_host)


# ------------------------------------------------------------------ subcommands


def cmd_start(target: str, a: argparse.Namespace) -> int:
    origin = _origin(target)
    odir = _origin_dir(a.state_dir, origin)
    strix_bin = _strix_binary(a.strix_bin)
    if not strix_bin:
        _emit(
            [],
            [],
            [],
            [],
            {
                "strix_skipped": "binary_missing",
                "reason": (
                    f"strix not installed at {a.strix_bin}; install with "
                    "uv venv --python 3.12 ~/.tools/venvs/strix && "
                    "uv pip install --python ~/.tools/venvs/strix/bin/python strix-agent"
                ),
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
            {"strix_skipped": "resource_guard_blocked", "reason": rg_reason},
        )
        return 0

    require_docker = os.environ.get("BH_STRIX_REQUIRE_DOCKER", "1") != "0"
    if require_docker and not _docker_available():
        _emit(
            [],
            [],
            [],
            [],
            {
                "strix_skipped": "docker_unavailable",
                "reason": "docker info failed — daemon down or user not in docker group",
            },
        )
        return 0

    prev = _latest_run(odir)
    if prev is not None:
        st = _load_run(prev)
        status, st = _effective_status(prev, st)
        if status == "running":
            _emit(
                [],
                [],
                [],
                [],
                {
                    "strix_already_running": st.get("run_id"),
                    "run_dir": str(prev),
                    "elapsed_s": round(time.time() - float(st.get("started", time.time()))),
                },
            )
            return 0

    run_id = f"{time.strftime('%Y%m%d-%H%M%S')}-{os.getpid()}"
    run_dir = odir / f"run-{run_id}"
    run_dir.mkdir(parents=True, exist_ok=True)

    # Compose scope/brief/session context into a 0600 instruction file inside run_dir.
    instruction_path = _compose_instruction_file(run_dir, target, a)

    # NOTE: no `-r` here — real strix maps -r to --resume and hard-errors when combined
    # with -t ("Cannot combine --resume with --target"); fresh scans take no run name.
    argv = [
        strix_bin,
        "-n",
        "-t",
        target,
        "--scan-mode",
        a.scan_mode,
        "--max-turns",
        str(a.max_turns),
    ]
    if a.max_budget > 0:
        argv += ["--max-budget", str(a.max_budget)]
    if a.skills:
        argv += ["--skills", a.skills]
    if instruction_path is not None:
        argv += ["--instruction-file", str(instruction_path)]
    if a.workspace_file:
        argv += ["--workspace-file", a.workspace_file]

    # Pin Strix to local llama-swap unless the operator explicitly configured overrides.
    child_env = dict(os.environ)
    defaults = {
        "LLM_API_BASE": DEFAULT_LLM_API_BASE,
        "STRIX_LLM": DEFAULT_STRIX_LLM,
        "LLM_API_KEY": DEFAULT_LLM_API_KEY,
        "STRIX_API_TYPE": DEFAULT_STRIX_API_TYPE,
        "LLM_PREFLIGHT_TIMEOUT": DEFAULT_LLM_PREFLIGHT_TIMEOUT,
        "STRIX_SANDBOX_MEM_LIMIT": a.mem_limit or DEFAULT_SANDBOX_MEM_LIMIT,
    }
    for k, v in defaults.items():
        if not child_env.get(k):
            child_env[k] = v

    # Tag containers with STRIX_RUN_ID so stop/timeout cleanly removes every sandbox container.
    child_env["STRIX_RUN_ID"] = run_id
    child_env["STRIX_RUN_TYPE"] = "redloom"
    if a.mem_limit:
        child_env["STRIX_SANDBOX_MEM_LIMIT"] = a.mem_limit
    if a.sandbox_network:
        child_env["STRIX_DOCKER_SANDBOX_NETWORK"] = a.sandbox_network

    inner = " ".join(_shq(x) for x in argv)
    out = open(run_dir / "strix.out", "wb")  # noqa: SIM115
    err = open(run_dir / "strix.err", "wb")  # noqa: SIM115
    proc = subprocess.Popen(  # noqa: S602, RUF100
        f"{inner}; echo $? > {_shq(str(run_dir / 'exit_code'))}",
        shell=True,
        cwd=run_dir,
        stdout=out,
        stderr=err,
        start_new_session=True,
        env=child_env,
    )
    state = {
        "run_id": run_id,
        "status": "running",
        "pid": proc.pid,
        "pgid": os.getpgid(proc.pid),
        "started": time.time(),
        "deadline": time.time() + a.wall_clock,
        "cmd_argv": argv,
        "origin": origin,
        "scan_mode": a.scan_mode,
        "max_turns": a.max_turns,
        "llm": child_env["STRIX_LLM"],
        "llm_base": child_env["LLM_API_BASE"],
        "api_type": child_env["STRIX_API_TYPE"],
        "sandbox_mem_limit": child_env["STRIX_SANDBOX_MEM_LIMIT"],
        "sandbox_network": child_env.get("STRIX_DOCKER_SANDBOX_NETWORK", ""),
        "instruction_file": str(instruction_path) if instruction_path else "",
    }
    _save_run(run_dir, state)

    signals: dict[str, Any] = {
        "strix_started": run_id,
        "run_dir": str(run_dir),
        "wall_clock_s": a.wall_clock,
        "llm": child_env["STRIX_LLM"],
        "llm_base": child_env["LLM_API_BASE"],
        "note": USER_AGENT_NOTE,
    }
    if require_docker:
        sandbox_image = child_env.get("STRIX_IMAGE") or DEFAULT_STRIX_IMAGE
        signals["sandbox_image_cached"] = _docker_image_available(sandbox_image)
    _emit([], [], [], [], signals)
    return 0


def _shq(s: str) -> str:
    return "'" + s.replace("'", "'\"'\"'") + "'"


def _report_status(target: str, a: argparse.Namespace, *, ingest: bool) -> int:
    origin = _origin(target)
    odir = _origin_dir(a.state_dir, origin)
    run_dir = _latest_run(odir)
    if run_dir is None:
        _emit([], [], [], [], {"strix_status": "no_run"})
        return 0
    state = _load_run(run_dir)
    status, state = _effective_status(run_dir, state)
    signals: dict[str, Any] = {
        "strix_status": status,
        "run_id": state.get("run_id"),
        "elapsed_s": round(time.time() - float(state.get("started", time.time()))),
        "exit_code": state.get("exit_code"),
    }
    if state.get("failure_note"):
        signals["failure_note"] = state["failure_note"]
    if status == "failed" or (state.get("exit_code") not in (None, 0)):
        err_chunks: list[str] = []
        for fname in ("strix.err", "strix.out"):
            fpath = run_dir / fname
            if fpath.is_file():
                try:
                    txt = fpath.read_text(encoding="utf-8", errors="replace").strip()
                    if txt:
                        err_chunks.append(txt[-600:])
                except OSError:
                    pass
        if err_chunks:
            signals["strix_error"] = "\n".join(err_chunks)[-700:]
    if ingest and (
        status in ("completed", "timeout", "stopped")
        or (status in ("failed", "running") and _has_artifacts(run_dir))
    ):
        candidates, raw, scanned = _collect_findings(run_dir, origin, str(state.get("run_id")))
        signals.update(
            {
                "strix_collected": len(candidates),
                "strix_raw_findings": len(raw),
                "strix_files_scanned": scanned,
                "strix_raw_sample": raw[:5],
            }
        )
        _emit([], [], [], candidates, signals)
        return 0
    _emit([], [], [], [], signals)
    return 0


def cmd_stop(target: str, a: argparse.Namespace) -> int:
    origin = _origin(target)
    odir = _origin_dir(a.state_dir, origin)
    run_dir = _latest_run(odir)
    if run_dir is None:
        _emit([], [], [], [], {"strix_status": "no_run"})
        return 0
    state = _load_run(run_dir)
    status, state = _effective_status(run_dir, state)
    if status != "running":
        cleaned = _cleanup_run_containers(str(state.get("run_id") or ""))
        _emit([], [], [], [], {"strix_status": status, "already_done": True, "containers_cleaned": cleaned})
        return 0
    cleaned = _kill_group(state)
    state["status"] = "stopped"
    state["containers_cleaned"] = cleaned
    _save_run(run_dir, state)
    _emit([], [], [], [], {"strix_stopped": state.get("run_id"), "containers_cleaned": cleaned})
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="strixctl", description=__doc__.split("\n")[0])
    ap.add_argument("subcommand", choices=("start", "status", "collect", "stop"))
    ap.add_argument("target")
    ap.add_argument("--state-dir", default=os.environ.get("BH_STRIX_STATE_DIR", "/tmp/bh-strix-state"))
    ap.add_argument("--strix-bin", default=os.environ.get("BH_STRIX_BIN", DEFAULT_STRIX_BIN))
    ap.add_argument("--scan-mode", default="quick", choices=("quick", "standard", "deep"))
    ap.add_argument("--max-turns", type=int, default=60)
    ap.add_argument(
        "--max-budget",
        type=float,
        default=0.0,
        help="USD cap passed to strix (0 = omit; local models bill 0)",
    )
    ap.add_argument("--skills", default="", help="comma-separated strix skills, e.g. idor,mass_assignment")
    ap.add_argument("--instruction", default="", help="inline custom instructions for Strix")
    ap.add_argument("--instruction-file", default="", help="path to existing instructions file")
    ap.add_argument("--brief-summary", default="", help="bounty brief summary included in Strix instructions")
    ap.add_argument(
        "--scope-in",
        action="append",
        default=[],
        help="explicitly in-scope host/URL pattern (repeatable or comma-separated)",
    )
    ap.add_argument(
        "--scope-out",
        action="append",
        default=[],
        help="explicitly out-of-scope host/URL pattern (repeatable or comma-separated)",
    )
    ap.add_argument(
        "--session-header",
        action="append",
        default=[],
        help="authenticated header 'Name: Value' written only to 0600 instruction file",
    )
    ap.add_argument(
        "--session-file",
        default="",
        help="path to JSON session file ({headers, cookies}) written only to 0600 instruction file",
    )
    ap.add_argument("--workspace-file", default="")
    ap.add_argument(
        "--sandbox-network",
        default=os.environ.get("STRIX_DOCKER_SANDBOX_NETWORK", ""),
        help="optional Docker network for sandbox container (e.g. bh-bench_bench-net)",
    )
    ap.add_argument(
        "--mem-limit",
        default=os.environ.get("STRIX_SANDBOX_MEM_LIMIT", DEFAULT_SANDBOX_MEM_LIMIT),
        help="Docker sandbox memory cap (default 4g)",
    )
    ap.add_argument("--wall-clock", type=float, default=1500.0, help="harness-side kill cap in seconds")
    a = ap.parse_args(argv)
    if a.subcommand == "start":
        return cmd_start(a.target, a)
    if a.subcommand == "stop":
        return cmd_stop(a.target, a)
    return _report_status(a.target, a, ingest=(a.subcommand == "collect"))


if __name__ == "__main__":
    raise SystemExit(main())
