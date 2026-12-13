"""Built-in Strix orchestration control tool (`python3 -m harness.tools.strixctl`).

Strix (github.com/usestrix/strix, Apache-2.0) is an external multi-agent pentest scanner that
runs long (minutes-hours) inside a Docker sandbox — it cannot fit the harness's one-shot
120 s tool contract. This tool is the control plane around it: every subcommand is a fast
(< 5 s) one-shot call, and the actual scan runs detached in the background.

Subcommands (all emit the standard JSON contract: endpoints/params/assets/candidate_findings/
signals; secrets never appear in output):

- `start <target>`   precheck (strix binary + docker), then spawn a detached headless scan
                     (`strix -n -t <target> ...`) per run directory; returns immediately.
                     One concurrent run per origin; a second start is a no-op report.
- `status <target>`  read run state, liveness-check the pid, enforce the wall-clock cap
                     (kills the whole process group past the cap).
- `collect <target>` after completion: ingest `strix_runs/**` findings into
                     candidate_findings (TIER_A `strix_poc_validated` when the finding ships
                     a non-empty PoC/proof, otherwise kept as raw signals only).
- `stop <target>`    kill the process group, mark the run stopped.

State lives under `--state-dir` (default env BH_STRIX_STATE_DIR or /tmp/bh-strix-state):
per-origin dir -> newest `run-<id>/run.json` {run_id, status, pid, pgid, started, deadline,
cmd_argv, exit_code}. The spawned command writes `exit_code` as its final act, so status/collect
survive harness restarts.

Env knobs: BH_STRIX_BIN (default ~/.venvs/strix/bin/strix), BH_STRIX_REQUIRE_DOCKER=0 to skip
the docker precheck (pilots/CI), STRIX_LLM / LLM_API_BASE / LLM_API_KEY passed through untouched
(the harness env layer pins them to the local router).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

USER_AGENT_NOTE = "bounties-hunter strixctl"
FINDING_SEVERITIES = ("critical", "high", "medium", "low", "informational", "info")
POC_KEYS = ("poc", "poc_code", "poc_http", "poc_url", "proof", "evidence", "http_request", "curl")
URL_KEYS = ("url", "affected_asset", "endpoint", "target", "param", "param_location")
TITLE_KEYS = ("title", "name", "summary", "vulnerability")
DESC_KEYS = ("description", "details", "summary", "proof_summary", "impact")
SEV_KEYS = ("severity", "risk", "cvss_severity")
STATE_NAME = "run.json"


def _emit(endpoints: list[str], params: list[str], assets: list[dict], candidates: list[dict], signals: dict) -> None:
    json.dump({"endpoints": endpoints, "params": params, "assets": assets,
               "candidate_findings": candidates, "signals": signals}, sys.stdout, indent=2)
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
    runs = sorted((p for p in origin_path.iterdir() if (p / STATE_NAME).exists()),
                  key=lambda p: p.name, reverse=True)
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


def _kill_group(state: dict[str, Any]) -> None:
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


def _docker_available() -> bool:
    try:
        r = subprocess.run(["docker", "info"], capture_output=True, timeout=8)
        return r.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def _strix_binary(bin_path: str) -> str:
    import shutil

    candidates = [
        Path(bin_path).expanduser(),
        Path("~/.tools/venvs/strix/bin/strix").expanduser(),
        Path("~/.venvs/strix/bin/strix").expanduser(),
    ]
    for p in candidates:
        if p.exists():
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
            state["failure_note"] = "exit 2 before 30s with no strix_runs artifacts (argparse/startup error, not findings)"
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
        _save_run(run_dir, state)
    elif time.time() > float(state.get("deadline", time.time() + 1e9)):
        _kill_group(state)
        state["status"] = "timeout"
        status = "timeout"
        _save_run(run_dir, state)
    return status, state


# ------------------------------------------------------------------ findings ingestion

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


def _pick(d: dict, keys: tuple[str, ...]) -> Any:
    low = {str(k).lower(): v for k, v in d.items()}
    for k in keys:
        v = low.get(k)
        if isinstance(v, (str, int, float)) and str(v).strip():
            return v
    return None


def _poc_of(d: dict) -> str:
    for k in POC_KEYS:
        for dk, dv in d.items():
            if k in str(dk).lower() and isinstance(dv, str) and len(dv.strip()) >= 12:
                return dv.strip()[:2000]
    return ""


def _collect_findings(run_dir: Path, origin: str, run_id: str) -> tuple[list[dict], list[dict], int]:
    """Parse strix_runs/** JSON artifacts under the run dir. Returns (tier_a candidates, raw, scanned_files)."""
    candidates: list[dict] = []
    raw: list[dict] = []
    scanned = 0
    base = run_dir / "strix_runs"
    files = list(base.rglob("*.json")) if base.exists() else []
    for f in files[:40]:
        scanned += 1
        try:
            if f.stat().st_size > 2_000_000:
                continue
            blob = json.loads(f.read_text(encoding="utf-8", errors="replace"))
        except (OSError, ValueError):  # ValueError covers JSONDecodeError: partial files from killed runs
            continue
        for fd in _iter_finding_dicts(blob):
            title = str(_pick(fd, TITLE_KEYS) or "").strip()[:300]
            sev = str(_pick(fd, SEV_KEYS) or "").strip().lower()
            url = str(_pick(fd, URL_KEYS) or "").strip()
            desc = str(_pick(fd, DESC_KEYS) or "").strip()[:600]
            poc = _poc_of(fd)
            if not title or sev not in FINDING_SEVERITIES or not url:
                continue
            entry = {
                "title": title, "severity": sev.upper(), "affected_asset": url,
                "strix_run_id": run_id, "proof_summary": desc or title,
            }
            raw.append(entry)
            if poc and len(desc) >= 40:
                candidates.append({
                    "verifier_type": "strix_poc_validated",
                    "title": f"[strix] {title}",
                    "affected_asset": url,
                    "cve_cwe": "CWE-unknown",
                    "severity": sev.upper(),
                    "strix_run_id": run_id,
                    "poc_reference": poc,
                    "proof_summary": desc,
                })
    origin_host = urlparse(origin).netloc.lower()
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
    return host == origin_host or host.endswith("." + origin_host)


# ------------------------------------------------------------------ subcommands

def cmd_start(target: str, a: argparse.Namespace) -> int:
    origin = _origin(target)
    odir = _origin_dir(a.state_dir, origin)
    strix_bin = _strix_binary(a.strix_bin)
    if not strix_bin:
        _emit([], [], [], [], {"strix_skipped": "binary_missing",
                               "reason": f"strix not installed at {a.strix_bin}; pip install strix-agent into a venv"})
        return 0
    if os.environ.get("BH_STRIX_REQUIRE_DOCKER", "1") != "0" and not _docker_available():
        _emit([], [], [], [], {"strix_skipped": "docker_unavailable",
                               "reason": "docker info failed — daemon down or user not in docker group"})
        return 0
    prev = _latest_run(odir)
    if prev is not None:
        st = _load_run(prev)
        status, st = _effective_status(prev, st)
        if status == "running":
            _emit([], [], [], [], {"strix_already_running": st.get("run_id"),
                                   "run_dir": str(prev), "elapsed_s": round(time.time() - float(st.get("started", time.time())))})
            return 0
    run_id = f"{time.strftime('%Y%m%d-%H%M%S')}-{os.getpid()}"  # pid avoids same-second dir reuse
    run_dir = odir / f"run-{run_id}"
    run_dir.mkdir(parents=True, exist_ok=True)
    # NOTE: no `-r` here — real strix maps -r to --resume and hard-errors when combined
    # with -t ("Cannot combine --resume with --target"); fresh scans take no run name.
    argv = [strix_bin, "-n", "-t", target, "--scan-mode", a.scan_mode,
            "--max-turns", str(a.max_turns)]
    if a.max_budget > 0:
        argv += ["--max-budget", str(a.max_budget)]
    if a.skills:
        argv += ["--skills", a.skills]
    if a.instruction_file:
        argv += ["--instruction-file", a.instruction_file]
    if a.workspace_file:
        argv += ["--workspace-file", a.workspace_file]
    # Pin Strix to the local router unless the operator already configured a provider
    # (empty strings count as unset).
    child_env = dict(os.environ)
    defaults = {"LLM_API_BASE": "http://127.0.0.1:8080/v1",
                "STRIX_LLM": "openai/qwen3.8-flash-next-uncensored",
                "LLM_API_KEY": "dummy"}  # router needs no key; never a paid one
    for k, v in defaults.items():
        if not child_env.get(k):
            child_env[k] = v
    # wrapper records the exit code as the run's final act; survives harness restarts.
    inner = " ".join(_shq(x) for x in argv)
    out = open(run_dir / "strix.out", "wb")  # noqa: SIM115
    err = open(run_dir / "strix.err", "wb")  # noqa: SIM115
    proc = subprocess.Popen(  # noqa: S602, RUF100
        f"{inner}; echo $? > {_shq(str(run_dir / 'exit_code'))}",
        shell=True, cwd=run_dir, stdout=out, stderr=err, start_new_session=True, env=child_env,
    )
    state = {"run_id": run_id, "status": "running", "pid": proc.pid, "pgid": os.getpgid(proc.pid),
             "started": time.time(), "deadline": time.time() + a.wall_clock,
             "cmd_argv": argv, "origin": origin, "scan_mode": a.scan_mode, "max_turns": a.max_turns,
             "llm": child_env["STRIX_LLM"], "llm_base": child_env["LLM_API_BASE"]}
    _save_run(run_dir, state)
    _emit([], [], [], [], {"strix_started": run_id, "run_dir": str(run_dir),
                           "wall_clock_s": a.wall_clock, "note": USER_AGENT_NOTE})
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
    signals: dict[str, Any] = {"strix_status": status, "run_id": state.get("run_id"),
                               "elapsed_s": round(time.time() - float(state.get("started", time.time()))),
                               "exit_code": state.get("exit_code")}
    candidates: list[dict] = []
    if ingest and status in ("completed", "timeout", "stopped"):
        candidates, raw, scanned = _collect_findings(run_dir, origin, str(state.get("run_id")))
        signals.update({"strix_collected": len(candidates), "strix_raw_findings": len(raw),
                        "strix_files_scanned": scanned, "strix_raw_sample": raw[:5]})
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
    status, state = _effective_status(run_dir, state)  # refresh from disk truth first:
    # a finished-but-unpolled run must not be relabelled "stopped" (collect would lose it)
    if status != "running":
        _emit([], [], [], [], {"strix_status": status, "already_done": True})
        return 0
    _kill_group(state)
    state["status"] = "stopped"
    _save_run(run_dir, state)
    _emit([], [], [], [], {"strix_stopped": state.get("run_id")})
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="tier2_strix", description=__doc__.split("\n")[0])
    ap.add_argument("subcommand", choices=("start", "status", "collect", "stop"))
    ap.add_argument("target")
    ap.add_argument("--state-dir", default=os.environ.get("BH_STRIX_STATE_DIR", "/tmp/bh-strix-state"))
    ap.add_argument("--strix-bin", default=os.environ.get("BH_STRIX_BIN", "~/.venvs/strix/bin/strix"))
    ap.add_argument("--scan-mode", default="quick", choices=("quick", "standard", "deep"))
    ap.add_argument("--max-turns", type=int, default=60)
    ap.add_argument("--max-budget", type=float, default=0.0, help="USD cap passed to strix (0 = omit; local models bill 0)")
    ap.add_argument("--skills", default="", help="comma-separated strix skills, e.g. idor,mass_assignment")
    ap.add_argument("--instruction-file", default="")
    ap.add_argument("--workspace-file", default="")
    ap.add_argument("--wall-clock", type=float, default=1500.0, help="harness-side kill cap in seconds")
    a = ap.parse_args(argv)
    if a.subcommand == "start":
        return cmd_start(a.target, a)
    if a.subcommand == "stop":
        return cmd_stop(a.target, a)
    return _report_status(a.target, a, ingest=(a.subcommand == "collect"))


if __name__ == "__main__":
    raise SystemExit(main())
