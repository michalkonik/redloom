"""Deterministic tests for the Strix orchestration lane (strixctl + adapter + verifier + wiring)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path

from harness.core.verifiers import DeterministicVerifier
from harness.models import FindingTier, Severity, StructuredToolResult

REPO = Path(__file__).resolve().parents[1]
ORIGIN = "http://nowhere.invalid"

FAKE_STRIX = """#!/bin/bash
RUNDIR="$(pwd)"
echo "$LLM_API_BASE|$STRIX_LLM|$LLM_API_KEY" > "$RUNDIR/env.txt"
if [ -n "$FAKE_SLEEP" ]; then sleep "$FAKE_SLEEP"; fi
mkdir -p "$RUNDIR/strix_runs/fake"
cat > "$RUNDIR/strix_runs/fake/findings.json" <<'JSON'
{"findings":[
 {"title":"IDOR on /api/orders/{id}","severity":"high","url":"http://nowhere.invalid/api/orders/1",
  "description":"Second identity read the foreign order object by enumerating numeric ids; full PII disclosed.",
  "poc":"GET /api/orders/42 HTTP/1.1\\r\\nHost: nowhere.invalid\\r\\nAuthorization: Bearer userB"},
 {"title":"Cross-domain decoy","severity":"high","url":"http://notnowhere.invalid/api",
  "description":"Host contains the origin label as substring but is a different domain entirely.",
  "poc":"GET /api HTTP/1.1\\r\\nHost: notnowhere.invalid"},
 {"title":"Schemeless decoy","severity":"high","url":"evil.com/y",
  "description":"Scheme-less external asset that must not pass the same-origin filter either.",
  "poc":"GET /y HTTP/1.1\\r\\nHost: evil.com"},
 {"title":"Banner disclosure","severity":"info","url":"http://nowhere.invalid/",
  "description":"Server header leaked a version."}
]}
JSON
exit 2
"""


def _fake_bin(tmp_path: Path, sleep: str = "") -> str:
    p = tmp_path / "strix"
    p.write_text(FAKE_STRIX, encoding="utf-8")
    p.chmod(0o755)
    if sleep:
        p.write_text(FAKE_STRIX.replace('if [ -n "$FAKE_SLEEP" ]', f'FAKE_SLEEP={sleep}\nif [ -n "$FAKE_SLEEP" ]'), encoding="utf-8")
        p.chmod(0o755)
    return str(p)


def _ctl(*args: str, env: dict[str, str] | None = None) -> dict:
    proc = subprocess.run(
        [sys.executable, "-m", "harness.tools.strixctl", *args],
        cwd=REPO, capture_output=True, text=True, timeout=30,
        env={**os.environ, "BH_STRIX_REQUIRE_DOCKER": "0", **(env or {})},
    )
    assert proc.returncode == 0, proc.stderr
    return json.loads(proc.stdout)


def _wait_status(target_args, want: str, state: dict, timeout: float = 10.0) -> dict:
    deadline = time.time() + timeout
    while time.time() < deadline:
        out = _ctl("status", ORIGIN, "--state-dir", state["dir"], env=state["env"])
        if out["signals"]["strix_status"] == want:
            return out
        time.sleep(0.2)
    raise AssertionError(f"never reached {want}: last={out}")


def _state(tmp_path: Path, sleep: str = "") -> dict:
    d = tmp_path / "state"
    # blank the LLM env so the tool's local-router pinning is deterministic in tests.
    # The RAM guard is host state, not product state: without this the lifecycle tests
    # silently turn into `strix_skipped: resource_guard_blocked` on a busy dev box.
    return {"dir": str(d), "env": {"BH_STRIX_BIN": _fake_bin(tmp_path, sleep),
                                   "BH_STRIX_SKIP_RESOURCE_GUARD": "1",
                                   "LLM_API_BASE": "", "STRIX_LLM": "", "LLM_API_KEY": ""}}


# ---------------------------------------------------------------- lifecycle

def test_start_status_collect_lifecycle(tmp_path: Path) -> None:
    st = _state(tmp_path, sleep="2")
    out = _ctl("start", ORIGIN, "--state-dir", st["dir"], env=st["env"])
    assert "strix_started" in out["signals"]
    run_dir = Path(out["signals"]["run_dir"])
    assert (run_dir / "run.json").exists()
    # second start while running is a no-op report, not a double scan
    again = _ctl("start", ORIGIN, "--state-dir", st["dir"], env=st["env"])
    assert again["signals"].get("strix_already_running") == out["signals"]["strix_started"]
    done = _wait_status((ORIGIN,), "completed", st)
    assert done["signals"]["exit_code"] == 2  # findings exit code counts as completed
    # child env is pinned to the local router (no paid key)
    base, llm, key = (run_dir / "env.txt").read_text().strip().split("|")
    assert base == "http://127.0.0.1:8080/v1" and llm.startswith("openai/") and key == "dummy"
    col = _ctl("collect", ORIGIN, "--state-dir", st["dir"], env=st["env"])
    cands = col["candidate_findings"]
    assert len(cands) == 1  # only the PoC-backed high finding ON the scanned origin
    # scope filter: substring-trap host and schemeless external host are raw-only
    raw_assets = {r["affected_asset"] for r in col["signals"]["strix_raw_sample"]}
    assert "http://notnowhere.invalid/api" in raw_assets and "evil.com/y" in raw_assets
    assert all("notnowhere" not in c["affected_asset"] and "evil.com" not in c["affected_asset"] for c in cands)
    c = cands[0]
    assert c["verifier_type"] == "strix_poc_validated" and c["severity"] == "HIGH"
    assert c["affected_asset"].startswith(ORIGIN) and c["strix_run_id"]
    assert c["poc_reference"] and len(c["proof_summary"]) >= 40
    # info-severity raw finding is kept as a signal, never a TIER_A candidate
    assert col["signals"]["strix_raw_findings"] == 4
    raw_titles = {r["title"] for r in col["signals"]["strix_raw_sample"]}
    assert "Banner disclosure" in raw_titles


def test_start_argv_matches_real_cli_contract(tmp_path: Path) -> None:
    """Regression: real strix maps -r to --resume and rejects it with -t (argparse exit 2)."""
    st = _state(tmp_path)
    out = _ctl("start", ORIGIN, "--state-dir", st["dir"], env=st["env"])
    argv = json.loads((Path(out["signals"]["run_dir"]) / "run.json").read_text())["cmd_argv"]
    assert "-r" not in argv and "-t" in argv and "--resume" not in argv
    assert argv[1:3] == ["-n", "-t"]


def test_early_exit2_without_artifacts_is_failed(tmp_path: Path) -> None:
    """argparse usage errors also exit 2 — without artifacts and <30s they must not read as completed."""
    p = tmp_path / "strix"
    p.write_text("#!/bin/bash\nexit 2\n", encoding="utf-8")
    p.chmod(0o755)
    env = {"BH_STRIX_BIN": str(p), "BH_STRIX_SKIP_RESOURCE_GUARD": "1",
           "LLM_API_BASE": "", "STRIX_LLM": "", "LLM_API_KEY": ""}
    out = _ctl("start", ORIGIN, "--state-dir", str(tmp_path / "s"), env=env)
    _ctl("stop", ORIGIN, "--state-dir", str(tmp_path / "s"), env=env)  # stop is already_done-safe; forces refresh
    fin = _ctl("status", ORIGIN, "--state-dir", str(tmp_path / "s"), env=env)
    assert fin["signals"]["strix_status"] == "failed" and fin["signals"]["exit_code"] == 2


def test_stop_after_completion_keeps_collectible(tmp_path: Path) -> None:
    st = _state(tmp_path, sleep="2")
    out = _ctl("start", ORIGIN, "--state-dir", st["dir"], env=st["env"])
    _wait_status((ORIGIN,), "completed", st)  # poll first, as the planner loop does
    stop = _ctl("stop", ORIGIN, "--state-dir", st["dir"], env=st["env"])
    assert stop["signals"]["already_done"] is True and stop["signals"]["strix_status"] == "completed"
    col = _ctl("collect", ORIGIN, "--state-dir", st["dir"], env=st["env"])
    assert len(col["candidate_findings"]) == 1  # stop never destroyed ingestability


def test_stop_kills_run(tmp_path: Path) -> None:
    st = _state(tmp_path, sleep="30")
    out = _ctl("start", ORIGIN, "--state-dir", st["dir"], env=st["env"])
    run_dir = Path(out["signals"]["run_dir"])

    stop = _ctl("stop", ORIGIN, "--state-dir", st["dir"], env=st["env"])
    assert "strix_stopped" in stop["signals"]
    time.sleep(0.5)
    fin = _ctl("status", ORIGIN, "--state-dir", st["dir"], env=st["env"])
    assert fin["signals"]["strix_status"] == "stopped"
    # stopping a finished run is an idempotent report
    again = _ctl("stop", ORIGIN, "--state-dir", st["dir"], env=st["env"])
    assert again["signals"].get("already_done") is True


def test_wall_clock_timeout(tmp_path: Path) -> None:
    st = _state(tmp_path, sleep="30")
    out = _ctl("start", ORIGIN, "--state-dir", st["dir"], "--wall-clock", "1", env=st["env"])
    assert "strix_started" in out["signals"]
    time.sleep(1.6)
    fin = _ctl("status", ORIGIN, "--state-dir", st["dir"], env=st["env"])
    assert fin["signals"]["strix_status"] == "timeout"


def test_graceful_degradation(tmp_path: Path) -> None:
    # binary missing
    out = _ctl("start", ORIGIN, "--state-dir", str(tmp_path / "s"), "--strix-bin", str(tmp_path / "nope"))
    assert out["signals"]["strix_skipped"] == "binary_missing"
    # docker precheck failure (bogus docker on PATH)
    fakebin = tmp_path / "bin"
    fakebin.mkdir()
    (fakebin / "strix").write_text("#!/bin/bash\nexit 0\n")
    (fakebin / "strix").chmod(0o755)
    (tmp_path / "docker").write_text("#!/bin/bash\nexit 1\n")
    (tmp_path / "docker").chmod(0o755)
    out = _ctl("start", ORIGIN, "--state-dir", str(tmp_path / "s2"),
               env={"BH_STRIX_BIN": str(fakebin / "strix"),
                    "BH_STRIX_SKIP_RESOURCE_GUARD": "1",
                    "BH_STRIX_REQUIRE_DOCKER": "1", "PATH": f"{tmp_path}"})
    assert out["signals"]["strix_skipped"] == "docker_unavailable"
    # status with no run at all
    out = _ctl("status", ORIGIN, "--state-dir", str(tmp_path / "s3"), env={"BH_STRIX_BIN": str(fakebin / "strix")})
    assert out["signals"]["strix_status"] == "no_run"


# ---------------------------------------------------------------- verifier

def _tool_result(stdout: str = "{}") -> StructuredToolResult:
    return StructuredToolResult(tool_name="strixctl", target=ORIGIN, args=["collect"], exit_code=0,
                                duration_s=1.0, raw_stdout=stdout, raw_stderr="")


def test_verifier_strix_gate() -> None:
    v = DeterministicVerifier()
    res = _tool_result()
    good = {"verifier_type": "strix_poc_validated", "title": "[strix] IDOR", "affected_asset": ORIGIN + "/x",
            "severity": "HIGH", "strix_run_id": "r1", "poc_reference": "GET /x HTTP/1.1 body marker",
            "proof_summary": "x" * 50}
    f = v.verify_candidate(good, res)
    assert f is not None and f.tier == FindingTier.TIER_A and f.severity == Severity.HIGH
    for bad in (dict(good, poc_reference=""), dict(good, poc_reference="tiny"),
                dict(good, proof_summary="short"), dict(good, strix_run_id=""),
                dict(good, severity="INFO")):
        assert v.verify_candidate(bad, res) is None, bad


# ---------------------------------------------------------------- wiring

def test_registry_and_planner_wiring() -> None:
    from harness.adapters.registry import AdapterRegistry
    reg = AdapterRegistry()
    assert reg.get("strixctl").layer == "deep_exploit"
    assert reg.get("strix") is reg.get("strixctl")  # legacy 120s-killed sub-harness entry removed
    from harness.core.coverage import AREA_BY_KEY
    assert "deep-exploitation" in AREA_BY_KEY
    from harness.core.planner import TECHNIQUE_TIERS
    tiers = TECHNIQUE_TIERS["deep_exploit"]
    assert any("start" in t[1] for t in tiers) and any("collect" in t[1] for t in tiers)
    from harness.core.autoresearch import ALL_ASSESSMENT_LAYERS
    assert "deep_exploit" in ALL_ASSESSMENT_LAYERS


def test_adapter_parses_control_output(tmp_path: Path) -> None:
    """The adapter path used by the executor: args order is [subcommand] + target appended."""
    from harness.adapters.strix import StrixCtlAdapter
    st = _state(tmp_path)
    ad = StrixCtlAdapter()
    assert ad.binary_available() is False or any(
        p.exists()
        for p in (
            Path(os.environ.get("BH_STRIX_BIN", "~/.tools/venvs/strix/bin/strix")).expanduser(),
            Path("~/.tools/venvs/strix/bin/strix").expanduser(),
            Path("~/.venvs/strix/bin/strix").expanduser(),
        )
    )
    # direct module call exactly as BuiltinProbeAdapter.run builds it (args then target)
    proc = subprocess.run([sys.executable, "-m", ad.module, "status", ORIGIN, "--state-dir", st["dir"]],
                          cwd=REPO, capture_output=True, text=True, timeout=20,
                          env={**os.environ, **st["env"], "BH_STRIX_REQUIRE_DOCKER": "0"})
    assert json.loads(proc.stdout)["signals"]["strix_status"] == "no_run"


# ---------------------------------------------------------------- TASK-04 hardening tests

import stat
from harness.adapters.strix import StrixCtlAdapter
from harness.config import ResourceGuardConfig
from harness.core.host_doctor import HostDiagnosis, clear_probe_cache
from harness.core.onboarding import OnboardingOrchestrator
from harness.core.resource_guard import ResourceGuard
from harness.tools import strixctl


def _make_executable(path: Path, body: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return path


def test_strix_adapter_build_command_preserves_subcommand_flags_and_local_llm(tmp_path: Path) -> None:
    fake_bin = _make_executable(
        tmp_path / "venvs" / "strix" / "bin" / "strix",
        "#!/bin/sh\necho 'usage: strix'\nexit 0\n",
    )
    adapter = StrixCtlAdapter()
    cmd, env = adapter.build_command(
        "http://127.0.0.1:18082",
        [
            "start",
            "--scan-mode",
            "standard",
            "--max-turns",
            "90",
            "--skills",
            "idor,mass_assignment",
            "--brief-summary",
            "Test Juice Shop",
            "--scope-in",
            "127.0.0.1:18082",
            "--hallucinated-flag",
            "ignored",
        ],
        tools_root=tmp_path,
        env_overrides={
            "OPENAI_API_BASE": "http://127.0.0.1:8080/v1",
            "OPENAI_API_KEY": "local-llama-swap",
            "HARNESS_LLM_MODEL": "qwen3.8-flash-next-uncensored-2",
            "KALI_MEM_LIMIT": "6g",
        },
    )

    assert cmd[:5] == [sys.executable, "-m", "harness.tools.strixctl", "start", "http://127.0.0.1:18082"]
    assert "--scan-mode" in cmd and "standard" in cmd
    assert "--max-turns" in cmd and "90" in cmd
    assert "--skills" in cmd and "idor,mass_assignment" in cmd
    assert "--brief-summary" in cmd and "Test Juice Shop" in cmd
    assert "--scope-in" in cmd and "127.0.0.1:18082" in cmd
    assert "--hallucinated-flag" not in cmd

    assert env["STRIX_LLM"] == "openai/qwen3.8-flash-next-uncensored-2"
    assert env["LLM_API_BASE"] == "http://127.0.0.1:8080/v1"
    assert env["LLM_API_KEY"] == "local-llama-swap"
    assert env["STRIX_API_TYPE"] == "chat_completions"
    assert env["STRIX_SANDBOX_MEM_LIMIT"] == "6g"
    assert env["BH_STRIX_BIN"] == str(fake_bin)
    assert adapter.role_key == "strix"
    assert adapter.is_heavy is True


def test_strix_adapter_binary_available_rejects_empty_and_broken_venvs(tmp_path: Path, monkeypatch) -> None:
    clear_probe_cache()
    monkeypatch.delenv("BH_STRIX_BIN", raising=False)
    monkeypatch.setattr("shutil.which", lambda _name: None)
    # Keep resolution hermetic: the ~/.venvs/strix fallback must not see a real install on the dev host.
    monkeypatch.setenv("HOME", str(tmp_path / "fakehome"))

    adapter = StrixCtlAdapter()
    # Empty venv (only python, no strix binary)
    _make_executable(tmp_path / "venvs" / "strix" / "bin" / "python", "#!/bin/sh\nexit 0\n")
    assert adapter.binary_available(tools_root=tmp_path) is False

    # Broken strix binary (Traceback / ModuleNotFoundError)
    strix_bin = _make_executable(
        tmp_path / "venvs" / "strix" / "bin" / "strix",
        "#!/bin/sh\necho 'ModuleNotFoundError: No module named litellm' >&2\nexit 1\n",
    )
    clear_probe_cache()
    assert adapter.binary_available(tools_root=tmp_path) is False

    # Healthy strix binary
    _make_executable(strix_bin, "#!/bin/sh\necho 'usage: strix [-h]'\nexit 0\n")
    clear_probe_cache()
    assert adapter.binary_available(tools_root=tmp_path) is True


def test_strixctl_end_to_end_start_status_collect_and_secret_redaction(tmp_path: Path) -> None:
    """Fake Strix writes Strix 1.8.0 vulnerabilities.json; verify instruction 0600, redaction, and parsing."""
    fake_strix = _make_executable(
        tmp_path / "bin" / "fake_strix",
        """#!/usr/bin/env python3
import json, os, pathlib, sys

out_dir = pathlib.Path.cwd() / "strix_runs" / "juice-run-1"
out_dir.mkdir(parents=True, exist_ok=True)

# Record received env & argv for test assertions (excluding secrets)
(out_dir / "meta.json").write_text(json.dumps({
    "argv": sys.argv[1:],
    "STRIX_LLM": os.environ.get("STRIX_LLM"),
    "LLM_API_BASE": os.environ.get("LLM_API_BASE"),
    "STRIX_API_TYPE": os.environ.get("STRIX_API_TYPE"),
    "STRIX_RUN_ID": os.environ.get("STRIX_RUN_ID"),
    "STRIX_SANDBOX_MEM_LIMIT": os.environ.get("STRIX_SANDBOX_MEM_LIMIT"),
}))

vulns = [
    {
        "id": "vuln-001",
        "title": "Unauthenticated BOLA on User Basket Endpoint",
        "severity": "high",
        "endpoint": "/rest/basket/2",
        "method": "GET",
        "cwe": "CWE-639",
        "description": "Authenticated user A can retrieve another user's shopping basket by changing the numeric basket ID without server-side ownership checks.",
        "impact": "Full disclosure of other users' basket items and order metadata.",
        "poc_script_code": "```bash\\ncurl -s -H 'Authorization: Bearer testtoken' http://127.0.0.1:18082/rest/basket/2\\n```",
        "remediation_steps": "Enforce basket.UserId == req.user.id before returning basket records."
    },
    {
        "id": "vuln-002",
        "title": "Out-Of-Scope Third-Party Finding",
        "severity": "critical",
        "endpoint": "https://evil-third-party.example/admin",
        "method": "GET",
        "description": "This finding belongs to an out-of-scope host and must be filtered out by strixctl.",
        "poc_script_code": "curl -s https://evil-third-party.example/admin"
    }
]
(out_dir / "vulnerabilities.json").write_text(json.dumps(vulns, indent=2))
sys.exit(2)
""",
    )

    session_file = tmp_path / "session.json"
    session_file.write_text(
        json.dumps(
            {
                "headers": {"Authorization": "Bearer super-secret-jwt-token"},
                "cookies": [{"name": "sid", "value": "cookie-secret-123"}],
            }
        ),
        encoding="utf-8",
    )

    state_dir = tmp_path / "state"
    env = dict(os.environ)
    env.update(
        {
            "BH_STRIX_BIN": str(fake_strix),
            "BH_STRIX_STATE_DIR": str(state_dir),
            "BH_STRIX_REQUIRE_DOCKER": "0",
            "BH_STRIX_SKIP_RESOURCE_GUARD": "1",
            "STRIX_LLM": "openai/qwen3.8-flash-next-uncensored-2",
            "LLM_API_BASE": "http://127.0.0.1:8080/v1",
        }
    )

    start_proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "harness.tools.strixctl",
            "start",
            "http://127.0.0.1:18082",
            "--scan-mode",
            "quick",
            "--max-turns",
            "10",
            "--brief-summary",
            "Focus on BOLA/IDOR in Juice Shop",
            "--scope-in",
            "127.0.0.1:18082",
            "--scope-out",
            "evil-third-party.example",
            "--session-file",
            str(session_file),
            "--session-header",
            "X-Test-Account: account-a-secret",
        ],
        capture_output=True,
        text=True,
        env=env,
        timeout=15,
        check=True,
    )
    assert "super-secret-jwt-token" not in start_proc.stdout
    assert "account-a-secret" not in start_proc.stdout
    start_data = json.loads(start_proc.stdout)
    run_id = start_data["signals"]["strix_started"]
    run_dir = Path(start_data["signals"]["run_dir"])

    # Verify 0600 instruction file was created and contains scope + brief + session context
    instr_path = run_dir / "strix_instruction.md"
    assert instr_path.exists()
    assert stat.S_IMODE(instr_path.stat().st_mode) == 0o600
    instr_text = instr_path.read_text(encoding="utf-8")
    assert "Focus on BOLA/IDOR in Juice Shop" in instr_text
    assert "evil-third-party.example" in instr_text
    assert "Bearer super-secret-jwt-token" in instr_text
    assert "sid=cookie-secret-123" in instr_text
    assert "X-Test-Account: account-a-secret" in instr_text

    # Ensure run.json never leaks secrets
    run_json_text = (run_dir / "run.json").read_text(encoding="utf-8")
    assert "super-secret-jwt-token" not in run_json_text
    assert "account-a-secret" not in run_json_text

    # Wait briefly for detached fake_strix to finish
    for _ in range(30):
        if (run_dir / "exit_code").exists():
            break
        time.sleep(0.1)
    assert (run_dir / "exit_code").exists()

    meta = json.loads((run_dir / "strix_runs" / "juice-run-1" / "meta.json").read_text(encoding="utf-8"))
    assert meta["STRIX_LLM"] == "openai/qwen3.8-flash-next-uncensored-2"
    assert meta["LLM_API_BASE"] == "http://127.0.0.1:8080/v1"
    assert meta["STRIX_API_TYPE"] == "chat_completions"
    assert meta["STRIX_RUN_ID"] == run_id
    assert "--instruction-file" in meta["argv"]

    # Collect findings
    collect_proc = subprocess.run(
        [sys.executable, "-m", "harness.tools.strixctl", "collect", "http://127.0.0.1:18082"],
        capture_output=True,
        text=True,
        env=env,
        timeout=15,
        check=True,
    )
    collect_data = json.loads(collect_proc.stdout)
    assert collect_data["signals"]["strix_status"] == "completed"
    assert collect_data["signals"]["strix_collected"] == 1
    candidates = collect_data["candidate_findings"]
    assert len(candidates) == 1
    c = candidates[0]
    assert c["verifier_type"] == "strix_poc_validated"
    assert c["title"] == "[strix] Unauthenticated BOLA on User Basket Endpoint"
    assert c["affected_asset"] == "http://127.0.0.1:18082/rest/basket/2"
    assert c["method"] == "GET"
    assert c["cve_cwe"] == "CWE-639"
    assert c["severity"] == "HIGH"
    assert c["reproducible_command"].startswith("curl -s -H")
    assert "```" not in c["poc_reference"]


def test_strixctl_blocks_launch_when_resource_guard_denies(tmp_path: Path, monkeypatch, capsys) -> None:
    fake_bin = _make_executable(tmp_path / "strix", "#!/bin/sh\nexit 0\n")
    monkeypatch.setattr(
        strixctl,
        "_check_resource_guard",
        lambda: (False, "ResourceGuard ORANGE (1.5 GB free): heavy tool 'strix' deferred"),
    )
    monkeypatch.setenv("BH_STRIX_REQUIRE_DOCKER", "0")
    rc = strixctl.main(
        [
            "start",
            "http://127.0.0.1:18082",
            "--state-dir",
            str(tmp_path / "state"),
            "--strix-bin",
            str(fake_bin),
        ]
    )
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["signals"]["strix_skipped"] == "resource_guard_blocked"
    assert "ORANGE" in payload["signals"]["reason"]


def test_strixctl_stop_cleans_up_labeled_docker_containers(tmp_path: Path, monkeypatch, capsys) -> None:
    fake_sleeper = _make_executable(
        tmp_path / "fake_strix",
        "#!/bin/sh\nsleep 30\n",
    )
    cleaned_run_ids: list[str] = []
    monkeypatch.setattr(strixctl, "_check_resource_guard", lambda: (True, "OK"))
    monkeypatch.setattr(
        strixctl,
        "_cleanup_run_containers",
        lambda rid: (cleaned_run_ids.append(rid) or 1),
    )
    monkeypatch.setenv("BH_STRIX_REQUIRE_DOCKER", "0")

    state_dir = str(tmp_path / "state")
    strixctl.main(["start", "http://127.0.0.1:18082", "--state-dir", state_dir, "--strix-bin", str(fake_sleeper)])
    start_out = json.loads(capsys.readouterr().out)
    run_id = start_out["signals"]["strix_started"]

    strixctl.main(["stop", "http://127.0.0.1:18082", "--state-dir", state_dir, "--strix-bin", str(fake_sleeper)])
    stop_out = json.loads(capsys.readouterr().out)
    assert stop_out["signals"]["strix_stopped"] == run_id
    assert stop_out["signals"]["containers_cleaned"] == 1
    assert cleaned_run_ids == [run_id]


def test_resource_guard_treats_strixctl_as_heavy() -> None:
    guard = ResourceGuard(
        ResourceGuardConfig(),
        memory_reader=lambda: (16.0, 1.5, 90.6),  # ORANGE (< 2.0 GB free)
    )
    ok, reason = guard.can_launch_tool("strixctl")
    assert ok is False
    assert "strixctl" in reason


def test_onboarding_includes_strix_install_step_when_missing(tmp_path: Path) -> None:
    orch = OnboardingOrchestrator(
        config_file=tmp_path / "config.yaml",
        state_file=tmp_path / "setup_state.json",
        tools_root=tmp_path / "tools",
    )
    diag = HostDiagnosis(
        diagnosed_at="2026-12-13T00:00:00Z",
        os_name="Linux",
        os_release="6.8",
        architecture="x86_64",
        cpu_count=8,
        ram_total_gb=32.0,
        ram_available_gb=24.0,
        disk_free_gb=100.0,
        docker_daemon_ready=True,
        kali_image_present=True,
        wifi_monitor_capable=False,
        prereqs={"python3": {"installed": True}, "go": {"installed": True}},
        tools=[
            {
                "name": "strix",
                "category": "sub_harness",
                "install_kind": "venv",
                "install_source": "strix-agent",
                "installed": False,
                "status": "BROKEN",
            }
        ],
    )
    steps, _warnings = orch._build_deterministic_steps(diag)
    strix_step = next((s for s in steps if s.id == "install-strix-subharness"), None)
    assert strix_step is not None
    assert "strix-agent" in strix_step.command
    assert "docker pull ghcr.io/usestrix/strix-sandbox:1.4.2" in strix_step.command


def test_strix_adapter_sets_local_llm_preflight_timeout_for_cold_starts(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.delenv("LLM_PREFLIGHT_TIMEOUT", raising=False)
    adapter = StrixCtlAdapter()
    _cmd, env = adapter.build_command("http://127.0.0.1:18082", ["start"], tools_root=tmp_path)
    assert int(env["LLM_PREFLIGHT_TIMEOUT"]) >= 120


def test_strixctl_collect_ingests_partial_artifacts_while_running(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    origin = "http://127.0.0.1:18082"
    odir = strixctl._origin_dir(str(state_dir), origin)
    run_dir = odir / "run-20261213-230000-1"
    vuln_dir = run_dir / "strix_runs" / "live"
    vuln_dir.mkdir(parents=True)
    (vuln_dir / "vulnerabilities.json").write_text(
        json.dumps(
            [
                {
                    "title": "SQL Injection on Product Search",
                    "severity": "high",
                    "endpoint": "/rest/products/search?q=test",
                    "method": "GET",
                    "cwe": "CWE-89",
                    "description": "Unescaped query parameter q allows UNION SELECT extraction from SQLite database.",
                    "poc_script_code": "curl -s 'http://127.0.0.1:18082/rest/products/search?q=test%27))--'",
                }
            ]
        ),
        encoding="utf-8",
    )
    strixctl._save_run(
        run_dir,
        {
            "run_id": "20261213-230000-1",
            "status": "running",
            "pid": os.getpid(),
            "pgid": os.getpgid(os.getpid()),
            "started": time.time(),
            "deadline": time.time() + 600,
            "origin": origin,
        },
    )
    env = dict(os.environ)
    env.update(
        {
            "BH_STRIX_STATE_DIR": str(state_dir),
            "BH_STRIX_REQUIRE_DOCKER": "0",
            "BH_STRIX_SKIP_RESOURCE_GUARD": "1",
        }
    )
    proc = subprocess.run(
        [sys.executable, "-m", "harness.tools.strixctl", "collect", origin],
        capture_output=True,
        text=True,
        env=env,
        timeout=10,
        check=True,
    )
    data = json.loads(proc.stdout)
    assert data["signals"]["strix_status"] == "running"
    assert data["signals"]["strix_collected"] == 1
    assert len(data["candidate_findings"]) == 1
    assert data["candidate_findings"][0]["verifier_type"] == "strix_poc_validated"
