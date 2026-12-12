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
    # blank the LLM env so the tool's local-router pinning is deterministic in tests
    return {"dir": str(d), "env": {"BH_STRIX_BIN": _fake_bin(tmp_path, sleep),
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
    env = {"BH_STRIX_BIN": str(p), "LLM_API_BASE": "", "STRIX_LLM": "", "LLM_API_KEY": ""}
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
    (tmp_path / "docker").write_text("#!/bin/bash\nexit 1\n")
    (tmp_path / "docker").chmod(0o755)
    out = _ctl("start", ORIGIN, "--state-dir", str(tmp_path / "s2"),
               env={"BH_STRIX_BIN": str(fakebin / "strix"),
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
    assert ad.binary_available() is False or Path(os.environ.get("BH_STRIX_BIN", "~/.venvs/strix/bin/strix")).expanduser().exists()
    # direct module call exactly as BuiltinProbeAdapter.run builds it (args then target)
    proc = subprocess.run([sys.executable, "-m", ad.module, "status", ORIGIN, "--state-dir", st["dir"]],
                          cwd=REPO, capture_output=True, text=True, timeout=20,
                          env={**os.environ, **st["env"], "BH_STRIX_REQUIRE_DOCKER": "0"})
    assert json.loads(proc.stdout)["signals"]["strix_status"] == "no_run"
