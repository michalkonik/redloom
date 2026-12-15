"""TASK-18 — out-of-band (OAST) canary correlation and its deterministic proof path.

These tests are deliberately offline: no interactsh client is spawned and no OAST platform is
contacted. A live callback is reproduced with a hand-written interaction fixture, which is exactly
the JSONL shape the installed ``interactsh-client -json -o`` writes. The behaviours pinned here are
the ones that decide whether a blind injection ever becomes a finding at all:

* canary labels are unique, DNS-safe and self-describing (mission tag + hypothesis + payload class),
* an interaction is attributed to THIS mission only (public OAST domains are shared by every
  scanner on the internet, so foreign labels must be counted as noise, never as proof),
* correlation is byte-offset based, so a callback that landed before the poll is still seen once,
  and a callback already consumed is never re-reported,
* the emitted candidate carries a ``verifier_type`` that ``DeterministicVerifier`` actually
  dispatches on, so it is never silently swallowed by an unknown branch. The tool reports the
  correlation at INFO/``oob_callback_unverified`` and never self-certifies; the verifier certifies
  TIER_A only when it can RECOMPUTE same-mission provenance (label shape + mission tag + registry
  membership + stored raw interaction), which is why the rejection cases below are as thoroughly
  pinned as the acceptance case.
"""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Iterator

import pytest

from harness.adapters.registry import AdapterRegistry
from harness.core.memory import MissionStore
from harness.core.verifiers import DeterministicVerifier
from harness.models import FindingTier, Severity, StructuredToolResult
from harness.tools import oast_daemon as od

MISSION = "m-oasttest"
TARGET = "https://app.intothecryptoverse.com"
SERVER = "https://oast.fun"
PLATFORM_DOMAIN = "abc123.oast.fun"
ART_SLUG = "httpsoastfun"


def _registering_tools_root(tmp_path: Path, payload_host: str) -> Path:
    """A fake interactsh-client that publishes *payload_host* through the payload-store file.

    The real client writes the payload the platform assigned it into the file named by `-psf`, and
    that file is the only place the daemon can learn the correlation zone from. The fixture imitates
    exactly that contract (and nothing else), so the listener-bootstrap path is covered without a
    network, without the real binary and without an arbitrary sleep.
    """
    bin_dir = tmp_path / "tools" / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    script = bin_dir / "interactsh-client"
    script.write_text(
        "#!/bin/sh\n"
        'psf=""\nprev=""\n'
        'for a in "$@"; do\n'
        '  if [ "$prev" = "-psf" ]; then psf="$a"; fi\n'
        '  prev="$a"\n'
        'done\n'
        f'[ -n "$psf" ] && printf "%s\\n" "{payload_host}" > "$psf"\n'
        "sleep 25\n",
        encoding="utf-8",
    )
    script.chmod(0o755)
    return tmp_path / "tools"


# ------------------------------------------------------------------ helpers

def _mission(tmp_path: Path) -> Path:
    mission_dir = tmp_path / "mission"
    store = MissionStore(mission_dir)
    store.create_mission(mission_id=MISSION, prompt="blind injection oracle", target=TARGET)
    return mission_dir


def _fake_tools_root(tmp_path: Path) -> Path:
    """A tools root with a dummy binary so ``_client_binary`` never touches ~/.tools."""
    bin_dir = tmp_path / "tools" / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    fake = bin_dir / "interactsh-client"
    fake.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    fake.chmod(0o755)
    return tmp_path / "tools"


def _cli(argv: list[Any]) -> int:
    """oast_daemon reports through _emit(), which prints JSON and raises SystemExit."""
    with pytest.raises(SystemExit) as exc:
        od.main([str(a) for a in argv])
    return int(exc.value.code or 0)


def _dead(proc: subprocess.Popen[bytes], *, timeout_s: float = 5.0) -> bool:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            return True
        time.sleep(0.05)
    return proc.poll() is not None


def _report(capsys: pytest.CaptureFixture[str]) -> dict[str, Any]:
    raw = capsys.readouterr().out.strip()
    assert raw, "oast_daemon must emit exactly one JSON report line"
    return json.loads(raw.splitlines()[-1])


def _settle_cmdline(pid: int, needle: str, timeout_s: float = 5.0) -> bool:
    """Wait until /proc/<pid>/cmdline mentions *needle*.

    Immediately after Popen the kernel can still report the forking process's argv, so an identity
    check against /proc must be given a moment for execve() to land. The product never races this
    (it inspects pids read back from long-lived session files), but a test that spawns and
    immediately identifies would.
    """
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            raw = Path(f"/proc/{pid}/cmdline").read_bytes()
        except OSError:
            return False
        if needle in raw.replace(b"\0", b" ").decode("utf-8", "replace"):
            return True
        time.sleep(0.02)
    return False


class _ProcJar:
    """Spawns throwaway processes and always reaps them, so no test leaks or kills pytest."""

    def __init__(self) -> None:
        self.procs: list[subprocess.Popen[bytes]] = []

    def spawn(self, argv: list[str]) -> subprocess.Popen[bytes]:
        proc = subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                start_new_session=True)
        self.procs.append(proc)
        return proc

    def client(self, tmp_path: Path, *, name: str = "interactsh-client") -> subprocess.Popen[bytes]:
        """A long-lived process whose /proc/pid/cmdline mentions interactsh-client."""
        script = tmp_path / "bin" / name
        script.parent.mkdir(parents=True, exist_ok=True)
        script.write_text("#!/bin/sh\nsleep 120\n", encoding="utf-8")
        script.chmod(0o755)
        proc = self.spawn(["/bin/sh", str(script)])
        assert _settle_cmdline(proc.pid, name), "child did not reach execve()"
        return proc

    def idle(self) -> subprocess.Popen[bytes]:
        """A live pid that is definitively NOT an interactsh client (simulates pid reuse)."""
        proc = self.spawn([sys.executable, "-c", "import time; time.sleep(120)"])
        assert _settle_cmdline(proc.pid, "time.sleep"), "child did not reach execve()"
        return proc

    def reap(self) -> None:
        for proc in self.procs:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            except OSError:
                try:
                    proc.kill()
                except OSError:
                    pass
        for proc in self.procs:
            try:
                proc.wait(timeout=5)
            except Exception:
                pass


@pytest.fixture()
def procs() -> Iterator[_ProcJar]:
    jar = _ProcJar()
    try:
        yield jar
    finally:
        jar.reap()


def _write_session(mission_dir: Path, jsonl: Path, *, pid: int, offset: int | None = None) -> dict[str, Any]:
    """Pretend a client session is already up: live pid + known domain short-circuits the spawn."""
    artifacts = od._artifacts_dir(mission_dir)
    session: dict[str, Any] = {
        "server": SERVER,
        "pid": pid,
        "process_identity": od._process_identity(pid),
        "jsonl": str(jsonl),
        "domain": PLATFORM_DOMAIN,
        "tag": od.mission_tag(MISSION),
        "status": "active",
        "started_at": 0,
    }
    if offset is not None:
        session["offset"] = offset
    od._save_session(artifacts, SERVER, session)
    return session


# ------------------------------------------------------------------ canary minting

def test_canary_labels_are_unique_dns_safe_and_payload_bound() -> None:
    seen: set[str] = set()
    for i in range(200):
        payload_type = sorted(od.PAYLOAD_TEMPLATES)[i % len(od.PAYLOAD_TEMPLATES)]
        mint = od.new_canary(MISSION, i % 9, "/api/v1/orders", "redirectUrl", payload_type,
                             domain=PLATFORM_DOMAIN)
        label = mint["canary"].split(".")[0]
        assert mint["canary"] not in seen, "canary nonces must never repeat"
        seen.add(mint["canary"])
        assert od.CANARY_SHAPE_RE.match(label), label
        assert label.startswith(od.mission_tag(MISSION) + "-h")
        assert mint["cwe"] == od.PAYLOAD_TEMPLATES[payload_type]["cwe"]
        assert mint["inject"] == od.PAYLOAD_TEMPLATES[payload_type]["inject"]
        assert mint["payload"].count(mint["canary"]) == 1, "template must interpolate the canary"
    assert len(seen) == 200


def test_new_canary_rejects_unknown_payload_type() -> None:
    with pytest.raises(od.OastError) as exc:
        od.new_canary(MISSION, 1, "/x", "y", "log4j")
    assert exc.value.kind == "BAD_REQUEST"


@pytest.mark.parametrize("mission_id", ["", "m", "m-1", "a", "m-643198a4", "m-" + "x" * 40])
def test_mission_tag_always_fits_the_canary_label(mission_id: str) -> None:
    tag = od.mission_tag(mission_id)
    assert len(tag) >= 4 and len(tag) <= 24
    label = f"{tag}-h1-blind_ssrf-a1b2c3d4e5"
    assert od.CANARY_SHAPE_RE.match(label), label


def test_canary_lookup_key_strips_platform_domain() -> None:
    assert od.canary_lookup_key(f"abcd-h2-cmdi-deadbeef.{PLATFORM_DOMAIN}/") == "abcd-h2-cmdi-deadbeef"
    assert od.canary_lookup_key("") == ""


# ------------------------------------------------------------------ CLI: canary mode

def test_cli_canary_mode_mints_and_registers(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    mission_dir = _mission(tmp_path)
    argv = ["--mode", "canary", "--mission-dir", mission_dir, "--mission-id", MISSION,
            "--hypothesis-id", 7, "--endpoint", "/api/v1/quote", "--param", "url",
            "--payload-type", "blind_ssrf", "--domain", PLATFORM_DOMAIN, TARGET]
    assert _cli(argv) == 0
    out = _report(capsys)
    assert out["tool"] == "oast_daemon" and out["mode"] == "canary"
    assert out["signals"]["canaries_issued"] == 1
    assert out["signals"]["domain_known"] is True
    canary = out["signals"]["canary"]
    assert canary.endswith(f".{PLATFORM_DOMAIN}")
    assert out["signals"]["cwe"] == "CWE-918"
    registered = json.loads((od._artifacts_dir(mission_dir) / "canaries.json").read_text(encoding="utf-8"))
    assert registered["mission_id"] == MISSION and registered["tag"] == od.mission_tag(MISSION)
    assert registered["canaries"][0]["endpoint_id"] == "/api/v1/quote"
    assert registered["canaries"][0]["param"] == "url"

    # A second mint for the same slot is a NEW canary (fresh nonce), never a silent reuse.
    assert _cli(argv) == 0
    second = _report(capsys)
    assert second["signals"]["canary"] != canary
    assert second["signals"]["canaries_issued"] == 1
    assert len(json.loads((od._artifacts_dir(mission_dir) / "canaries.json").read_text(
        encoding="utf-8"))["canaries"]) == 2


def test_cli_canary_mode_mints_every_requested_payload(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    mission_dir = _mission(tmp_path)
    assert _cli(["--mode", "canary", "--mission-dir", mission_dir, "--mission-id", MISSION,
                 "--hypothesis-id", 3, "--endpoint", "/import", "--param", "xml",
                 "--payload-type", "xxe", "--payload-type", "ssti", "--payload-type", "cmdi",
                 "--no-listener", "--handshake-s", "1"]) == 0
    out = _report(capsys)
    assert out["signals"]["canaries_issued"] == 3
    assert {c["payload_type"] for c in out["canaries"]} == {"xxe", "ssti", "cmdi"}
    assert {c["cwe"] for c in out["canaries"]} == {"CWE-611", "CWE-1336", "CWE-78"}
    # --no-listener is the hermetic/offline path: label-only canaries, no client, no session file.
    assert out["signals"]["domain_known"] is False
    assert out["signals"]["listener_live"] is False
    assert out["signals"]["payload_incomplete"] is True
    assert all(c["canary"] == c["label"] for c in out["canaries"])
    assert not list(od._artifacts_dir(mission_dir).glob("session-*.json"))


def test_canary_mode_boots_its_own_listener_and_mints_under_the_payload(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The decisive live behaviour: a minted canary must live *below* the assigned payload host.

    The first live run reported "canary issued" while the target was handed a hostname nothing could
    resolve, because the correlation zone was taken to be the shared platform zone (`oast.fun`) and
    the client had not even started.  A label under the zone apex never arrives; only names below
    the payload the platform handed out do, so this pins the whole bootstrap: start the client, read
    the payload back from the store file, mint `<label>.<payload>`, persist it, report it live.
    """
    payload_host = "dcggji79vnnrm8iambp0aunhgzxns5wjx.oast.fun"
    mission_dir = _mission(tmp_path)
    root = _registering_tools_root(tmp_path, payload_host)
    artifacts = od._artifacts_dir(mission_dir)
    code = _cli(["--mode", "canary", "--mission-dir", mission_dir, "--mission-id", MISSION,
                 "--tools-root", root, "--hypothesis-id", 5, "--endpoint", "/api/fetch",
                 "--param", "url", "--payload-type", "blind_ssrf", "--handshake-s", "6"])
    out = _report(capsys)
    sessions = MissionStore(mission_dir).list_oast_sessions(MISSION)
    pid = int(sessions[0]["client_pid"]) if sessions else 0
    if pid:  # the CLI exited and left its listener detached: reap it here, not in the next session
        try:
            os.killpg(os.getpgid(pid), signal.SIGKILL)
        except OSError:
            pass
    assert code == 0, out
    sig = out["signals"]
    assert sig["domain_known"] is True
    assert sig["listener_live"] is True
    assert sig["payload_incomplete"] is False
    assert sig["listener_error"] == ""
    canary = out["canaries"][0]["canary"]
    assert canary.endswith("." + payload_host)
    assert canary.split(".")[0] == out["canaries"][0]["label"]
    assert canary == f"{out['canaries'][0]['label']}.{payload_host}"
    assert sessions and sessions[0]["domain"] == payload_host
    assert sessions[0]["status"] == "active"


def test_cli_reports_unusable_mission_dir_as_integration_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    missing = tmp_path / "nope" / "mission"
    assert _cli(["--mode", "canary", "--mission-dir", missing, "--mission-id", MISSION]) == 2
    out = _report(capsys)
    assert out["error_kind"] == "INTEGRATION_UNAVAILABLE"
    assert out["candidate_findings"] == []


# ------------------------------------------------------------------ correlation

def _seed_canary(mission_dir: Path, *, payload_type: str = "blind_ssrf", hypothesis_id: int = 7,
                 nonce: str = "a1b2c3d4e5") -> dict[str, str]:
    store = MissionStore(mission_dir)
    mint = od.new_canary(MISSION, hypothesis_id, "/api/v1/quote", "url", payload_type,
                         domain=PLATFORM_DOMAIN, nonce=nonce)
    od._register_canaries(store, MISSION, [mint])
    return mint


def _interaction(label: str, *, protocol: str = "http", remote: str = "203.0.113.7") -> dict[str, Any]:
    return {"protocol": protocol, "qname": f"{label}.{PLATFORM_DOMAIN}", "remote": remote,
            "timestamp": "2026-12-15T02:00:00Z", "method": "GET", "path": "/"}


def test_poll_correlates_fixture_and_ignores_everything_else(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], procs: _ProcJar
) -> None:
    """The whole TASK-18 value chain: fixture interaction -> event row -> TIER_A candidate."""
    mission_dir = _mission(tmp_path)
    mint = _seed_canary(mission_dir)
    label = mint["label"]
    artifacts = od._artifacts_dir(mission_dir)
    jsonl = artifacts / f"interactions-{ART_SLUG}.jsonl"
    rows = [
        {"protocol": "registration", "qname": PLATFORM_DOMAIN, "remote": "203.0.113.7"},
        # Another tenant's scanner on the same shared platform domain.
        _interaction("zzothermiss-h4-blind_ssrf-9988776655"),
        # Our own tag, but a canary this mission never issued (expired / never minted).
        _interaction(f"{od.mission_tag(MISSION)}-h42-sqli_dns-1122334455", protocol="dns"),
        _interaction(label),
        # A retry of the same canary must not become a second finding.
        _interaction(label),
    ]
    jsonl.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    _write_session(mission_dir, jsonl, pid=procs.client(tmp_path).pid)

    argv = ["--mode", "poll", "--mission-dir", mission_dir, "--mission-id", MISSION,
            "--tools-root", _fake_tools_root(tmp_path), "--poll-window-s", 5,
            "--poll-interval-s", 0.2]
    assert _cli(argv) == 0
    out = _report(capsys)
    assert out["mode"] == "poll"  # the mode that ran, not the internal delegate
    sig = out["signals"]
    assert sig["oob_events"] == 1
    assert sig["foreign_interactions_ignored"] == 1
    # Our tag, but a canary this mission never issued: reported as untagged, not as foreign noise.
    assert sig["untagged_interactions_ignored"] == 1
    # The retry of an already-correlated canary is its own class, never silent and never "untagged".
    assert sig["duplicate_interactions_ignored"] == 1
    assert sig["active_canaries"] == 0  # consumed canaries stop matching
    assert sig["oast_domain"] == PLATFORM_DOMAIN

    finding = out["candidate_findings"][0]
    assert finding["verifier_type"] == "oob_callback_unverified"
    assert finding["protocol"] == "http"
    assert finding["payload_type"] == "blind_ssrf"
    assert finding["cve_cwe"] == "CWE-918"
    # PR #61 semantics: the tool records the correlation, it does not certify it. Certification is
    # DeterministicVerifier's job (see test_tool_records_callback_without_certifying_it).
    assert finding["severity"] == "INFO"
    assert label in finding["title"] or "/api/v1/quote" in finding["title"]
    assert finding["evidence"]["canary"] == mint["canary"]
    assert finding["evidence"]["raw_interaction"]["remote"] == "203.0.113.7"

    store = MissionStore(mission_dir)
    assert store.count_oob_events(MISSION) == 1
    rows_db = store.list_oob_events(MISSION)
    assert rows_db[0]["matched_label"] == label and rows_db[0]["protocol"] == "http"
    # Progress must be persisted, or the next poll would re-report the same interaction.
    persisted = json.loads(od._session_file(artifacts, SERVER).read_text(encoding="utf-8"))
    assert persisted["offset"] == jsonl.stat().st_size
    assert persisted["status"] == "active"

    # Second poll over an unchanged transcript sees nothing (no double-counting).
    assert _cli(argv) == 0
    again = _report(capsys)
    assert again["signals"]["oob_events"] == 0
    assert again["candidate_findings"] == []
    assert store.count_oob_events(MISSION) == 1


def test_poll_sees_a_callback_that_arrived_before_the_poll(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], procs: _ProcJar
) -> None:
    """An SSRF fetch is faster than the next orchestrator step: pre-poll events must still count."""
    mission_dir = _mission(tmp_path)
    mint = _seed_canary(mission_dir, payload_type="xxe", hypothesis_id=11, nonce="5544332211")
    artifacts = od._artifacts_dir(mission_dir)
    jsonl = artifacts / f"interactions-{ART_SLUG}.jsonl"
    jsonl.write_text(json.dumps(_interaction(mint["label"], protocol="https")) + "\n", encoding="utf-8")
    _write_session(mission_dir, jsonl, pid=procs.client(tmp_path).pid)  # no offset key at all

    assert _cli(["--mode", "poll", "--mission-dir", mission_dir, "--mission-id", MISSION,
                 "--tools-root", _fake_tools_root(tmp_path), "--poll-window-s", 5,
                 "--poll-interval-s", 0.2]) == 0
    out = _report(capsys)
    assert out["signals"]["oob_events"] == 1
    assert out["candidate_findings"][0]["payload_type"] == "xxe"
    assert out["candidate_findings"][0]["cve_cwe"] == "CWE-611"


def test_daemon_persists_stop_state_and_replays_from_store(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], procs: _ProcJar
) -> None:
    mission_dir = _mission(tmp_path)
    mint = _seed_canary(mission_dir, nonce="1010101010")
    artifacts = od._artifacts_dir(mission_dir)
    jsonl = artifacts / f"interactions-{ART_SLUG}.jsonl"
    jsonl.write_text(json.dumps(_interaction(mint["label"], protocol="dns")) + "\n", encoding="utf-8")
    client = procs.client(tmp_path)
    _write_session(mission_dir, jsonl, pid=client.pid)

    assert _cli(["--mode", "daemon", "--mission-dir", mission_dir, "--mission-id", MISSION,
                 "--tools-root", _fake_tools_root(tmp_path), "--budget-s", 5,
                 "--poll-interval-s", 0.2, "--stop-when-done"]) == 0
    out = _report(capsys)
    assert out["mode"] == "daemon" and out["signals"]["oob_events"] == 1
    stopped = json.loads(od._session_file(artifacts, SERVER).read_text(encoding="utf-8"))
    assert stopped["status"] == "stopped"
    assert _dead(client)  # --stop-when-done really closed our client
    session_rows = MissionStore(mission_dir).list_oast_sessions(MISSION, status="stopped")
    assert session_rows and session_rows[0]["server"] == SERVER

    # `events` mode is the read-back path the orchestrator uses to harvest evidence later.
    assert _cli(["--mode", "events", "--mission-dir", mission_dir, "--mission-id", MISSION]) == 0
    events_out = _report(capsys)
    assert events_out["signals"]["oob_events"] == 1
    assert events_out["candidate_findings"][0]["evidence"]["canary"] == mint["canary"]


def test_torn_trailing_line_is_left_for_the_next_poll(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], procs: _ProcJar
) -> None:
    mission_dir = _mission(tmp_path)
    mint = _seed_canary(mission_dir, nonce="7777666655")
    artifacts = od._artifacts_dir(mission_dir)
    jsonl = artifacts / f"interactions-{ART_SLUG}.jsonl"
    complete = json.dumps(_interaction(mint["label"])) + "\n"
    jsonl.write_text(complete, encoding="utf-8")
    _write_session(mission_dir, jsonl, pid=procs.client(tmp_path).pid)
    assert _cli(["--mode", "poll", "--mission-dir", mission_dir, "--mission-id", MISSION,
                 "--tools-root", _fake_tools_root(tmp_path), "--poll-window-s", 5,
                 "--poll-interval-s", 0.2]) == 0
    assert _report(capsys)["signals"]["oob_events"] == 1

    # Now a half-written line (the client flushes mid-record): must not be consumed or parsed.
    with jsonl.open("a", encoding="utf-8") as fh:
        fh.write('{"protocol": "dns", "qname": "half-writ')
    assert _cli(["--mode", "poll", "--mission-dir", mission_dir, "--mission-id", MISSION,
                 "--tools-root", _fake_tools_root(tmp_path), "--poll-window-s", 5,
                 "--poll-interval-s", 0.2]) == 0
    out = _report(capsys)
    assert out["signals"]["oob_events"] == 0
    persisted = json.loads(od._session_file(artifacts, SERVER).read_text(encoding="utf-8"))
    assert persisted["offset"] == len(complete.encode())
    with jsonl.open("a", encoding="utf-8") as fh:
        fh.write('ten-h9-cmdi-1212121212.abc123.oast.fun", "remote": "1.9.9.9"}\n')
    assert _cli(["--mode", "poll", "--mission-dir", mission_dir, "--mission-id", MISSION,
                 "--tools-root", _fake_tools_root(tmp_path), "--poll-window-s", 5,
                 "--poll-interval-s", 0.2]) == 0
    assert _report(capsys)["signals"]["foreign_interactions_ignored"] == 1


# ------------------------------------------------------------------ verifier gate

def _tool_result() -> StructuredToolResult:
    return StructuredToolResult(tool_name="oast_daemon", target=TARGET, args=["--mode", "poll"],
                                exit_code=0, duration_s=1.0, raw_stdout="{}", raw_stderr="")


def _good_candidate() -> dict[str, Any]:
    return {
        "candidate_id": "oob-http-1",
        "verifier_type": "oob_callback_confirmed",
        "payload_type": "blind_ssrf",
        "protocol": "http",
        "severity": "HIGH",
        "confidence": "high",
        "title": "Blind SSRF proven out-of-band on /api/v1/quote url",
        "cve_cwe": "CWE-918",
        "evidence": {
            "canary": "mmoasttest-h7-blind_ssrf-a1b2c3d4e5.abc123.oast.fun",
            "protocol": "http",
            "matched_host": "mmoasttest-h7-blind_ssrf-a1b2c3d4e5",
            "raw_interaction": {"protocol": "http", "remote": "203.0.113.7",
                                "qname": "mmoasttest-h7-blind_ssrf-a1b2c3d4e5.abc123.oast.fun"},
        },
    }


def _poll_result(*, mission_id: str = MISSION, mission_dir: Path | None = None) -> StructuredToolResult:
    """A poll result whose argv carries the mission the runner bound (what the verifier reads back)."""
    args = ["--mode", "poll", "--mission-id", mission_id]
    if mission_dir is not None:
        args += ["--mission-dir", str(mission_dir)]
    return StructuredToolResult(tool_name="oast_daemon", target=TARGET, args=args, exit_code=0,
                                duration_s=1.0, raw_stdout="{}", raw_stderr="")


def test_verifier_certifies_a_callback_on_this_missions_canary() -> None:
    """The one shape that earns Tier A: this mission's tag, minted payload, stored interaction."""
    verifier = DeterministicVerifier()
    finding = verifier.verify_candidate(_good_candidate(), _poll_result(), hypothesis_id=7)
    assert finding is not None
    assert finding.tier is FindingTier.TIER_A
    # The tool's honest claim is 'unverified'; the verifier's own verdict is the confirmed type.
    assert finding.verifier_type == "oob_callback_confirmed"
    assert finding.hypothesis_id == 7
    assert finding.severity is Severity.HIGH
    assert "mmoasttest" in finding.proof_summary
    assert verifier.last_rejection_reason is None


def test_verifier_raises_an_informational_callback_to_a_reportable_severity() -> None:
    candidate = _good_candidate()
    candidate["severity"] = "INFO"
    finding = DeterministicVerifier().verify_candidate(candidate, _poll_result(), hypothesis_id=7)
    assert finding is not None and finding.severity is Severity.MEDIUM


@pytest.mark.parametrize("mutate, mission_id, hypothesis_id, reason", [
    (lambda c: c.pop("evidence"), MISSION, 7, "EVIDENCE_CRITERIA_UNMET"),
    (lambda c: c["evidence"].__setitem__("canary", "random-noise.abc123.oast.fun"),
     MISSION, 7, "EVIDENCE_CRITERIA_UNMET"),
    (lambda c: c["evidence"].__setitem__("canary", "mother-h7-blind_ssrf-a1b2c3d4e5.abc123.oast.fun"),
     MISSION, 7, "OOB_FOREIGN_OR_UNBOUND_MISSION"),
    (lambda c: c["evidence"].__setitem__("matched_host", "abc123"),
     MISSION, 7, "EVIDENCE_CRITERIA_UNMET"),
    (lambda c: c.__setitem__("payload_type", "cmdi"), MISSION, 7, "EVIDENCE_CRITERIA_UNMET"),
    (lambda c: c["evidence"].__setitem__("raw_interaction", {"note": "unrelated capture"}),
     MISSION, 7, "EVIDENCE_CRITERIA_UNMET"),
    (lambda c: c["evidence"].__setitem__("raw_interaction", None), MISSION, 7, "EVIDENCE_CRITERIA_UNMET"),
    (lambda c: None, "m-somebody-else", 7, "OOB_FOREIGN_OR_UNBOUND_MISSION"),
    (lambda c: None, MISSION, 9, "OOB_HYPOTHESIS_MISMATCH"),
])
def test_verifier_rejects_callbacks_it_cannot_attribute(
    mutate, mission_id: str, hypothesis_id: int, reason: str
) -> None:
    """Every way a real-looking callback can still fail to prove anything about THIS assessment."""
    candidate = _good_candidate()
    mutate(candidate)
    verifier = DeterministicVerifier()
    assert verifier.verify_candidate(
        candidate, _poll_result(mission_id=mission_id), hypothesis_id=hypothesis_id
    ) is None
    assert reason in (verifier.last_rejection_reason or ""), verifier.last_rejection_reason


def test_verifier_never_certifies_without_a_bound_mission() -> None:
    """``--mode poll`` without mission provenance: a callback is unattributable by construction."""
    verifier = DeterministicVerifier()
    assert verifier.verify_candidate(_good_candidate(), _tool_result(), hypothesis_id=7) is None
    assert "OOB_FOREIGN_OR_UNBOUND_MISSION" in (verifier.last_rejection_reason or "")


def test_verifier_rejects_a_well_formed_canary_that_was_never_minted(tmp_path: Path) -> None:
    """Shape + tag are not provenance: the label must be one this mission actually planted."""
    mission_dir = _mission(tmp_path)
    _seed_canary(mission_dir, payload_type="blind_ssrf", hypothesis_id=7, nonce="a1b2c3d4e5")
    registry = od._artifacts_dir(mission_dir) / "canaries.json"
    payload = json.loads(registry.read_text(encoding="utf-8"))
    payload["canaries"] = [
        {**rec, "canary": rec["canary"].replace("-a1b2c3d4e5.", "-fffffffff.")}
        for rec in payload["canaries"]
    ]
    registry.write_text(json.dumps(payload), encoding="utf-8")

    verifier = DeterministicVerifier()
    assert verifier.verify_candidate(
        _good_candidate(), _poll_result(mission_dir=mission_dir), hypothesis_id=7
    ) is None
    assert "OOB_CANARY_NOT_REGISTERED" in (verifier.last_rejection_reason or "")


def test_verifier_reports_why_every_candidate_was_dropped() -> None:
    """The drop list is what makes a zero-finding try teachable instead of mysterious."""
    result = _poll_result()
    good = _good_candidate()
    stale = _good_candidate()
    stale["candidate_id"] = "oob-http-2"
    stale["verifier_type"] = "jwt_weak_secret"
    stale["title"] = "Signed with a guessable HMAC key"
    bound = result.model_copy(update={"candidate_findings": [good, stale, "not-a-dict"]})
    verified, rejected = DeterministicVerifier().verify_result_detailed(bound, hypothesis_id=7)
    assert len(verified) == 1 and verified[0].tier is FindingTier.TIER_A
    assert [r["candidate_id"] for r in rejected] == ["oob-http-2"]
    assert "NO_DISPATCH_BRANCH" in rejected[0]["reason"]
    assert "jwt_weak_secret" in rejected[0]["reason"]


def test_tool_records_callback_without_certifying_it(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], procs: _ProcJar
) -> None:
    mission_dir = _mission(tmp_path)
    mint = _seed_canary(mission_dir, payload_type="cmdi", nonce="3131313131")
    artifacts = od._artifacts_dir(mission_dir)
    jsonl = artifacts / f"interactions-{ART_SLUG}.jsonl"
    jsonl.write_text(json.dumps(_interaction(mint["label"], protocol="http")) + "\n", encoding="utf-8")
    _write_session(mission_dir, jsonl, pid=procs.client(tmp_path).pid)
    assert _cli(["--mode", "poll", "--mission-dir", mission_dir, "--mission-id", MISSION,
                 "--tools-root", _fake_tools_root(tmp_path), "--poll-window-s", 5,
                 "--poll-interval-s", 0.2]) == 0
    out = _report(capsys)
    candidate = out["candidate_findings"][0]
    assert candidate["severity"] == "INFO"
    assert candidate["verifier_type"] == "oob_callback_unverified"
    assert out["signals"]["oob_events"] == 1
    # Unbound verification sees a callback it cannot attribute, so nothing becomes a finding...
    assert DeterministicVerifier().verify_candidate(candidate, _tool_result()) is None
    # ...while the same candidate, verified against the mission that minted the canary, is Tier A.
    bound_result = _poll_result(mission_id=MISSION, mission_dir=mission_dir).model_copy(
        update={"candidate_findings": [candidate]}
    )
    bound = DeterministicVerifier().verify_result(bound_result, hypothesis_id=7)
    assert [f.verifier_type for f in bound] == ["oob_callback_confirmed"]
    assert bound[0].tier is FindingTier.TIER_A


# ------------------------------------------------------------------ client plumbing

def test_terminate_client_never_touches_a_recycled_pid(tmp_path: Path, procs: _ProcJar) -> None:
    ours = procs.client(tmp_path)
    session = {"pid": ours.pid, "process_identity": od._process_identity(ours.pid)}
    same_executable = procs.client(tmp_path)
    unrelated = procs.idle()
    for stranger in (same_executable, unrelated):
        assert od._terminate_client({**session, "pid": stranger.pid}) == "unverified"
        assert stranger.poll() is None

    assert od._terminate_client({"pid": ours.pid}) == "unverified"
    assert ours.poll() is None
    assert od._terminate_client(session) == "terminated"
    assert _dead(ours)
    assert od._terminate_client(session) == "stopped"


def test_stop_mode_closes_sessions_and_reports_truthfully(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], procs: _ProcJar
) -> None:
    mission_dir = _mission(tmp_path)
    artifacts = od._artifacts_dir(mission_dir)
    jsonl = artifacts / f"interactions-{ART_SLUG}.jsonl"
    jsonl.write_text("", encoding="utf-8")
    client = procs.client(tmp_path)
    _write_session(mission_dir, jsonl, pid=client.pid)
    store = MissionStore(mission_dir)
    store.upsert_oast_session(MISSION, server=SERVER, domain=PLATFORM_DOMAIN,
                              tag=od.mission_tag(MISSION), status="active")

    assert _cli(["--mode", "stop", "--mission-dir", mission_dir, "--mission-id", MISSION,
                 "--server", SERVER]) == 0
    out = _report(capsys)
    assert out["signals"]["sessions_stopped"] == 1
    assert out["signals"]["clients_terminated"] == 1
    assert _dead(client)
    assert store.list_oast_sessions(MISSION, status="stopped")
    assert json.loads(od._session_file(artifacts, SERVER).read_text(encoding="utf-8"))["status"] == "stopped"

    # Idempotent re-run: the session is already closed, so nothing else gets killed.
    assert _cli(["--mode", "stop", "--mission-dir", mission_dir, "--mission-id", MISSION,
                 "--server", SERVER]) == 0
    again = _report(capsys)
    assert again["signals"]["clients_terminated"] == 0

    # A server we never registered a session for is not counted as stopped.
    assert _cli(["--mode", "stop", "--mission-dir", mission_dir, "--mission-id", MISSION,
                 "--server", "https://never-used.oast.local"]) == 0
    assert _report(capsys)["signals"]["sessions_stopped"] == 0

    legacy_client = procs.client(tmp_path)
    session = _write_session(mission_dir, jsonl, pid=legacy_client.pid)
    session.pop("process_identity")
    od._save_session(artifacts, SERVER, session)
    assert _cli(["--mode", "stop", "--mission-dir", mission_dir, "--mission-id", MISSION,
                 "--server", SERVER]) == 0
    out = _report(capsys)
    assert out["signals"]["sessions_stopped"] == 0
    assert out["signals"]["clients_unverified"] == 1
    assert legacy_client.poll() is None
    assert od._load_session(artifacts, SERVER)["status"] == "unverified"
    assert store.list_oast_sessions(MISSION, status="active")[0]["stopped_at"] is None


def test_client_binary_missing_is_reported_as_tool_unavailable(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("HOME", str(tmp_path / "homeless"))
    monkeypatch.setenv("PATH", str(tmp_path / "empty-path"))
    with pytest.raises(od.OastError) as exc:
        od._client_binary(str(tmp_path / "tools"))
    assert exc.value.kind == "TOOL_UNAVAILABLE"
    assert "onboard" in exc.value.message


def test_server_url_precedence_favors_self_hosted(monkeypatch) -> None:
    monkeypatch.delenv("REDLOOM_OAST_SERVERS", raising=False)
    monkeypatch.delenv("REDLOOM_OAST_SERVER", raising=False)
    urls = od._server_urls()
    assert urls[-2:] == ["https://oast.fun", "https://oast.pro"]
    monkeypatch.setenv("REDLOOM_OAST_SERVER", "https://oast.redloom.local")
    assert od._server_urls()[0] == "https://oast.redloom.local"
    monkeypatch.setenv("REDLOOM_OAST_SERVERS", "https://a.oast.local,https://b.oast.local")
    urls = od._server_urls()
    # An explicitly named server is the strongest statement of intent, so it is tried first, then
    # the configured fleet, and only then the public fallbacks.
    assert urls[:3] == ["https://oast.redloom.local", "https://a.oast.local", "https://b.oast.local"]
    assert urls[3] in ("https://oast.fun", "https://oast.pro")
    assert len(urls) == len(set(urls)), "no server may be tried twice"
    assert "https://oast.pro" in urls  # public fallback always retained


def test_registration_record_yields_the_payload_host_verbatim() -> None:
    # The platform correlates hosts that carry the payload id as a label, so the payload host is
    # returned whole: stripping it down to the zone produced canaries that were resolved by the
    # platform's catch-all wildcard yet delivered no interaction to the owning client.
    payload = "dcggji79vnnrm8iambp0aunhgzxns5wjx.oast.pro"
    reg = {"protocol": "registration", "qname": payload, "timestamp": "x"}
    assert od._domain_from(reg) == payload
    assert od._domain_from({"protocol": "registration", "remote": "1.2.3.4"}) == ""
    # A bare zone is not a payload: two labels cannot host a correlation id.
    assert od._domain_from({"protocol": "http", "host": "oast.pro"}) == ""
    assert od._domain_from_text("x\n[INF] " + payload + "\nServer: oast.pro\n") == payload
    assert od._domain_from_text("banner without any host") == ""


def test_open_session_reuses_a_live_client_without_spawning(tmp_path: Path, procs: _ProcJar) -> None:
    mission_dir = _mission(tmp_path)
    artifacts = od._artifacts_dir(mission_dir)
    jsonl = artifacts / f"interactions-{ART_SLUG}.jsonl"
    jsonl.write_text("", encoding="utf-8")
    holder = procs.client(tmp_path)
    _write_session(mission_dir, jsonl, pid=holder.pid)
    args = _args(mission_dir, extra=["--handshake-s", "1"])
    server, session = od._open_session(args, "/nonexistent/interactsh-client", artifacts)
    assert server == SERVER and session["pid"] == holder.pid


def test_open_session_refuses_a_recycled_pid_and_a_stopped_session(tmp_path: Path, procs: _ProcJar) -> None:
    """A session is only reusable when /proc still proves it is our listener and it was left open.

    After a harness restart the recorded pid may belong to any process, and a session written by a
    leg that already ran `--mode stop` describes a closed listener.  Reattaching to either reports a
    live listener to the planner while nothing is listening, which is the failure that made the
    first live blind-injection run look successful with zero interactions on disk.
    """
    mission_dir = _mission(tmp_path)
    artifacts = od._artifacts_dir(mission_dir)
    jsonl = artifacts / f"interactions-{ART_SLUG}.jsonl"
    jsonl.write_text("", encoding="utf-8")

    stranger = procs.idle()
    stale_session = _write_session(mission_dir, jsonl, pid=stranger.pid)
    stale_session.pop("process_identity")
    od._save_session(artifacts, SERVER, stale_session)
    args = _args(mission_dir, extra=["--handshake-s", "1"])
    try:
        od._open_session(args, "/nonexistent/interactsh-client", artifacts)
        raise AssertionError("a recycled pid must not be adopted as our listener")
    except od.OastError as exc:
        assert exc.kind == "INTEGRATION_UNAVAILABLE"
    assert stranger.poll() is None, "an unrelated workload must survive the rejection"

    holder = procs.client(tmp_path)
    session = _write_session(mission_dir, jsonl, pid=holder.pid)
    session["status"] = "stopped"
    od._save_session(artifacts, SERVER, session)
    try:
        od._open_session(args, "/nonexistent/interactsh-client", artifacts)
        raise AssertionError("a stopped session must not be adopted as a live listener")
    except od.OastError as exc:
        assert exc.kind == "INTEGRATION_UNAVAILABLE"
    # A stopped session we wrote ourselves describes *our own* client: it is closed before a fresh
    # listener is started so the platform is never left holding two payloads for one mission.  The
    # unrelated pid above survives, because /proc says it was never ours.
    holder.wait(timeout=10)
    assert holder.poll() == -signal.SIGTERM


# ------------------------------------------------------------------ adapter wiring

def _args(mission_dir: Path, *, extra: list[str] | None = None) -> Any:
    argv = ["--mode", "poll", "--mission-dir", str(mission_dir), "--mission-id", MISSION]
    if extra:
        argv += extra
    return od.build_parser().parse_args(argv)


def test_registry_exposes_the_oast_probe_with_its_contract() -> None:
    reg = AdapterRegistry(auto_discover=False)
    adapter = reg.get("oast_daemon")
    assert adapter.name == "oast_daemon"
    assert adapter.module == "harness.tools.oast_daemon"
    assert adapter.layer == "blind_injection"
    for alias in ("oob", "interactsh", "blind_ssrf_oob", "dns_canary"):
        assert reg.get(alias) is adapter
    assert adapter.requires_mission_context is True
    # Only the OAST platform is contacted, never the customer's host, so no write grant is needed.
    assert adapter.auto_grant_write is False
    contract = adapter.arg_contract()
    assert "--mode" in contract and "--poll-window-s" in contract and "--payload-type" in contract
    assert "--budget-s" in contract


def test_adapter_drops_only_flags_the_tool_does_not_have() -> None:
    adapter = AdapterRegistry(auto_discover=False).get("oast_daemon")
    args = ["--mode", "poll", "--poll-window-s", "45", "--payload-type", "blind_ssrf",
            "--stealth", "--rps", "5", "--timeout", "60"]
    dropped = adapter.dropped_builtin_args(TARGET, args)
    assert "--rps" in dropped and "--timeout" in dropped
    for keep in ("--mode", "poll", "--poll-window-s", "45", "--stealth"):
        assert keep not in dropped


def test_blind_injection_layer_is_planned_and_covered() -> None:
    from harness.core.coverage import WEB_LAYERS
    from harness.core.planner import TECHNIQUE_TIERS

    assert "blind_injection" in WEB_LAYERS
    menus = TECHNIQUE_TIERS.get("blind_injection") or []
    assert menus, "planner must offer blind_injection actions"
    tools = {row[0] for row in menus}
    assert tools == {"oast_daemon"}
    flags = " | ".join(" ".join(row[1]) for row in menus)
    for needle in ("--mode canary", "--mode daemon", "--mode poll", "--mode events", "--mode stop"):
        assert needle in flags
    # Minting canaries touches nothing but the OAST platform, so it must stay PASSIVE.
    from harness.models import RiskLevel

    passive = [list(row[1]) for row in menus if row[2] is RiskLevel.PASSIVE]
    assert any(a[:2] == ["--mode", "canary"] for a in passive)
    assert ["--mode", "poll"] and any(a[:2] == ["--mode", "poll"] for a in
                                     [list(row[1]) for row in menus])


# ------------------------------------------------------------------ memory layer

def test_memory_oast_session_and_event_round_trip(tmp_path: Path) -> None:
    store = MissionStore(_mission(tmp_path))
    sid = store.upsert_oast_session(MISSION, server=SERVER, domain=PLATFORM_DOMAIN, tag="mmoasttest",
                                    client_pid=4242, status="active")
    assert sid > 0
    rows = store.list_oast_sessions(MISSION)
    assert len(rows) == 1 and rows[0]["status"] == "active" and rows[0]["client_pid"] == 4242

    # Re-upsert with blanks must not erase the domain/tag learned at registration.
    store.upsert_oast_session(MISSION, server=SERVER, status="stopped")
    rows = store.list_oast_sessions(MISSION, status="stopped")
    assert len(rows) == 1 and rows[0]["domain"] == PLATFORM_DOMAIN and rows[0]["tag"] == "mmoasttest"
    assert rows[0]["client_pid"] == 4242 and rows[0]["stopped_at"]
    assert store.list_oast_sessions(MISSION, status="active") == []

    # A first write with no pid — exactly what `--mode stop` records for a session whose client is
    # already gone — must still create the row. `INSERT OR IGNORE` used to swallow the NOT NULL
    # violation and lose the ledger entry in silence, which would strand an interaction client with
    # no recorded handle; an explicit conflict target ignores only the intended duplicate.
    fresh = store.upsert_oast_session(MISSION, server="https://b.oast.local", status="stopped")
    assert fresh > 0
    both = store.list_oast_sessions(MISSION, status="stopped")
    assert [row["server"] for row in both] == ["https://b.oast.local", SERVER]
    assert both[0]["client_pid"] == 0 and both[0]["domain"] == ""

    label = "mmoasttest-h7-blind_ssrf-a1b2c3d4e5"
    first = store.record_oob_event(MISSION, canary=f"{label}.{PLATFORM_DOMAIN}", hypothesis_id=7,
                                  endpoint="/api/v1/quote", param="url", payload_type="blind_ssrf",
                                  protocol="http", matched_label=label,
                                  raw={"protocol": "http", "remote": "203.0.113.7"})
    assert first is not None
    # UNIQUE(mission_id, protocol, matched_label): a retry of one callback is one piece of evidence.
    assert store.record_oob_event(MISSION, canary=f"{label}.{PLATFORM_DOMAIN}", hypothesis_id=7,
                                  endpoint="/api/v1/quote", param="url", payload_type="blind_ssrf",
                                  protocol="http", matched_label=label, raw={"protocol": "http"}) is None
    assert store.count_oob_events(MISSION) == 1
    assert store.list_oob_events(MISSION, hypothesis_id=7)[0]["matched_label"] == label
    assert store.list_oob_events(MISSION, hypothesis_id=8) == []

    other = store.record_oob_event(MISSION, canary="x.local", hypothesis_id=8, endpoint="/e",
                                   param="p", payload_type="cmdi", protocol="dns",
                                   matched_label="mmoasttest-h8-cmdi-abcdef1234", raw={"protocol": "dns"})
    assert other is not None
    assert [r["matched_label"] for r in store.list_oob_events(MISSION, hypothesis_id=8)] == [
        "mmoasttest-h8-cmdi-abcdef1234"]
    assert store.list_oob_events(MISSION, canary=f"{label}.{PLATFORM_DOMAIN}")[0]["protocol"] == "http"
    assert store.delete_oob_events(MISSION) == 2
    assert store.count_oob_events(MISSION) == 0
