"""TASK-16: HTTP/2 single-packet race engine tests.

Covers the headline primitive (H2 single-packet burst reproducing a double-redeem against a
sleeps-before-lock fixture), the H1.1 parallel last-byte fallback, the auto fallback ladder, the
deterministic before/after read-back state-diff oracle (with a hard 0-false-positive guarantee on
a properly guarded endpoint), the race_state_diff verifier gate, and the CLI safety contract
(write-gating via the shared egress X-BH-Allow-Write marker, INTEGRATION_UNAVAILABLE exit code).

The race fixtures speak real protocols on localhost only, so nothing here touches a live program.
"""
from __future__ import annotations

import json
import queue
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

h2 = pytest.importorskip("h2", reason="python h2 package required for the race primitive")
import h2.config  # noqa: E402
import h2.connection  # noqa: E402
import h2.events  # noqa: E402

import harness.tools.race_engine as R  # noqa: E402
from harness.models import StructuredToolResult  # noqa: E402
from harness.core.verifiers import DeterministicVerifier  # noqa: E402

RACE_SLEEP = 0.2  # widens the check-to-use window so the race is deterministic, not lucky


# ---------------------------------------------------------------------------
# Fixture 1: a real h2c (prior-knowledge) origin.  The /coupon/redeem handler
# reads the remaining-count, SLEEPS before the mutation (no atomicity), so a
# single-packet burst observes the pre-state on every stream -> double redeem.
# The /guarded/redeem handler holds a lock across check+act -> exactly one.
# ---------------------------------------------------------------------------

class _H2RaceServer:
    def __init__(self) -> None:
        self.state = {"count": 0, "remaining": 1}
        self.last_ua: list[str] = []
        self.lock = threading.Lock()
        self.listener = socket.socket()
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        self.listener.listen(128)
        self._stop = threading.Event()
        threading.Thread(target=self._accept, daemon=True).start()

    def app(self, method, path):
        if method == "GET" and path in ("/coupon/state", "/guarded/state"):
            return 200, json.dumps({"count": self.state["count"], "remaining": self.state["remaining"]})
        if method == "POST" and path == "/coupon/redeem":
            rem = self.state["remaining"]      # read
            time.sleep(RACE_SLEEP)             # <- check-to-use window
            if rem > 0:                        # act (guarded by a stale read)
                self.state["count"] += 1
                self.state["remaining"] -= 1
            return 200, '{"ok": true}'
        if method == "POST" and path == "/guarded/redeem":
            with self.lock:                    # atomic check-and-act
                if self.state["remaining"] > 0:
                    self.state["count"] += 1
                    self.state["remaining"] -= 1
                else:
                    return 200, '{"ok": false, "reason": "exhausted"}'
            return 200, '{"ok": true}'
        return 404, "not found"

    def _accept(self) -> None:
        while not self._stop.is_set():
            try:
                c, _ = self.listener.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(c,), daemon=True).start()

    def _handle(self, sock: socket.socket) -> None:
        cfg = h2.config.H2Configuration(client_side=False, header_encoding="utf-8")
        conn = h2.connection.H2Connection(config=cfg)
        conn.initiate_connection()
        sock.sendall(conn.data_to_send())
        bodies: dict[int, bytes] = {}
        meta: dict[int, tuple] = {}
        outq: "queue.Queue[tuple]" = queue.Queue()
        pool = ThreadPoolExecutor(max_workers=64)
        # Never block in recv(): drain the async response queue on every recv-timeout iteration,
        # otherwise thread-pool responses produced after the request would never be flushed.
        sock.settimeout(0.05)
        try:
            while not self._stop.is_set():
                try:
                    data = sock.recv(65535)
                    if not data:
                        break
                except socket.timeout:
                    data = b""
                if data:
                    for ev in conn.receive_data(data):
                        if isinstance(ev, h2.events.RequestReceived):
                            d = dict(ev.headers)
                            ua = d.get("user-agent")
                            if ua is not None:
                                self.last_ua.append(ua)
                            meta[ev.stream_id] = (d.get(":method"), d.get(":path"))
                            bodies.setdefault(ev.stream_id, b"")
                        elif isinstance(ev, h2.events.DataReceived):
                            bodies[ev.stream_id] = bodies.get(ev.stream_id, b"") + ev.data
                            conn.acknowledge_received_data(ev.flow_controlled_length, ev.stream_id)
                        elif isinstance(ev, h2.events.StreamEnded):
                            sid = ev.stream_id
                            method, path = meta.get(sid, ("GET", "/"))
                            pool.submit(self._worker, sid, method, path, outq)
                        elif isinstance(ev, h2.events.ConnectionTerminated):
                            raise StopIteration
                while not outq.empty():
                    sid, status, text = outq.get()
                    conn.send_headers(sid, [(":status", str(status)), ("content-length", str(len(text)))], end_stream=False)
                    conn.send_data(sid, text.encode(), end_stream=True)
                out = conn.data_to_send()
                if out:
                    sock.sendall(out)
        except (StopIteration, OSError):
            pass
        finally:
            pool.shutdown(wait=False)
            try:
                sock.close()
            except OSError:
                pass

    def _worker(self, sid, method, path, outq):
        status, text = self.app(method, path)
        outq.put((sid, status, text))

    def reset(self, remaining: int = 1) -> None:
        self.state["count"] = 0
        self.state["remaining"] = remaining

    def close(self) -> None:
        self._stop.set()
        try:
            self.listener.close()
        except OSError:
            pass


# ---------------------------------------------------------------------------
# Fixture 2: a plain HTTP/1.1 origin (no h2), used to prove the auto fallback
# ladder steps down from h2 to the H1.1 parallel last-byte burst.
# ---------------------------------------------------------------------------

class _H1RaceServer:
    def __init__(self) -> None:
        self.state = {"count": 0, "remaining": 1}
        self.lock = threading.Lock()
        outer = self

        class H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a):  # silence
                pass

            def _send(self, code, text):
                b = text.encode()
                self.send_response(code)
                self.send_header("content-length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)

            def do_GET(self):
                if self.path in ("/coupon/state", "/guarded/state"):
                    self._send(200, json.dumps({"count": outer.state["count"], "remaining": outer.state["remaining"]}))
                else:
                    self._send(404, "x")

            def do_POST(self):
                ln = int(self.headers.get("content-length", "0"))
                self.rfile.read(ln)
                if self.path == "/coupon/redeem":
                    rem = outer.state["remaining"]
                    time.sleep(RACE_SLEEP)
                    if rem > 0:
                        outer.state["count"] += 1
                        outer.state["remaining"] -= 1
                    self._send(200, '{"ok":true}')
                elif self.path == "/guarded/redeem":
                    with outer.lock:
                        if outer.state["remaining"] > 0:
                            outer.state["count"] += 1
                            outer.state["remaining"] -= 1
                        else:
                            self._send(200, '{"ok":false}')
                            return
                    self._send(200, '{"ok":true}')
                else:
                    self._send(404, "x")

        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def reset(self, remaining: int = 1) -> None:
        self.state["count"] = 0
        self.state["remaining"] = remaining

    def close(self) -> None:
        self.srv.shutdown()
        self.srv.server_close()


@pytest.fixture()
def h2_server():
    srv = _H2RaceServer()
    try:
        yield srv
    finally:
        srv.close()


@pytest.fixture()
def h1_server():
    srv = _H1RaceServer()
    try:
        yield srv
    finally:
        srv.close()


def _req(port, path, body=b'{"coupon":"WELCOME10"}'):
    return R.Request("POST", "http", "127.0.0.1", port, path, [("content-type", "application/json")], body)


# ---------------------------------------------------------------------------
# Primitive tests
# ---------------------------------------------------------------------------

def test_h2_single_packet_reproduces_double_redeem(h2_server):
    """N=30 single-packet burst over h2c: a sleeps-before-lock endpoint double-redeems,
    and the negotiated protocol is logged as h2."""
    res = R.h2_single_packet(_req(h2_server.port, "/coupon/redeem"), 30, plaintext=True, deadline_s=15)
    assert res["protocol"] == "h2"
    assert res["streams_opened"] == 30
    assert res["packet_bytes"] > 0  # the withheld final bytes were flushed as one segment
    assert len(res["statuses"]) == 30
    assert h2_server.state["count"] > 1, f"expected double-redeem, got {h2_server.state['count']}"


def test_h2_single_packet_guarded_endpoint_zero_false_positive(h2_server):
    """A properly row-locked endpoint must never be flagged: exactly one application."""
    R.h2_single_packet(_req(h2_server.port, "/guarded/redeem"), 30, plaintext=True, deadline_s=15)
    assert h2_server.state["count"] == 1, f"guarded endpoint must be exactly 1, got {h2_server.state['count']}"


def test_h1_parallel_last_byte_double_redeem(h1_server):
    """H1.1 explicit fallback: N parallel last-byte sockets still trip the racy endpoint and
    report protocol h1.1."""
    res = R.h1_parallel_last_byte(_req(h1_server.port, "/coupon/redeem"), 30, deadline_s=15)
    assert res["protocol"] == "h1.1"
    assert len(res["statuses"]) == 30
    assert h1_server.state["count"] > 1


def test_auto_ladder_falls_back_from_h2_to_h1(h1_server):
    """A plaintext origin that does not speak h2c answers the preface with silence; the auto
    ladder must detect the inconclusive h2 wave and step down to h1.1, logging the fallback."""
    res = R.burst(_req(h1_server.port, "/coupon/redeem"), 30, tls_ctx=None, protocol="auto",
                  plaintext=True, deadline_s=15)
    assert res["protocol"] == "h1.1"
    assert "h2:NO_RESPONSE" in res.get("fallbacks", [])
    assert h1_server.state["count"] > 1


def test_explicit_h2_never_silently_downgrades(h1_server):
    """An explicit h2 request must NOT silently fall back to h1.1 on a non-h2 origin; it stays
    on the h2 protocol label (with inconclusive statuses) so the operator sees a real downgrade."""
    res = R.burst(_req(h1_server.port, "/coupon/redeem"), 5, tls_ctx=None, protocol="h2",
                  plaintext=True, deadline_s=6)
    assert res["protocol"] != "h1.1"


# ---------------------------------------------------------------------------
# Read-back oracle: state extraction
# ---------------------------------------------------------------------------

def test_extract_state_json_and_explicit_field():
    assert R.extract_state('{"count": 3, "remaining": 0}') == 3.0
    assert R.extract_state('{"data": {"applications": 7}}', read_field="applications") == 7.0
    assert R.extract_state('prefix "balance": 12 suffix') == 12.0  # regex fallback
    assert R.extract_state('{"status": "ok"}') is None              # no numeric counter


# ---------------------------------------------------------------------------
# run_mode end-to-end oracle (via CLI main()), proving the state diff flags the
# race and does NOT flag the guarded endpoint (hard 0-FP acceptance gate).
# ---------------------------------------------------------------------------

def _run_cli(capsys, port, endpoint, read_path, protocol="h2", extra=None):
    argv = ["--mode", "run", "--n", "30", "--protocol", protocol,
            "--endpoints", endpoint, "--method", "POST", "--data", '{"coupon":"W"}',
            "--read-path", read_path, "--read-field", "count", "--allow-write"]
    argv += (extra or [])
    argv.append(f"http://127.0.0.1:{port}")
    code = R.main(argv)
    out = capsys.readouterr().out
    return code, json.loads(out)


def test_run_mode_flags_race_via_state_diff(h2_server, capsys):
    code, res = _run_cli(capsys, h2_server.port, "/coupon/redeem", "/coupon/state", protocol="h2")
    assert code == 0
    cands = res["candidate_findings"]
    assert len(cands) == 1, f"expected exactly one flagged race, got {len(cands)}"
    c = cands[0]
    assert c["verifier_type"] == "race_state_diff"
    assert c["protocol"] == "h2"
    assert c["race_won"] is True and c["readback_confirmed"] is True
    assert c["applications"] > 1
    assert c["before_state"] is not None and c["after_state"] is not None
    assert c["before_state"] < c["after_state"]
    assert c["cve_cwe"] == "CWE-362"
    assert c["severity"] in ("HIGH", "CRITICAL")


def test_run_mode_guarded_endpoint_zero_false_positive(h2_server, capsys):
    _code, res = _run_cli(capsys, h2_server.port, "/guarded/redeem", "/guarded/state", protocol="h2")
    assert res["candidate_findings"] == []
    pe = res["signals"]["per_endpoint"][0]
    assert pe["race_won"] is False
    assert pe["applications"] <= 1


def test_run_mode_h1_fallback_flags_race(h1_server, capsys):
    code, res = _run_cli(capsys, h1_server.port, "/coupon/redeem", "/coupon/state", protocol="auto")
    assert code == 0
    assert len(res["candidate_findings"]) == 1
    assert res["candidate_findings"][0]["protocol"] == "h1.1"
    assert res["candidate_findings"][0]["applications"] > 1


def test_run_mode_guarded_zero_fp_h1(h1_server, capsys):
    _code, res = _run_cli(capsys, h1_server.port, "/guarded/redeem", "/guarded/state", protocol="auto")
    assert res["candidate_findings"] == []


# ---------------------------------------------------------------------------
# race_state_diff verifier gate (never weakens the oracle)
# ---------------------------------------------------------------------------

def _winning_candidate(**over):
    cand = {
        "class": "race_condition", "cve_cwe": "CWE-362",
        "title": "HTTP request smuggling-adjacent race on POST /coupon/redeem (h2 single-packet)",
        "affected_asset": "http://127.0.0.1:9/coupon/redeem", "verifier_type": "race_state_diff",
        "proof_summary": "30-stream h2 single-packet burst committed 27 applications of a one-shot "
                         "coupon redemption (0 -> 27), confirmed by before/after read-back.",
        "confirmed": True, "race_won": True, "readback_confirmed": True,
        "before_state": 0, "after_state": 27, "applications": 27, "stream_count": 30,
        "protocol": "h2", "run_id": "a" * 32, "idempotency_supported": False,
        "severity": "HIGH",
    }
    cand.update(over)
    return cand


def _result(cand):
    return StructuredToolResult(tool_name="race_engine", target=cand["affected_asset"], args=["--mode", "run"],
                                exit_code=0, duration_s=1.0, candidate_findings=[cand])


def test_verifier_accepts_winning_race():
    v = DeterministicVerifier()
    verified = v.verify_result(_result(_winning_candidate()))
    assert len(verified) == 1
    vf = verified[0]
    assert vf.verifier_type == "race_state_diff"
    assert "CWE-362" in vf.cve_cwe


@pytest.mark.parametrize("over", [
    {"applications": 1},                 # exactly-once: not a race
    {"applications": 0},                 # inconclusive read-back
    {"readback_confirmed": False},       # missing both read-backs
    {"race_won": False},                 # engine itself declined to flag
    {"confirmed": False},                # unconfirmed
    {"before_state": None},              # missing state evidence
    {"run_id": ""},                      # non-traceable
    {"severity": "INFO"},                # informational is not a race finding
])
def test_verifier_rejects_weak_race_candidates(over):
    v = DeterministicVerifier()
    assert v.verify_result(_result(_winning_candidate(**over))) == []


# ---------------------------------------------------------------------------
# Safety: kill switch, egress write-marker, INTEGRATION_UNAVAILABLE contract
# ---------------------------------------------------------------------------

def test_kill_switch_trips_above_error_rate():
    args = R.build_parser().parse_args(["--n", "30", "--kill-error-rate", "0.5"])
    assert R._kill_switch({"attempts": 1, "errors": 20}, args) is False          # below 2 attempts
    assert R._kill_switch({"attempts": 2, "errors": 10}, args) is False          # 10/60 ok
    assert R._kill_switch({"attempts": 2, "errors": 40}, args) is True           # 40/60 > 0.5


class _StubPolicy:
    """Mimics the shared egress policy: a write is only permitted when the X-BH-Allow-Write
    marker is present.  Records the header it saw so we can assert the engine injects it."""

    def __init__(self):
        self.last_headers = None

    def authorize(self, method, url, headers, body, allow_write=False):
        self.last_headers = {k.lower(): v for k, v in headers}
        if method not in ("GET", "HEAD"):
            if not (allow_write and self.last_headers.get("x-bh-allow-write") == "1"):
                raise RuntimeError("WRITE_BLOCKED")


class _StubService:
    def __init__(self):
        self.policy = _StubPolicy()


def test_egress_injects_write_marker_for_burst():
    egress = R.Egress(service=_StubService(), allow_write=True)
    egress.authorize(_req(9, "/coupon/redeem"), burst_cost=30)  # must not raise
    assert egress.service.policy.last_headers.get("x-bh-allow-write") == "1"


def test_egress_blocks_write_without_marker():
    egress = R.Egress(service=_StubService(), allow_write=False)
    with pytest.raises(Exception):
        egress.authorize(_req(9, "/coupon/redeem"), burst_cost=30)


def test_integration_unavailable_when_replay_enabled_but_mission_missing(capsys, monkeypatch):
    """When REDLOOM_HTTP_REPLAY_ENABLED=1 but mission wiring is absent, the engine must exit 2
    with a single INTEGRATION_UNAVAILABLE JSON object, never a traceback."""
    monkeypatch.setenv("REDLOOM_HTTP_REPLAY_ENABLED", "1")
    monkeypatch.delenv("REDLOOM_HTTP_MISSION_WRITES", raising=False)
    code = R.main(["--mode", "run", "--endpoints", "/coupon/redeem", "http://127.0.0.1:9"])
    out = capsys.readouterr().out
    res = json.loads(out)  # still valid JSON on failure
    assert code == 2
    assert res["signals"]["error_kind"] == "INTEGRATION_UNAVAILABLE"


def test_status_mode_never_sends(tmp_path, capsys):
    code = R.main(["--mode", "status", "--mission-dir", str(tmp_path), "--mission-id", "m1"])
    res = json.loads(capsys.readouterr().out)
    assert code == 0
    assert res["signals"]["mode"] == "status"
    assert res["candidate_findings"] == []


# ---------------------------------------------------------------------------
# Compliance: bounty-mandated headers (e.g. the researcher-contact User-Agent that BP-0002
# requires on EVERY request) must reach the raw-socket burst, not just the shared egress path.
# ---------------------------------------------------------------------------

def test_h2_burst_sends_compliance_user_agent(h2_server):
    """End-to-end: a request carrying a compliance UA must have it preserved through the H2
    single-packet builder (previously clobbered by the module default)."""
    ua = "redloom-researcher/1.0 (+operator@example.com)"
    req = R.Request("POST", "http", "127.0.0.1", h2_server.port, "/coupon/redeem",
                    [("content-type", "application/json"), ("User-Agent", ua)], b'{"coupon":"WELCOME10"}')
    res = R.h2_single_packet(req, 4, plaintext=True, deadline_s=15)
    assert res["statuses"]
    assert h2_server.last_ua, "fixture observed no User-Agent at all"
    assert all(v == ua for v in h2_server.last_ua)
    assert R.USER_AGENT not in h2_server.last_ua  # the bare default must never leak through


def test_h1_bytes_preserves_explicit_user_agent():
    req = R.Request("POST", "http", "127.0.0.1", 9, "/x", [("User-Agent", "COMPLY/1")], b"{}")
    raw = req.h1_bytes().decode("latin-1")
    assert raw.count("User-Agent:") == 1
    assert "User-Agent: COMPLY/1\r\n" in raw


def test_h1_bytes_falls_back_to_default_user_agent():
    req = R.Request("GET", "http", "127.0.0.1", 9, "/x", [], b"")
    raw = req.h1_bytes().decode("latin-1")
    assert f"User-Agent: {R.USER_AGENT}\r\n" in raw


def test_apply_required_headers_overwrites_case_insensitively(monkeypatch):
    monkeypatch.setattr(R, "REQUIRED_HEADERS", {"User-Agent": "COMPLY/9", "X-Contact": "op@x"})
    out = R._apply_required_headers([("user-agent", "old"), ("Accept", "*/*")])
    seen = {}
    for k, v in out:
        assert k.lower() not in seen  # no duplicate keys
        seen[k.lower()] = v
    assert seen["user-agent"] == "COMPLY/9"
    assert seen["x-contact"] == "op@x"
    assert seen["accept"] == "*/*"


def test_build_request_stamps_compliance_headers(monkeypatch):
    monkeypatch.setattr(R, "REQUIRED_HEADERS", {"User-Agent": "COMPLY/UA"})
    args = R.build_parser().parse_args(["--endpoints", "/x", "http://h"])
    req = R.build_request(args, {"method": "POST", "path": "/x"}, "http://h", [("Authorization", "Bearer t")])
    assert R._pick_header(req.headers, "user-agent") == "COMPLY/UA"  # stamped even with no egress
    assert R._pick_header(req.headers, "authorization") == "Bearer t"  # auth preserved


class _CompliancePolicy:
    """Mimics harness.policy.http_egress: returns the effective header set with the required
    compliance headers merged in and the internal write marker stripped."""

    def __init__(self, required):
        self.required = required

    def authorize(self, method, url, headers, body, allow_write=False):
        out = [(k, v) for k, v in headers if k.lower() != "x-bh-allow-write"]
        for k, v in self.required.items():
            out = [(a, b) for a, b in out if a.lower() != k.lower()] + [(k, v)]
        return out


class _Svc:
    def __init__(self, policy):
        self.policy = policy


def test_egress_authorize_adopts_compliance_headers():
    """Egress.authorize must adopt the policy's effective headers back onto the request so the
    burst + read-back send them (the pre-fix bug discarded that return value)."""
    svc = _Svc(_CompliancePolicy({"User-Agent": "COMPLY/UA", "X-Program": "BP-0002"}))
    egress = R.Egress(service=svc, allow_write=True)
    req = _req(9, "/coupon/redeem")
    eff = egress.authorize(req, burst_cost=30)
    assert isinstance(eff, list)
    assert R._pick_header(req.headers, "user-agent") == "COMPLY/UA"
    assert R._pick_header(req.headers, "x-program") == "BP-0002"
    assert R._pick_header(req.headers, "x-bh-allow-write") is None  # internal marker not forwarded
    assert R._pick_header(req.headers, "host") is None  # transport-managed by the builders
