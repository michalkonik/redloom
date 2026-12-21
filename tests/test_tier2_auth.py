"""Tier-2 Angle 2.1 (authenticated logic abuse & BOLA): tool modes, oracle logic,
verifier gates, planner wiring, and a full-chain integration run against a synthetic
vulnerable lab app (tests/lab_auth_app.py, loopback only, no live network)."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest

from harness.core.verifiers import DeterministicVerifier
from harness.models import FindingTier, StructuredToolResult

TOKEN_A = "tok-AAAA-1111-2222-3333"
TOKEN_B = "tok-BBBB-1111-2222-3333"
ORIGIN = "https://shop.test"


class FakeResp:
    def __init__(self, status: int, body, url: str, headers: dict | None = None):
        self.status_code = status
        self.headers = headers or {}
        self._body = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.url = url

    def iter_bytes(self):
        yield self._body


class FakeClient:
    """Streaming-capable httpx test double: routes (METHOD, exact-url-or-regex-less) responses."""

    def __init__(self, routes: dict[tuple[str, str], list | dict]):
        self.routes = routes
        self.calls: list[tuple[str, str, dict]] = []

    class _Ctx:
        def __init__(self, resp):
            self.resp = resp

        def __enter__(self):
            return self.resp

        def __exit__(self, *a):
            return False

    def stream(self, method: str, url: str, **kw):
        self.calls.append((method.upper(), url, kw))
        handler = self.routes.get((method.upper(), url))
        if handler is None:  # httpx normalizes bare-origin URLs ("https://x" -> "https://x/")
            alt = url + "/" if not url.endswith("/") else url.rstrip("/")
            handler = self.routes.get((method.upper(), alt))
        if handler is None:
            return FakeClient._Ctx(FakeResp(404, {"error": "API endpoint not found"}, url))
        if callable(handler):
            resp = handler(method.upper(), url, kw)
        else:
            resp = handler
        if isinstance(resp, tuple):
            status, body = resp
            body = dict(body) if isinstance(body, dict) else body
            resp = FakeResp(status, body, url)
        return FakeClient._Ctx(resp)


def _state_file(tmp_path: Path, **over) -> Path:
    state = {
        "origin": ORIGIN,
        "auth_mode": "registered",
        "identity_a": {"kind": "token", "token": TOKEN_A, "scheme": "Bearer", "email": "a@x.test"},
        "identity_b": {"kind": "token", "token": TOKEN_B, "scheme": "Bearer", "email": "b@x.test"},
        "js_literals": [], "js_templates": [],
    }
    state.update(over)
    p = tmp_path / "state.json"
    p.write_text(json.dumps(state), encoding="utf-8")
    return p


def _deadline():
    import time
    return time.monotonic() + 60.0


def _auth(kw: dict) -> str:
    return (kw.get("headers") or {}).get("Authorization", "")


# ------------------------------------------------------------------ bootstrap

def test_bootstrap_registers_two_identities_and_hides_tokens(tmp_path: Path) -> None:
    reg_count = {"n": 0}

    def register(method, url, kw):
        reg_count["n"] += 1
        body = kw.get("json") or {}
        return FakeResp(201, {"token": f"tok-{body.get('email','?')}-9f8e7d6c5b4a3210"}, url)

    client = FakeClient({
        ("GET", ORIGIN + "/"): FakeResp(200, b"<html><body>app</body></html>", ORIGIN + "/", {"content-type": "text/html"}),
        ("POST", ORIGIN + "/api/auth/register"): register,
    })
    out = __import__("harness.tools.tier2_auth", fromlist=["x"]).mode_bootstrap(
        ORIGIN, client, timeout_s=5, deadline=_deadline(), stealth=False,
        state_file=str(tmp_path / "st.json"), allow_write=True)
    sig = out["signals"]
    assert sig["auth_mode"] == "registered"
    assert sig["identity_a"]["token_fingerprint"] and sig["identity_b"]["token_fingerprint"]
    blob = json.dumps(out)
    assert "tok-bh-probe-a" not in blob and "Bh!2026" not in blob  # raw token/password never leak
    state = json.loads((tmp_path / "st.json").read_text())
    assert state["identity_a"]["token"].startswith("tok-bh-probe-a")
    assert (tmp_path / "st.json").stat().st_mode & 0o777 == 0o600


def test_bootstrap_operator_env_tokens_short_circuit(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setenv("BH_AUTH_TOKEN_A", "env-token-alpha-0001112223")
    monkeypatch.setenv("BH_AUTH_TOKEN_B", "env-token-bravo-0001112223")
    client = FakeClient({})
    out = __import__("harness.tools.tier2_auth", fromlist=["x"]).mode_bootstrap(
        ORIGIN, client, timeout_s=5, deadline=_deadline(), state_file=str(tmp_path / "s.json"), allow_write=True)
    assert out["signals"]["auth_mode"] == "env_credentials"
    assert client.calls == []  # operator creds must not touch the network for discovery


def test_bootstrap_captcha_degrades_to_reason_not_finding(tmp_path: Path) -> None:
    client = FakeClient({
        ("GET", ORIGIN + "/"): FakeResp(200, b"<html>plain</html>", ORIGIN + "/"),
        ("POST", ORIGIN + "/api/auth/register"): FakeResp(400, {"error": "captcha required"}, ORIGIN + "/api/auth/register"),
    })
    out = __import__("harness.tools.tier2_auth", fromlist=["x"]).mode_bootstrap(
        ORIGIN, client, timeout_s=5, deadline=_deadline(), state_file=str(tmp_path / "s.json"), allow_write=True)
    assert out["candidate_findings"] == []
    assert out["signals"]["auth_mode"] == "unavailable"
    assert out["signals"]["reason"] == "captcha"


def test_bootstrap_requires_write_or_creds(tmp_path: Path) -> None:
    client = FakeClient({})
    out = __import__("harness.tools.tier2_auth", fromlist=["x"]).mode_bootstrap(
        ORIGIN, client, timeout_s=5, deadline=_deadline(), state_file=str(tmp_path / "s.json"), allow_write=False)
    assert out["signals"]["reason"] == "write_not_allowed"


def test_bootstrap_operator_password_login_failure_reports_requests(monkeypatch, tmp_path: Path) -> None:
    """Operator password creds that fail to mint a token must report the login attempts
    they actually made (regression: requests was hard-stuck at 0, which made the
    reflector hallucinate 'credentials invalid or expired')."""
    for v in ("BH_AUTH_TOKEN_A", "BH_AUTH_TOKEN_B"):
        monkeypatch.delenv(v, raising=False)
    monkeypatch.setenv("BH_AUTH_USER_A", "operator@example.com")
    monkeypatch.setenv("BH_AUTH_PASS_A", "correct-but-sandbox-rejects-horse")
    monkeypatch.setenv("BH_AUTH_LOGIN_URL", "/login/auth")  # single deterministic candidate
    client = FakeClient({})  # everything 404s -> no credential minted, but requests ARE issued
    out = __import__("harness.tools.tier2_auth", fromlist=["x"]).mode_bootstrap(
        ORIGIN, client, timeout_s=5, deadline=_deadline(), state_file=str(tmp_path / "s.json"), allow_write=True)
    sig = out["signals"]
    assert sig["auth_mode"] == "unavailable"
    assert sig["reason"] == "env_credentials_login_failed"
    assert sig["requests"] > 0, "login attempts must be reported, not hard-zeroed"
    assert client.calls, "a login POST must actually have been attempted"
    assert "submitted" in sig["hint"] and "rejected" not in sig["hint"]


def test_bootstrap_operator_password_no_login_endpoint_is_not_login_failed(monkeypatch, tmp_path: Path) -> None:
    """With no reachable login candidate at all (0 LOGIN attempts), the signal must say the
    login endpoint was unreachable, not that the password was rejected. JS mining for a Firebase
    key may still issue GET recon - those must NOT be counted as login attempts."""
    for v in ("BH_AUTH_TOKEN_A", "BH_AUTH_TOKEN_B", "BH_AUTH_LOGIN_URL", "BH_AUTH_FIREBASE_KEY"):
        monkeypatch.delenv(v, raising=False)
    monkeypatch.setenv("BH_AUTH_USER_A", "operator@example.com")
    monkeypatch.setenv("BH_AUTH_PASS_A", "whatever")
    monkeypatch.setattr(__import__("harness.tools.tier2_auth", fromlist=["x"]), "LOGIN_VOCAB", [])
    client = FakeClient({})
    out = __import__("harness.tools.tier2_auth", fromlist=["x"]).mode_bootstrap(
        ORIGIN, client, timeout_s=5, deadline=_deadline(), state_file=str(tmp_path / "s.json"), allow_write=True)
    sig = out["signals"]
    assert sig["auth_mode"] == "unavailable"
    assert sig["reason"] == "login_endpoint_unreachable"
    # JS recon (GETs) may run looking for a Firebase key, but no login POST was ever issued.
    posts = [c for c in client.calls if c[0] == "POST"]
    assert posts == [], f"no login POST expected when the endpoint is unreachable, got {posts}"
    assert "0 login" in sig["hint"] and "attempt(s)" not in sig["hint"]


def test_bootstrap_operator_password_firebase_signin_succeeds(monkeypatch, tmp_path: Path) -> None:
    """Firebase Email/Password SPA (e.g. Into The Cryptoverse): an operator-forwarded password
    for a PRE-EXISTING account must be exchanged through accounts:signInWithPassword. The
    native login vocabulary (/api/login ...) 404s on a Next.js SPA and accounts:signUp would
    answer EMAIL_EXISTS, so without this the run dead-ends at env_credentials_login_failed."""
    for v in ("BH_AUTH_TOKEN_A", "BH_AUTH_TOKEN_B", "BH_AUTH_LOGIN_URL", "BH_AUTH_FIREBASE_KEY"):
        monkeypatch.delenv(v, raising=False)
    monkeypatch.setenv("BH_AUTH_USER_A", "michal.konik.praca@gmail.com")
    monkeypatch.setenv("BH_AUTH_PASS_A", "s3cr3t-operator-password")
    monkeypatch.setenv("BH_AUTH_FIREBASE_KEY", "AIzaTest-ITC-key-0123456789")
    mod = __import__("harness.tools.tier2_auth", fromlist=["x"])
    monkeypatch.setattr(mod, "LOGIN_VOCAB", [])  # SPA exposes no native login route -> go straight to firebase
    fb_url = "https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key=AIzaTest-ITC-key-0123456789"
    client = FakeClient({
        ("POST", fb_url): FakeResp(200, {
            "idToken": "eyJhbGciOi-ittest-idtoken-abcdef0123456789",
            "refreshToken": "rt-ittest-refresh-0123456789abcdef",
        }, fb_url),
    })
    out = mod.mode_bootstrap(
        ORIGIN, client, timeout_s=5, deadline=_deadline(),
        state_file=str(tmp_path / "s.json"), allow_write=True)
    sig = out["signals"]
    assert sig["auth_mode"] == "env_credentials", sig
    assert sig["identity_a"]["token_fingerprint"], sig
    blob = json.dumps(out)
    assert "s3cr3t-operator-password" not in blob and "eyJhbGciOi-ittest" not in blob  # no secret leak
    urls = [u for (_m, u, _k) in client.calls]
    assert any("signInWithPassword" in u for u in urls), urls
    assert not any("signUp" in u for u in urls), "existing-account login must NOT use signUp"
    state = json.loads((tmp_path / "s.json").read_text())
    assert state["auth_mode"] == "env_credentials"
    assert state["identity_a"]["auth_provider"] == "firebase"
    assert state["identity_a"]["obtained_via"] == "operator_env_firebase_signin"
    assert (tmp_path / "s.json").stat().st_mode & 0o777 == 0o600


def test_bootstrap_operator_refresh_token_self_heals_session(monkeypatch, tmp_path: Path) -> None:
    """Firebase Email-Link SPA (Into The Cryptoverse): the operator has NO password; the session
    is an idToken that expires in ~1h. A forwarded refreshToken must be exchanged at
    securetoken.googleapis.com so a multi-hour run keeps its session past the auth wall, and the
    minted idToken must reach the env_credentials path WITHOUT leaking into tool output."""
    for v in ("BH_AUTH_TOKEN_A", "BH_AUTH_TOKEN_B", "BH_AUTH_USER_A", "BH_AUTH_PASS_A",
              "BH_AUTH_USER_B", "BH_AUTH_PASS_B", "BH_AUTH_REFRESH_TOKEN_B",
              "BH_AUTH_LOGIN_URL", "BH_AUTH_FIREBASE_KEY"):
        monkeypatch.delenv(v, raising=False)
    monkeypatch.setenv("BH_AUTH_REFRESH_TOKEN_A", "rt-operator-refresh-0123456789abcdef")
    monkeypatch.setenv("BH_AUTH_FIREBASE_KEY", "AIzaTest-ITC-key-0123456789")
    mod = __import__("harness.tools.tier2_auth", fromlist=["x"])
    st_url = "https://securetoken.googleapis.com/v1/token?key=AIzaTest-ITC-key-0123456789"
    client = FakeClient({
        ("POST", st_url): FakeResp(200, {
            "access_token": "eyJhbGciOi-refreshed-idtoken-abcdef0123456789",
            "id_token": "eyJhbGciOi-refreshed-idtoken-abcdef0123456789",
            "refresh_token": "rt-rotated-refresh-9876543210fedcba",
            "expires_in": "3600", "token_type": "Bearer",
        }, st_url),
    })
    out = mod.mode_bootstrap(
        ORIGIN, client, timeout_s=5, deadline=_deadline(),
        state_file=str(tmp_path / "s.json"), allow_write=True)
    sig = out["signals"]
    assert sig["auth_mode"] == "env_credentials", sig
    assert sig["identity_a"]["token_fingerprint"], sig
    assert sig.get("auth_token_source") == "firebase_refresh_token", sig
    urls = [u for (_m, u, _k) in client.calls]
    assert any("securetoken.googleapis.com" in u for u in urls), urls
    # Refresh-token self-heal mints identity A; accounts:signUp is only used to mint a
    # differential identity B so two-session BOLA/Autorize probes can run. The operator's
    # existing account is never re-submitted through signInWithPassword here.
    assert not any("signInWithPassword" in u for u in urls), urls
    blob = json.dumps(out)
    assert "rt-operator-refresh" not in blob and "eyJhbGciOi-refreshed" not in blob  # no secret leak
    state = json.loads((tmp_path / "s.json").read_text())
    assert state["auth_mode"] == "env_credentials"
    assert (tmp_path / "s.json").stat().st_mode & 0o777 == 0o600


def test_try_firebase_signin_rejects_bad_credentials(tmp_path: Path) -> None:
    """Helper unit test: a signInWithPassword rejection must not fabricate a credential and
    must never fall through to accounts:signUp."""
    mod = __import__("harness.tools.tier2_auth", fromlist=["x"])
    fb_url = "https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key=K"
    client = FakeClient({
        ("POST", fb_url): FakeResp(400, {"error": {"message": "EMAIL_NOT_FOUND"}}, fb_url),
    })
    got, reason, used = mod._try_firebase_signin(ORIGIN, client, "a@b.test", "pw", "K", _deadline(), 0.0)
    assert got is None and reason == "firebase_signin_rejected" and used == 1
    assert all("signInWithPassword" in u for (_m, u, _k) in client.calls)
    # missing inputs short-circuit without any network call
    assert mod._try_firebase_signin(ORIGIN, client, "a@b.test", "", "K", _deadline(), 0.0) == (None, "no_firebase_key", 0)
    assert mod._try_firebase_signin(ORIGIN, client, "a@b.test", "pw", "", _deadline(), 0.0) == (None, "no_firebase_key", 0)


def test_surface_gates_new_login_reason_as_auth_required() -> None:
    from harness.adapters.surface import SurfaceIntelAdapter  # noqa: F401  (import smoke)
    src = Path("harness/adapters/surface.py").read_text(encoding="utf-8")
    assert "login_endpoint_unreachable" in src  # AUTH_REQUIRED gate includes the new reason


def test_tier2_required_headers_from_env(monkeypatch) -> None:
    mod = __import__("harness.tools.tier2_auth", fromlist=["x"])
    monkeypatch.delenv("REDLOOM_HTTP_REQUIRED_HEADERS", raising=False)
    assert mod._required_headers_from_env() == {}
    monkeypatch.setenv("REDLOOM_HTTP_REQUIRED_HEADERS", '{"User-Agent":"redloom-researcher/1.0 (+x@y.z)"}')
    assert mod._required_headers_from_env() == {"User-Agent": "redloom-researcher/1.0 (+x@y.z)"}
    monkeypatch.setenv("REDLOOM_HTTP_REQUIRED_HEADERS", "not-json")
    assert mod._required_headers_from_env() == {}
    monkeypatch.setenv("REDLOOM_HTTP_REQUIRED_HEADERS", '["a","b"]')  # non-dict
    assert mod._required_headers_from_env() == {}


def test_run_tier2_stamps_compliance_headers_on_client(monkeypatch, tmp_path: Path) -> None:
    """Bare `_bounded(client,'GET',url)` calls (JS asset fetch, BOLA anonymous baseline)
    inherit httpx client-default headers; the client MUST carry the program-required UA."""
    mod = __import__("harness.tools.tier2_auth", fromlist=["x"])
    captured: dict = {}

    class _CtxClient:
        def __init__(self, headers=None, **kw):
            captured["headers"] = dict(headers or {})
            captured["kw"] = kw

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def stream(self, *a, **kw):  # not reached (allow_write=False short-circuits)
            raise AssertionError("client used unexpectedly")

    monkeypatch.setattr(mod.httpx, "Client", _CtxClient)
    monkeypatch.setattr(mod, "DEFAULT_HEADERS", {"User-Agent": "redloom-researcher/1.0 (+x@y.z)", "X-Program": "BP-0002"})
    out = mod.run_tier2(ORIGIN, mode="bootstrap", timeout_s=5, budget_s=30, allow_write=False,
                        state_file=str(tmp_path / "s.json"))
    assert out["signals"]["reason"] == "write_not_allowed"
    assert captured["headers"].get("User-Agent") == "redloom-researcher/1.0 (+x@y.z)"
    assert captured["headers"].get("X-Program") == "BP-0002"



def test_bootstrap_firebase_identitytoolkit_shape(tmp_path: Path) -> None:
    js = b'var cfg={apiKey:"AIzaSyDUMMYKEY_dummykey_dummykey99",projectId:"shop-123"};fetch("/api/health");'
    client = FakeClient({
        ("GET", ORIGIN + "/"): FakeResp(200, b'<html><script src="/static/app.js"></script></html>', ORIGIN + "/"),
        ("GET", ORIGIN + "/static/app.js"): FakeResp(200, js, ORIGIN + "/static/app.js"),
        ("POST", "https://identitytoolkit.googleapis.com/v1/accounts:signUp?key=AIzaSyDUMMYKEY_dummykey_dummykey99"):
            lambda m, u, kw: FakeResp(200, {"idToken": "firebase-idtok-" + (kw.get("json") or {}).get("email", "x") * 2,
                                            "email": (kw.get("json") or {}).get("email", "")}, u),
    })
    out = __import__("harness.tools.tier2_auth", fromlist=["x"]).mode_bootstrap(
        ORIGIN, client, timeout_s=5, deadline=_deadline(), state_file=str(tmp_path / "s.json"), allow_write=True)
    assert out["signals"]["auth_mode"] == "firebase_identitytoolkit"
    assert out["signals"]["identity_a"]["token_fingerprint"]


# ------------------------------------------------------------------ bola oracle

def _bola_client(routes) -> FakeClient:
    return FakeClient(routes)


def test_bola_cross_identity_leak_becomes_candidate(tmp_path: Path) -> None:
    note = {"id": 77, "text": "SECRET-order-body", "total": 42.0}

    def notes(method, url, kw):
        auth = _auth(kw)
        if "/orders/77" in url:
            if auth.endswith(TOKEN_A) or auth.endswith(TOKEN_B):
                return FakeResp(200, dict(note, updated_at=auth), url)  # volatile key differs
            return FakeResp(401, {"error": "unauthorized"}, url)
        return FakeResp(404, {}, url)

    client = _bola_client({("GET", f"{ORIGIN}/api/orders/77"): notes})
    out = __import__("harness.tools.tier2_auth", fromlist=["x"]).mode_bola(
        ORIGIN, client, timeout_s=5, deadline=_deadline(),
        state_file=str(_state_file(tmp_path)), endpoint_list=[f"{ORIGIN}/api/orders/77"])
    cands = out["candidate_findings"]
    assert len(cands) == 1
    c = cands[0]
    assert c["verifier_type"] == "bola_cross_identity_diff"
    assert c["owner_status"] == 200 and c["attacker_status"] == 200 and c["unauth_status"] == 401
    assert c["similarity"] >= 0.92
    assert TOKEN_A not in json.dumps(out) and TOKEN_B not in json.dumps(out)


def test_bola_oracle_classifies_secure_and_public(tmp_path: Path) -> None:
    def secure(method, url, kw):  # attacker denied
        auth = _auth(kw)
        if auth.endswith(TOKEN_A):
            return FakeResp(200, {"id": 5, "text": "mine-only"}, url)
        return FakeResp(403, {"error": "forbidden"}, url)

    def public(method, url, kw):  # anonymous sees identical body
        return FakeResp(200, {"theme": "dark"}, url)

    client = _bola_client({
        ("GET", f"{ORIGIN}/api/invoices/5"): secure,
        ("GET", f"{ORIGIN}/api/config"): public,
    })
    out = __import__("harness.tools.tier2_auth", fromlist=["x"]).mode_bola(
        ORIGIN, client, timeout_s=5, deadline=_deadline(),
        state_file=str(_state_file(tmp_path)), endpoint_list=[f"{ORIGIN}/api/invoices/5", f"{ORIGIN}/api/config"])
    assert out["candidate_findings"] == []
    assert out["signals"]["secure"] == 1
    assert out["signals"]["public"] == 1


def test_bola_requires_two_identities(tmp_path: Path) -> None:
    state = {"identity_a": {"kind": "token", "token": TOKEN_A, "scheme": "Bearer"}, "identity_b": None,
             "auth_mode": "registered", "js_literals": [], "js_templates": []}
    p = tmp_path / "s1.json"
    p.write_text(json.dumps({"origin": ORIGIN, **state}))
    client = FakeClient({})
    out = __import__("harness.tools.tier2_auth", fromlist=["x"]).mode_bola(
        ORIGIN, client, timeout_s=5, deadline=_deadline(), state_file=str(p), endpoint_list=[f"{ORIGIN}/api/x/1"])
    assert out["signals"]["bola_skipped"] == "needs_two_identities"
    assert client.calls == []


def test_bola_deadline_partial_signal(tmp_path: Path) -> None:
    import time
    client = FakeClient({("GET", f"{ORIGIN}/api/orders/{i}"): lambda m, u, k: FakeResp(403, {}, u) for i in range(1, 9)})
    urls = [f"{ORIGIN}/api/orders/{i}" for i in range(1, 9)]
    out = __import__("harness.tools.tier2_auth", fromlist=["x"]).mode_bola(
        ORIGIN, client, timeout_s=5, deadline=time.monotonic(),  # already expired
        state_file=str(_state_file(tmp_path)), endpoint_list=urls)
    assert out["signals"].get("deadline_partial") is True


# ------------------------------------------------------------------ mass assignment

def test_mass_assign_readback_confirmed_and_restored(tmp_path: Path) -> None:
    profile = {}

    def me(method, url, kw):
        if method == "GET":
            return FakeResp(200, {"email": "a@x.test", "plan": "free", **profile}, url)
        profile.update(kw.get("json") or {})
        return FakeResp(200, {"ok": True}, url)

    client = FakeClient({("GET", f"{ORIGIN}/api/me"): me,
                         ("PATCH", f"{ORIGIN}/api/me"): me,
                         ("PUT", f"{ORIGIN}/api/me"): me})
    out = __import__("harness.tools.tier2_auth", fromlist=["x"]).mode_mass_assign(
        ORIGIN, client, timeout_s=5, deadline=_deadline(),
        state_file=str(_state_file(tmp_path)), allow_write=True, endpoint_list=[f"{ORIGIN}/api/me"])
    cands = out["candidate_findings"]
    assert cands and all(c["verifier_type"] == "mass_assignment_readback" for c in cands)
    role = next(c for c in cands if c["parameter"] == "role")
    assert role["readback_confirmed"] is True
    assert role["restore_status"] == "restore_http_200"
    assert profile.get("role") is None or profile.get("role") == "«none»" or profile.get("role") is None


def test_mass_assign_silent_ignore_is_not_a_finding(tmp_path: Path) -> None:
    def me(method, url, kw):
        if method == "GET":
            return FakeResp(200, {"email": "a@x.test"}, url)
        return FakeResp(200, {"ok": True}, url)  # accepts anything, persists nothing

    client = FakeClient({("GET", f"{ORIGIN}/api/me"): me,
                         ("PATCH", f"{ORIGIN}/api/me"): me,
                         ("PUT", f"{ORIGIN}/api/me"): me})
    out = __import__("harness.tools.tier2_auth", fromlist=["x"]).mode_mass_assign(
        ORIGIN, client, timeout_s=5, deadline=_deadline(),
        state_file=str(_state_file(tmp_path)), allow_write=True, endpoint_list=[f"{ORIGIN}/api/me"])
    assert out["candidate_findings"] == []
    assert out["signals"]["fields_tested"] > 0


def test_mass_assign_requires_write_and_identity(tmp_path: Path) -> None:
    mod = __import__("harness.tools.tier2_auth", fromlist=["x"])
    out = mod.mode_mass_assign(ORIGIN, FakeClient({}), timeout_s=5, deadline=_deadline(),
                               state_file=str(_state_file(tmp_path)), allow_write=False)
    assert out["signals"]["mass_assign_skipped"] == "write_not_allowed"


# ------------------------------------------------- reward-attribute escalation wiring
#
# Live-run finding (BP-0004, mission m-643198a4): the planner/LLM correctly chose the
# reward-qualifying attribute ("tier=pro" is the paid entitlement) and passed
# --escalation-field/--escalation-value, but the adapter arg filter dropped the flags and
# the tool had no such flags at all — so the decided intent never reached the wire while
# the try still recorded KEEP. These tests pin the decided-intent -> on-the-wire contract.

def test_reward_attribute_is_a_default_mass_assign_field() -> None:
    """A subscription tier attribute must be probed even when the LLM passes no flags."""
    mod = __import__("harness.tools.tier2_auth", fromlist=["x"])
    fields = dict(mod.MASS_ASSIGN_FIELDS)
    assert fields.get("tier") == "pro"
    assert fields.get("subscription") == "pro"
    assert fields.get("plan") == "premium"


def test_mass_assign_operator_escalation_field_is_tested_first(tmp_path: Path) -> None:
    """--escalation-field must be the FIRST body sent, ahead of the generic dictionary."""
    profile = {"email": "a@x.test", "tier": "lite"}

    def me(method, url, kw):
        if method == "GET":
            return FakeResp(200, dict(profile), url)
        profile.update(kw.get("json") or {})
        return FakeResp(200, {"ok": True}, url)

    client = FakeClient({("GET", f"{ORIGIN}/api/me"): me,
                         ("PATCH", f"{ORIGIN}/api/me"): me,
                         ("PUT", f"{ORIGIN}/api/me"): me})
    mod = __import__("harness.tools.tier2_auth", fromlist=["x"])
    out = mod.mode_mass_assign(
        ORIGIN, client, timeout_s=5, deadline=_deadline(),
        state_file=str(_state_file(tmp_path)), allow_write=True,
        endpoint_list=[f"{ORIGIN}/api/me"], escalation_field="tier", escalation_value="pro")
    assert out["signals"]["escalation_target"] == "tier=pro"
    patches = [kw.get("json") for (m, u, kw) in client.calls if m == "PATCH"]
    assert patches and patches[0] == {"tier": "pro"}
    tier = next(c for c in out["candidate_findings"] if c["parameter"] == "tier")
    assert tier["readback_confirmed"] is True
    assert tier["injected_value"] == '"pro"'
    assert tier["baseline_value"] == '"lite"'
    assert profile["tier"] == "lite"  # restored


def test_mass_assign_auth_header_supplies_identity_without_bootstrap_state(tmp_path: Path) -> None:
    """A session handed over on the command line must work with zero bootstrap state."""
    profile = {"email": "a@x.test", "tier": "lite"}

    def me(method, url, kw):
        if method == "GET":
            return FakeResp(200, dict(profile), url)
        profile.update(kw.get("json") or {})
        return FakeResp(200, {"ok": True}, url)

    client = FakeClient({("GET", f"{ORIGIN}/api/me"): me,
                         ("PATCH", f"{ORIGIN}/api/me"): me,
                         ("PUT", f"{ORIGIN}/api/me"): me})
    mod = __import__("harness.tools.tier2_auth", fromlist=["x"])
    missing_state = tmp_path / "no-such-state.json"
    out = mod.mode_mass_assign(
        ORIGIN, client, timeout_s=5, deadline=_deadline(),
        state_file=str(missing_state), allow_write=True, endpoint_list=[f"{ORIGIN}/api/me"],
        escalation_field="tier", escalation_value="pro",
        auth_header=f"Authorization: Bearer {TOKEN_A}")
    assert out["signals"].get("mass_assign_skipped") is None
    assert out["signals"]["identity_source"] == "auth_header"
    sent = [kw.get("headers", {}).get("Authorization") for (m, u, kw) in client.calls]
    assert sent and all(h == f"Bearer {TOKEN_A}" for h in sent)
    assert not missing_state.exists()  # read-only fallback, no state written


def test_identity_from_auth_header_parses_supported_schemes() -> None:
    mod = __import__("harness.tools.tier2_auth", fromlist=["x"])
    for raw, scheme in (("Authorization: Bearer xx1", "Bearer"), ("Bearer xx2", "Bearer"),
                        ("Token xx3", "Token"), ("JWT xx4", "JWT"), ("xx5", "Bearer")):
        ident = mod._identity_from_auth_header(raw)
        assert ident and ident["token"] in ("xx1", "xx2", "xx3", "xx4", "xx5")
        assert ident["scheme"] == scheme and ident["obtained_via"] == "operator_flag"
    assert mod._identity_from_auth_header("") is None
    # Cookie session and custom header names are honoured verbatim (no invented Bearer prefix).
    cookie = mod._identity_from_auth_header("Cookie: sid=abc; ts=1")
    assert cookie["kind"] == "cookie" and cookie["cookie"] == "sid=abc; ts=1"
    custom = mod._identity_from_auth_header("X-Auth-Token: abc123")
    assert custom["header_name"] == "X-Auth-Token" and custom["scheme"] == ""
    assert mod._request_kwargs(cookie)["headers"] == {"User-Agent": mod.USER_AGENT,
                                                      "Cookie": "sid=abc; ts=1"}
    assert mod._request_kwargs(custom)["headers"]["X-Auth-Token"] == "abc123"
    # Google-style gateway: primary token plus extra headers in one flag value.
    combo = mod._identity_from_auth_header("Authorization: Bearer gg1;;X-Goog-AuthUser: 0")
    hdrs = mod._request_kwargs(combo)["headers"]
    assert hdrs["Authorization"] == "Bearer gg1" and hdrs["X-Goog-AuthUser"] == "0"


def test_coerce_value_keeps_opaque_strings_as_strings() -> None:
    mod = __import__("harness.tools.tier2_auth", fromlist=["x"])
    assert mod._coerce_value("pro") == "pro"
    assert mod._coerce_value("true") is True and mod._coerce_value("false") is False
    assert mod._coerce_value("999999") == 999999
    assert mod._coerce_value("1.5") == 1.5
    assert mod._coerce_value('["admin"]') == ["admin"]
    assert mod._coerce_value("2024-01-02") == "2024-01-02"  # not a number


def test_bola_uses_cli_credential_and_object_id(tmp_path: Path) -> None:
    """--auth-header / --user-id must survive into the BOLA oracle (object-level checks)."""
    mod = __import__("harness.tools.tier2_auth", fromlist=["x"])
    client = FakeClient({})
    out = mod.mode_bola(ORIGIN, client, timeout_s=5, deadline=_deadline(),
                        state_file=str(tmp_path / "none.json"),
                        user_id="A6Y0GPBcl3eYuFgOT1PwgDGhhx53",
                        auth_header=f"Authorization: Bearer {TOKEN_A}")
    assert out["signals"].get("bola_user_id") == "A6Y0GPBcl3eYuFgOT1PwgDGhhx53"
    assert out["signals"].get("bola_skipped") != "no_identity"


def test_cli_forwards_escalation_and_credential_flags(monkeypatch) -> None:
    """argparse must accept the orchestrator's decided intent and forward it verbatim."""
    mod = __import__("harness.tools.tier2_auth", fromlist=["x"])
    captured: dict = {}

    def fake_run_tier2(target, **kw):
        captured["target"] = target
        captured.update(kw)
        return {"endpoints": [], "params": [], "assets": [], "candidate_findings": [], "signals": {}}

    monkeypatch.setattr(mod, "run_tier2", fake_run_tier2)
    rc = mod.main(["--mode", "mass_assign", "--escalation-field", "tier", "--escalation-value", "pro",
                   "--auth-header", f"Authorization: Bearer {TOKEN_A}", "--user-id", "USR-1",
                   "--allow-write", ORIGIN])
    assert rc == 0
    assert captured["target"] == ORIGIN
    assert captured["escalation_field"] == "tier" and captured["escalation_value"] == "pro"
    assert captured["auth_header"] == f"Authorization: Bearer {TOKEN_A}"
    assert captured["user_id"] == "USR-1"


# ------------------------------------------------------------------ logic abuse

def test_logic_abuse_coupon_replay_candidate(tmp_path: Path) -> None:
    state = {"code": "", "discount": 0}

    def coupons(method, url, kw):
        if method == "GET":
            return FakeResp(200, dict(state), url)
        body = kw.get("json") or {}
        if body.get("code"):
            state["code"] = body["code"]
            state["discount"] += 10
            return FakeResp(200, dict(state), url)
        return FakeResp(400, {"error": "missing code"}, url)

    client = FakeClient({("GET", f"{ORIGIN}/api/coupons"): coupons,
                         ("PUT", f"{ORIGIN}/api/coupons"): coupons,
                         ("POST", f"{ORIGIN}/api/coupons"): coupons})
    out = __import__("harness.tools.tier2_auth", fromlist=["x"]).mode_logic_abuse(
        ORIGIN, client, timeout_s=5, deadline=_deadline(),
        state_file=str(_state_file(tmp_path)), allow_write=True, endpoint_list=[f"{ORIGIN}/api/coupons"])
    assert len(out["candidate_findings"]) == 1
    c = out["candidate_findings"][0]
    assert c["verifier_type"] == "logic_abuse_readback" and c["readback_confirmed"] is True


# ------------------------------------------------------------------ verifier gates

def _tool_result(target: str = ORIGIN) -> StructuredToolResult:
    return StructuredToolResult(tool_name="auth_fuzz", target=target, args=[], exit_code=0,
                                duration_s=1.0, raw_stdout="{}", raw_stderr="")


def test_verifier_accepts_evidence_complete_bola_and_rejects_gaps(tmp_path: Path) -> None:
    v = DeterministicVerifier()
    res = _tool_result()
    good = {"verifier_type": "bola_cross_identity_diff", "title": "BOLA x", "affected_asset": ORIGIN,
            "owner_status": 200, "attacker_status": 200, "unauth_status": 401, "similarity": 0.97,
            "proof_summary": "p"}
    assert v.verify_candidate(good, res).tier == FindingTier.TIER_A
    for bad in (dict(good, similarity=0.5), dict(good, unauth_status=200), dict(good, attacker_status=403)):
        assert v.verify_candidate(bad, res) is None


def test_verifier_requires_readback_for_assignment_and_logic(tmp_path: Path) -> None:
    v = DeterministicVerifier()
    res = _tool_result()
    base = {"verifier_type": "mass_assignment_readback", "title": "MA x", "affected_asset": ORIGIN,
            "parameter": "role", "readback_confirmed": True, "proof_summary": "p"}
    assert v.verify_candidate(base, res).tier == FindingTier.TIER_A
    assert v.verify_candidate(dict(base, readback_confirmed=False), res) is None
    assert v.verify_candidate({k: v_ for k, v_ in base.items() if k != "parameter"}, res) is None
    logic = {"verifier_type": "logic_abuse_readback", "title": "L x", "affected_asset": ORIGIN,
             "parameter": "code", "readback_confirmed": True, "proof_summary": "p"}
    assert v.verify_candidate(logic, res).cve_cwe == "CWE-841"


# ------------------------------------------------------------------ wiring

def test_tier2_layers_areas_adapters_seeded() -> None:
    from harness.adapters.registry import AdapterRegistry
    from harness.core.autoresearch import ALL_ASSESSMENT_LAYERS
    from harness.core.coverage import AREA_CATALOG
    from harness.core.planner import TECHNIQUE_TIERS

    reg = AdapterRegistry()
    assert reg.get("auth_fuzz").binary_available()
    for alias in ("bola", "mass_assign", "logic_abuse", "auth_bootstrap"):
        assert reg.get(alias) is reg.get("auth_fuzz")
    assert "auth_fuzz" in ALL_ASSESSMENT_LAYERS
    assert len(TECHNIQUE_TIERS["auth_fuzz"]) >= 5
    areas = {a.area_key: a for a in AREA_CATALOG}
    assert areas["auth-logic-abuse"].layer == "auth_fuzz"


def test_pen_test_app_seed_includes_auth_fuzz(tmp_path: Path) -> None:
    from harness.adapters.registry import AdapterRegistry
    from harness.core.coverage import CoverageMatrix
    from harness.core.memory import MissionStore
    from harness.core.planner import HypothesisPlanner

    store = MissionStore(tmp_path)
    store.create_mission(mission_id="m-t2", prompt="/pen-test-app", target="https://app.example.com",
                         command_type="pen-test-app")
    CoverageMatrix(store).initialize("m-t2", target_kind="url", command_type="pen-test-app")
    planner = HypothesisPlanner(store, AdapterRegistry())
    planner.seed_initial_hypotheses("m-t2", command_type="pen-test-app", target="https://app.example.com")
    layers = {h["layer"] for h in store.list_hypotheses("m-t2")}
    assert "auth_fuzz" in layers


# ------------------------------------------------------------------ lab integration (loopback, no live net)

def test_full_chain_against_vulnerable_lab(tmp_path: Path) -> None:
    import time

    from tests import lab_auth_app
    from harness.tools import tier2_auth

    srv = lab_auth_app.serve(0)
    port = srv.server_address[1]
    base = f"http://127.0.0.1:{port}"
    state = str(tmp_path / "lab-state.json")
    try:
        boot = tier2_auth.run_tier2(base, mode="bootstrap", allow_write=True, state_file=state, budget_s=90)
        assert boot["signals"]["auth_mode"] == "registered", boot["signals"]

        bola = tier2_auth.run_tier2(
            base, mode="bola", state_file=state, budget_s=90,
            endpoint_list=[f"{base}/api/notes/1", f"{base}/api/notes/2", f"{base}/api/public-config", f"{base}/api/notes/99"])
        types = [c["verifier_type"] for c in bola["candidate_findings"]]
        assert types == ["bola_cross_identity_diff", "bola_cross_identity_diff"]  # notes 1+2 leak for any identity; public + 404 excluded
        leak = bola["candidate_findings"][0]
        assert "/api/notes/1" in leak["affected_asset"] or "/api/notes/2" in leak["affected_asset"]
        assert bola["signals"]["public"] == 1

        mass = tier2_auth.run_tier2(base, mode="mass_assign", allow_write=True, state_file=state, budget_s=90)
        params = {c["parameter"] for c in mass["candidate_findings"]}
        assert "role" in params and all(c["verifier_type"] == "mass_assignment_readback" for c in mass["candidate_findings"])

        logic = tier2_auth.run_tier2(base, mode="logic_abuse", allow_write=True, state_file=state, budget_s=90,
                                     endpoint_list=[f"{base}/api/coupons"])
        assert len(logic["candidate_findings"]) == 1
        assert logic["candidate_findings"][0]["verifier_type"] == "logic_abuse_readback"

        # tool OUTPUT never leaks secrets; only the 0600 state file may hold them.
        out_blob = json.dumps([boot, bola, mass, logic])
        assert "Bh!2026" not in out_blob and "tok-" not in out_blob
        state_raw = Path(state).read_text()
        assert (Path(state).stat().st_mode & 0o777) == 0o600
        state_tokens = [i.get("token") for i in (json.loads(state_raw).get(k) or {} for k in ("identity_a", "identity_b"))]
        for tok in state_tokens:
            assert tok and tok in state_raw
    finally:
        srv.shutdown()
