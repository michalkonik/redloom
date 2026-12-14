"""Zero-external-dependency mitmproxy addon for Bounties Hunter (TASK-09).

This module runs inside mitmdump's isolated virtualenv (e.g. ~/.tools/venvs/mitmproxy,
which may use a different Python minor version than the harness .venv). Therefore it
uses ONLY Python standard-library modules plus optional `mitmproxy` types.

Responsibilities:
1. Enforce the mission's ScopeGuard allowlist (hosts, URLs, CIDRs, exclusions, and
   protected third-party domains) before recording anything.
2. Normalize dynamic path segments, detect GraphQL operations, and record HTTP/HTTPS
   and WebSocket exchanges into `mission.db` (`captured_traffic` table).
3. Extract sensitive cookies, Bearer/API tokens, and CSRF tokens into a `0600`
   mission Session Vault (`<mission_dir>/sessions.json`) and redact raw secrets from
   SQLite rows, headers, bodies, and logs.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import sqlite3
from datetime import datetime, timezone
from http.cookies import SimpleCookie
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

try:
    from mitmproxy import http  # type: ignore[import-not-found]
except Exception:  # pragma: no cover - imported directly in harness unit tests without mitmproxy
    http = None  # type: ignore[assignment]


REDACTED = "[REDACTED]"
DEFAULT_MAX_BODY_CHARS = 4096

SENSITIVE_HEADER_NAMES: frozenset[str] = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "api-key",
        "x-auth-token",
        "x-access-token",
        "x-session-token",
        "x-csrf-token",
        "x-xsrf-token",
        "csrf-token",
        "xsrf-token",
        "x-bh-account-label",
    }
)

AUTH_HEADER_NAMES: frozenset[str] = frozenset(
    {
        "authorization",
        "x-api-key",
        "api-key",
        "x-auth-token",
        "x-access-token",
        "x-session-token",
    }
)

CSRF_HEADER_NAMES: frozenset[str] = frozenset(
    {
        "x-csrf-token",
        "x-xsrf-token",
        "csrf-token",
        "xsrf-token",
    }
)

SENSITIVE_JSON_KEYS: frozenset[str] = frozenset(
    {
        "password",
        "passwd",
        "pass",
        "secret",
        "client_secret",
        "token",
        "access_token",
        "accesstoken",
        "refresh_token",
        "refreshtoken",
        "id_token",
        "idtoken",
        "jwt",
        "api_key",
        "apikey",
        "session_id",
        "sessionid",
        "csrf_token",
        "csrftoken",
        "xsrf_token",
        "cookie",
        "authorization",
    }
)

BINARY_CONTENT_PREFIXES: tuple[str, ...] = (
    "image/",
    "audio/",
    "video/",
    "font/",
    "application/octet-stream",
    "application/wasm",
    "application/zip",
    "application/gzip",
    "application/pdf",
)

_UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.IGNORECASE,
)
_HEX_ID_RE = re.compile(r"^[0-9a-f]{16,}$", re.IGNORECASE)
_INT_ID_RE = re.compile(r"^\d{1,20}$")
_GQL_OP_RE = re.compile(r"\b(?:query|mutation|subscription)\s+([A-Za-z_][A-Za-z0-9_]*)", re.IGNORECASE)
_BEARER_RE = re.compile(r"(Bearer\s+)[A-Za-z0-9._\-+/=]{8,}", re.IGNORECASE)
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*\b")


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _extract_host(url_or_host: str) -> str:
    raw = (url_or_host or "").strip()
    if not raw:
        return ""
    if "://" in raw:
        parsed = urlparse(raw)
        return (parsed.hostname or "").lower()
    host = raw.split("/")[0].split(":")[0].strip().lower()
    return host


def _host_matches(host: str, pattern: str) -> bool:
    h = (host or "").strip().lower().rstrip(".")
    p = (pattern or "").strip().lower().rstrip(".")
    if not h or not p:
        return False
    if p.startswith("*."):
        base = p[2:]
        return h == base or h.endswith("." + base)
    return h == p


def is_url_in_scope(url: str, policy: dict[str, Any]) -> bool:
    """Evaluate whether a URL is strictly inside the mission's ScopeGuard policy."""
    raw = (url or "").strip()
    if not raw:
        return False
    parsed = urlparse(raw)
    host = (parsed.hostname or "").lower()
    path = parsed.path or "/"
    if not host:
        return False

    # 1. Excluded hosts always win
    for ex_host in policy.get("excluded_hosts") or []:
        if _host_matches(host, str(ex_host)):
            return False

    # 2. Excluded path prefixes always win
    for ex_path in policy.get("excluded_paths") or []:
        ep = str(ex_path or "").strip()
        if ep and path.startswith(ep):
            return False

    # 3. Check explicit allowlist match (hosts, URLs, CIDRs)
    allowed = False
    allowed_hosts: list[str] = []
    for h in policy.get("hosts") or []:
        eh = _extract_host(str(h))
        if eh:
            allowed_hosts.append(eh)
    for u in policy.get("urls") or []:
        eh = _extract_host(str(u))
        if eh:
            allowed_hosts.append(eh)

    for pat in allowed_hosts:
        if _host_matches(host, pat):
            allowed = True
            break

    if not allowed and policy.get("cidrs"):
        try:
            ip_obj = ipaddress.ip_address(host)
            for cidr in policy.get("cidrs") or []:
                try:
                    if ip_obj in ipaddress.ip_network(str(cidr), strict=False):
                        allowed = True
                        break
                except ValueError:
                    continue
        except ValueError:
            pass

    if not allowed:
        return False

    # 4. Protected third-party domains unless explicitly listed in allowlist
    protected = policy.get("protected_domains") or []
    explicit_exact = {h for h in allowed_hosts if not h.startswith("*.")}
    for pdom in protected:
        pd = str(pdom).strip().lower()
        if pd and (host == pd or host.endswith("." + pd)):
            if host not in explicit_exact and pd not in explicit_exact:
                return False

    return True


def normalize_path(path: str) -> str:
    """Normalize dynamic path segments into stable templates."""
    raw = (path or "/").split("?", 1)[0].strip() or "/"
    if not raw.startswith("/"):
        raw = "/" + raw
    parts = raw.split("/")
    out: list[str] = []
    for seg in parts:
        if not seg:
            out.append("")
            continue
        if _UUID_RE.match(seg):
            out.append("{uuid}")
        elif _INT_ID_RE.match(seg):
            out.append("{int_id}")
        elif _HEX_ID_RE.match(seg):
            out.append("{hex_id}")
        else:
            out.append(seg)
    normalized = "/".join(out)
    return normalized if normalized.startswith("/") else "/" + normalized


def detect_graphql(url: str, headers: dict[str, str], body: str) -> tuple[bool, str]:
    """Detect GraphQL requests and extract the operation name if present."""
    path = (urlparse(url).path or "").lower()
    ctype = ""
    for k, v in headers.items():
        if k.lower() == "content-type":
            ctype = str(v).lower()
            break

    is_gql_path = any(tok in path for tok in ("/graphql", "/gql"))
    is_gql_ctype = "application/graphql" in ctype

    op_name = ""
    is_gql_body = False
    stripped = (body or "").strip()
    if stripped.startswith("{") or stripped.startswith("["):
        try:
            payload = json.loads(stripped)
            obj = payload[0] if isinstance(payload, list) and payload and isinstance(payload[0], dict) else payload
            if isinstance(obj, dict) and isinstance(obj.get("query"), str):
                is_gql_body = True
                raw_op = obj.get("operationName")
                if isinstance(raw_op, str) and raw_op.strip():
                    op_name = raw_op.strip()[:120]
                else:
                    m = _GQL_OP_RE.search(obj["query"])
                    if m:
                        op_name = m.group(1)[:120]
        except (ValueError, TypeError):
            pass
    elif is_gql_ctype and stripped:
        m = _GQL_OP_RE.search(stripped)
        if m:
            op_name = m.group(1)[:120]

    is_graphql = is_gql_body or is_gql_ctype or (is_gql_path and bool(stripped or op_name))
    return is_graphql, op_name


def redact_headers(headers: dict[str, str]) -> dict[str, str]:
    """Return a copy of headers with all sensitive auth/cookie/CSRF values redacted."""
    out: dict[str, str] = {}
    for k, v in headers.items():
        lk = str(k).strip().lower()
        if lk in SENSITIVE_HEADER_NAMES or any(tok in lk for tok in ("secret", "token", "cookie", "auth", "key")):
            out[str(k)] = REDACTED
        else:
            out[str(k)] = str(v)
    return out


def _redact_json_obj(obj: Any) -> Any:
    if isinstance(obj, dict):
        redacted: dict[str, Any] = {}
        for k, v in obj.items():
            lk = str(k).strip().lower()
            if lk in SENSITIVE_JSON_KEYS or any(
                tok in lk for tok in ("password", "secret", "token", "apikey", "api_key", "private_key")
            ):
                redacted[str(k)] = REDACTED
            else:
                redacted[str(k)] = _redact_json_obj(v)
        return redacted
    if isinstance(obj, list):
        return [_redact_json_obj(item) for item in obj]
    if isinstance(obj, str):
        s = _BEARER_RE.sub(r"\1" + REDACTED, obj)
        s = _JWT_RE.sub(REDACTED, s)
        return s
    return obj


def redact_body(body: str, content_type: str = "", max_chars: int = DEFAULT_MAX_BODY_CHARS) -> str:
    """Redact secrets from an HTTP/WebSocket text body and cap length."""
    ctype = (content_type or "").lower()
    if any(ctype.startswith(pref) for pref in BINARY_CONTENT_PREFIXES):
        return f"<binary content omitted: {ctype.split(';', 1)[0]}>"
    if not body:
        return ""
    stripped = body.strip()
    if stripped.startswith("{") or stripped.startswith("["):
        try:
            parsed = json.loads(stripped)
            cleaned = json.dumps(_redact_json_obj(parsed), ensure_ascii=False)
            return cleaned[:max_chars]
        except (ValueError, TypeError):
            pass
    cleaned = _BEARER_RE.sub(r"\1" + REDACTED, body)
    cleaned = _JWT_RE.sub(REDACTED, cleaned)
    return cleaned[:max_chars]


def _parse_cookie_header(raw_cookie: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for part in (raw_cookie or "").split(";"):
        if "=" in part:
            k, _, v = part.partition("=")
            k = k.strip()
            v = v.strip()
            if k:
                out[k] = v
    return out


def _parse_set_cookie_headers(values: list[str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for raw in values:
        sc = SimpleCookie()
        try:
            sc.load(raw)
            for name, morsel in sc.items():
                if name and morsel.value:
                    out[name] = morsel.value
        except Exception:
            if "=" in raw:
                first = raw.split(";", 1)[0]
                k, _, v = first.partition("=")
                if k.strip() and v.strip():
                    out[k.strip()] = v.strip()
    return out


_CANONICAL_HEADER_NAMES: dict[str, str] = {
    "authorization": "Authorization",
    "x-api-key": "X-API-Key",
    "api-key": "API-Key",
    "x-auth-token": "X-Auth-Token",
    "x-access-token": "X-Access-Token",
    "x-session-token": "X-Session-Token",
    "x-csrf-token": "X-CSRF-Token",
    "x-xsrf-token": "X-XSRF-Token",
    "csrf-token": "CSRF-Token",
    "xsrf-token": "XSRF-Token",
}


def extract_session_secrets(
    req_headers: dict[str, str],
    resp_headers_multi: list[tuple[str, str]],
    resp_body: str = "",
    content_type: str = "",
) -> dict[str, Any]:
    """Extract live auth headers, cookies, CSRF tokens, and JSON bearer tokens."""
    headers_out: dict[str, str] = {}
    csrf_out: dict[str, str] = {}
    cookies_out: dict[str, str] = {}

    for k, v in req_headers.items():
        lk = k.strip().lower()
        val = str(v).strip()
        if not val:
            continue
        canon = _CANONICAL_HEADER_NAMES.get(lk, k)
        if lk in AUTH_HEADER_NAMES:
            headers_out[canon] = val
        elif lk in CSRF_HEADER_NAMES:
            csrf_out[canon] = val
        elif lk == "cookie":
            cookies_out.update(_parse_cookie_header(val))

    set_cookies = [v for k, v in resp_headers_multi if k.strip().lower() == "set-cookie"]
    if set_cookies:
        cookies_out.update(_parse_set_cookie_headers(set_cookies))

    for k, v in resp_headers_multi:
        lk = k.strip().lower()
        val = str(v).strip()
        if not val:
            continue
        canon = _CANONICAL_HEADER_NAMES.get(lk, k)
        if lk in AUTH_HEADER_NAMES:
            headers_out[canon] = val
        elif lk in CSRF_HEADER_NAMES:
            csrf_out[canon] = val

    # Check JSON login/token responses for bearer tokens
    if resp_body and ("json" in (content_type or "").lower() or resp_body.strip().startswith("{")):
        try:
            payload = json.loads(resp_body)
            if isinstance(payload, dict):
                candidates = [payload]
                if isinstance(payload.get("authentication"), dict):
                    candidates.append(payload["authentication"])
                if isinstance(payload.get("data"), dict):
                    candidates.append(payload["data"])
                for cand in candidates:
                    for key in ("access_token", "token", "jwt", "id_token"):
                        tok = cand.get(key)
                        if isinstance(tok, str) and len(tok.strip()) >= 16:
                            if "Authorization" not in headers_out and "authorization" not in {
                                h.lower() for h in headers_out
                            }:
                                headers_out["Authorization"] = (
                                    tok.strip() if tok.strip().lower().startswith("bearer ") else f"Bearer {tok.strip()}"
                                )
                            break
        except (ValueError, TypeError):
            pass

    return {
        "headers": headers_out,
        "cookies": cookies_out,
        "csrf_tokens": csrf_out,
    }


def _atomic_write_0600(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.parent / f".{path.name}.tmp.{os.getpid()}"
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    os.replace(tmp, path)
    os.chmod(path, 0o600)


def update_session_vault(
    vault_path: Path,
    account_label: str,
    origin: str,
    secrets: dict[str, Any],
) -> dict[str, Any] | None:
    """Merge captured secrets into the 0600 mission Session Vault.

    Uses the canonical multi-account format consumed by SchemathesisAdapter and JwtToolAdapter:
        {"accounts": {"<label>": {"origin": ..., "headers": {...}, "cookies": {...}, "csrf_tokens": {...}}}}

    Returns non-secret metadata for `session_vault_refs`, or None if no secrets were present.
    """
    headers = dict(secrets.get("headers") or {})
    cookies = dict(secrets.get("cookies") or {})
    csrf_tokens = dict(secrets.get("csrf_tokens") or {})
    if not headers and not cookies and not csrf_tokens:
        return None

    vault_data: dict[str, Any] = {"accounts": {}}
    if vault_path.exists():
        try:
            loaded = json.loads(vault_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                vault_data = loaded
                if not isinstance(vault_data.get("accounts"), dict):
                    vault_data["accounts"] = {}
        except (OSError, ValueError):
            vault_data = {"accounts": {}}

    label = (account_label or "anonymous").strip() or "anonymous"
    acct = vault_data["accounts"].get(label)
    if not isinstance(acct, dict):
        acct = {"origin": origin, "headers": {}, "cookies": {}, "csrf_tokens": {}}
    acct.setdefault("headers", {})
    acct.setdefault("cookies", {})
    acct.setdefault("csrf_tokens", {})
    if origin:
        acct["origin"] = origin
    acct["headers"].update(headers)
    acct["cookies"].update(cookies)
    acct["csrf_tokens"].update(csrf_tokens)
    acct["updated_at"] = utc_now_iso()
    vault_data["accounts"][label] = acct

    _atomic_write_0600(vault_path, json.dumps(vault_data, indent=2, sort_keys=True) + "\n")

    token_kinds: list[str] = []
    if any(k.lower() == "authorization" for k in acct["headers"]):
        token_kinds.append("bearer_or_auth")
    if any(k.lower() != "authorization" for k in acct["headers"]):
        token_kinds.append("api_key_header")
    if acct["cookies"]:
        token_kinds.append("cookie")
    if acct["csrf_tokens"]:
        token_kinds.append("csrf")

    return {
        "vault_path": str(vault_path),
        "origin": origin,
        "token_kinds": sorted(set(token_kinds)),
        "cookie_names": sorted(acct["cookies"].keys()),
        "header_names": sorted(set(list(acct["headers"].keys()) + list(acct["csrf_tokens"].keys()))),
        "captured_at": acct["updated_at"],
    }


def record_exchange_to_db(
    db_path: Path,
    *,
    mission_id: str,
    account_label: str,
    protocol: str,
    method: str,
    url: str,
    normalized_path: str,
    request_headers: dict[str, str],
    request_body: str,
    response_status: int,
    response_headers: dict[str, str],
    response_body_excerpt: str,
    content_type: str,
    is_graphql: bool,
    graphql_op_name: str,
    vault_meta: dict[str, Any] | None = None,
) -> None:
    """Persist one redacted captured exchange (and optional session vault ref) into SQLite."""
    now = utc_now_iso()
    conn = sqlite3.connect(str(db_path), timeout=30.0)
    try:
        conn.execute("PRAGMA journal_mode = WAL;")
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute(
            """
            INSERT INTO captured_traffic (
                mission_id, account_label, timestamp, protocol, method, url,
                normalized_path, request_headers_json, request_body,
                response_status, response_headers_json, response_body_excerpt,
                content_type, is_graphql, graphql_op_name
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                mission_id,
                account_label or "anonymous",
                now,
                protocol or "http",
                method.upper(),
                url,
                normalized_path or "/",
                json.dumps(request_headers, ensure_ascii=False),
                request_body,
                int(response_status or 0),
                json.dumps(response_headers, ensure_ascii=False),
                response_body_excerpt,
                content_type,
                1 if is_graphql else 0,
                graphql_op_name or "",
            ),
        )
        if vault_meta is not None:
            conn.execute(
                """
                INSERT INTO session_vault_refs (
                    mission_id, account_label, vault_path, origin,
                    token_kinds_json, cookie_names_json, header_names_json,
                    captured_at, expires_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL)
                ON CONFLICT(mission_id, account_label, origin) DO UPDATE SET
                    vault_path = excluded.vault_path,
                    token_kinds_json = excluded.token_kinds_json,
                    cookie_names_json = excluded.cookie_names_json,
                    header_names_json = excluded.header_names_json,
                    captured_at = excluded.captured_at
                """,
                (
                    mission_id,
                    account_label or "anonymous",
                    str(vault_meta["vault_path"]),
                    str(vault_meta.get("origin") or ""),
                    json.dumps(vault_meta.get("token_kinds") or []),
                    json.dumps(vault_meta.get("cookie_names") or []),
                    json.dumps(vault_meta.get("header_names") or []),
                    str(vault_meta.get("captured_at") or now),
                ),
            )
        conn.commit()
    finally:
        conn.close()


class CaptureAddon:
    """mitmproxy addon capturing in-scope HTTP/HTTPS/GraphQL/WebSocket exchanges."""

    def __init__(self, config_path: str | None = None) -> None:
        cfg_file = config_path or os.environ.get("BH_PROXY_CONFIG", "")
        self.cfg: dict[str, Any] = {}
        if cfg_file and Path(cfg_file).exists():
            self.cfg = json.loads(Path(cfg_file).read_text(encoding="utf-8"))
        self.mission_id: str = str(self.cfg.get("mission_id") or "")
        self.db_path: Path = Path(str(self.cfg.get("db_path") or ""))
        self.vault_path: Path = Path(str(self.cfg.get("vault_path") or ""))
        self.account_file: Path | None = (
            Path(str(self.cfg["account_file"])) if self.cfg.get("account_file") else None
        )
        self.default_account_label: str = str(self.cfg.get("default_account_label") or "anonymous")
        self.policy: dict[str, Any] = dict(self.cfg.get("scope_policy") or {})
        self.max_body_chars: int = int(self.cfg.get("max_body_chars") or DEFAULT_MAX_BODY_CHARS)

    def _current_account_label(self, flow: Any) -> str:
        meta_label = ""
        if hasattr(flow, "metadata") and isinstance(flow.metadata, dict):
            meta_label = str(flow.metadata.get("bh_account_label") or "").strip()
        if meta_label:
            return meta_label
        if self.account_file is not None and self.account_file.exists():
            try:
                txt = self.account_file.read_text(encoding="utf-8").strip()
                if txt:
                    return txt
            except OSError:
                pass
        return self.default_account_label

    def request(self, flow: Any) -> None:
        # Strip internal account-tagging header so upstream servers never see it.
        if "X-BH-Account-Label" in flow.request.headers:
            val = str(flow.request.headers.pop("X-BH-Account-Label", "")).strip()
            if val:
                flow.metadata["bh_account_label"] = val

    def response(self, flow: Any) -> None:
        if not self.mission_id or not str(self.db_path):
            return
        url = str(flow.request.pretty_url)
        if not is_url_in_scope(url, self.policy):
            return

        parsed = urlparse(url)
        origin = f"{parsed.scheme}://{parsed.netloc}" if parsed.netloc else ""
        account_label = self._current_account_label(flow)

        req_headers = {str(k): str(v) for k, v in flow.request.headers.items()}
        resp_headers_multi = [(str(k), str(v)) for k, v in flow.response.headers.items(multi=True)]
        resp_headers = {str(k): str(v) for k, v in flow.response.headers.items()}

        req_ctype = req_headers.get("Content-Type") or req_headers.get("content-type") or ""
        resp_ctype = resp_headers.get("Content-Type") or resp_headers.get("content-type") or ""
        req_text = flow.request.get_text(strict=False) or ""
        resp_text = flow.response.get_text(strict=False) or ""

        is_gql, gql_op = detect_graphql(url, req_headers, req_text)
        secrets = extract_session_secrets(req_headers, resp_headers_multi, resp_text, resp_ctype)
        vault_meta = (
            update_session_vault(self.vault_path, account_label, origin, secrets)
            if str(self.vault_path)
            else None
        )

        record_exchange_to_db(
            self.db_path,
            mission_id=self.mission_id,
            account_label=account_label,
            protocol=parsed.scheme or "http",
            method=str(flow.request.method or "GET"),
            url=url,
            normalized_path=normalize_path(parsed.path or "/"),
            request_headers=redact_headers(req_headers),
            request_body=redact_body(req_text, req_ctype, self.max_body_chars),
            response_status=int(flow.response.status_code or 0),
            response_headers=redact_headers(resp_headers),
            response_body_excerpt=redact_body(resp_text, resp_ctype, self.max_body_chars),
            content_type=resp_ctype.split(";", 1)[0].strip(),
            is_graphql=is_gql,
            graphql_op_name=gql_op,
            vault_meta=vault_meta,
        )

    def websocket_message(self, flow: Any) -> None:
        if not self.mission_id or not str(self.db_path):
            return
        url = str(flow.request.pretty_url)
        if not is_url_in_scope(url, self.policy):
            return
        ws = getattr(flow, "websocket", None)
        if ws is None or not getattr(ws, "messages", None):
            return
        msg = ws.messages[-1]
        parsed = urlparse(url)
        account_label = self._current_account_label(flow)
        method = "WS_SEND" if getattr(msg, "from_client", True) else "WS_RECV"
        proto = "wss" if parsed.scheme == "https" else "ws"
        raw_content = getattr(msg, "content", b"")
        if isinstance(raw_content, bytes):
            text = raw_content.decode("utf-8", errors="replace")
        else:
            text = str(raw_content or "")
        redacted_msg = redact_body(text, "application/json", self.max_body_chars)
        is_gql, gql_op = detect_graphql(url, {}, text)

        record_exchange_to_db(
            self.db_path,
            mission_id=self.mission_id,
            account_label=account_label,
            protocol=proto,
            method=method,
            url=url,
            normalized_path=normalize_path(parsed.path or "/"),
            request_headers={},
            request_body=redacted_msg if method == "WS_SEND" else "",
            response_status=101,
            response_headers={},
            response_body_excerpt=redacted_msg if method == "WS_RECV" else "",
            content_type="websocket/message",
            is_graphql=is_gql,
            graphql_op_name=gql_op,
            vault_meta=None,
        )


addons = [CaptureAddon()] if os.environ.get("BH_PROXY_CONFIG") else []
