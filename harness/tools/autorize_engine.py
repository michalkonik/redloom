"""TASK-14 Autorize-style dual-account differential authorization engine (`python3 -m harness.tools.autorize_engine`).

Mirrors the canonical PortSwigger Autorize design (baseline identity + enforcement
replays, ALLOW/DENY/PENDING verdicts) and extends it into the highest-payout primitive
of the RedLoom roadmap: replay every captured Account-A request as Account-B (with A's
object IDs), as anonymous, and through override mutations to prove BOLA/IDOR, BFLA,
mass-assignment escalation, and missing-auth issues with a semantic-diff oracle
engineered for ZERO false positives.

Modes:
- ``run``      build + execute the replay matrix over captured Account-A templates
               (templates-file, ``captured_traffic`` rows, or synthesized from the
               TASK-10 ``api_endpoints`` graph + harvested identifiers).
- ``status``   summarize persisted ``authz_matrix`` rows (verdict/class counts).
- ``recheck``  re-run only the PENDING rows (Autorize pending-queue semantics; the
               TASK-15 repeater will later expose the same queue interactively).

Variant families (per A-allowed baseline template):
- ``identity_b``    Account-B replaying A's request with A's object IDs (horizontal BOLA).
- ``anon``          anonymous replay (missing auth).
- ``xorig_anon`` /  anonymous request with X-Original-URL / X-Rewrite-URL set to the
  ``xrew_anon``     protected path (front-proxy rewrite bypasses).
- ``method_override`` GET replay carrying X-HTTP-Method-Override: POST.
- ``method_swap``   GET<->POST swap (GET->POST requires ``--allow-write``; POST->GET is safe).
- ``path_dotdot`` / ``path_slash`` / ``path_dot`` / ``path_doubleenc``
                    path-normalization mutations replayed as B.
- ``ma_self``       Account-A write with harvested privileged fields injected
                    (role/tier/plan/is_admin/tenant_id/subscription_status + TASK-10
                    schema fields), always followed by a safe GET read-back, then restore.
- ``ma_b``          Account-B writing A's object with injected fields; A read-back must
                    show the mutation to confirm a cross-account state change.

Zero-FP oracle rules (every confirmed finding needs at least one evidence token):
- ``canary``          Account A seeds a unique marker into its own profile at capture
                      time (or the caller passes ``--canary-value``); a cross-account
                      read is confirmed when B's replay returns the A-canary.
- ``state_change``    a mass-assignment write followed by a safe GET read-back proving
                      the mutation persisted (a bare 200 is never trusted).
- ``data_match``      B's replay is byte-identical (after volatile-key stripping) to
                      A's fresh baseline of a DATA-BEARING body while anonymous is
                      protected — B read A's exact object. Public endpoints (anonymous
                      sees the same body) stay unconfirmed and are never reported.
Verdicts: ALLOW (2xx + structurally similar data-bearing body or state change),
DENY (401/403/login-redirect/404/not-allowed), PENDING (2xx ambiguous -> queued).

Safety rails: auto-replay only GET/HEAD/OPTIONS (unsafe verbs need ``--allow-write``);
configured RPS pacing (interim for the TASK-28 global token bucket); auth-failure storm
detection (>=3 consecutive 401/login-redirects on identity-bearing replays pauses the
run with a ``needs_session_recapture`` UI event instead of burning the request budget).
Tokens are never emitted (fingerprints only).
"""

from __future__ import annotations

import argparse
import contextvars
import hashlib
import json
import os
import re
import sys
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse, urlunparse

import httpx

from harness.tools.tier2_auth import (
    _env_identity,
    _fingerprint,
    _load_state as _load_tier2_state,
    _origin,
)

USER_AGENT = os.environ.get("REDLOOM_USER_AGENT") or "redloom-autorize-engine/0.1"
MAX_BODY_EXCERPT = 8192
DEFAULT_RPS = 2.0
DEFAULT_BUDGET_S = 120.0
DEFAULT_TIMEOUT_S = 15.0
DEFAULT_MAX_REQUESTS = 500
DEFAULT_MAX_TEMPLATES = 25
STORM_THRESHOLD = 3
CANARY_PREFIX = "RLCANARY-"

# Hop-by-hop / client-owned headers stripped when re-rendering a captured template.
STRIP_HEADER_NAMES = {
    "host", "content-length", "connection", "accept-encoding", "keep-alive",
    "transfer-encoding", "upgrade", "te", "trailer", "proxy-authorization",
}
# Session-bound headers replaced per identity (B gets B's, anonymous gets none).
AUTH_HEADER_NAMES = {"authorization", "cookie", "x-api-key", "x-auth-token", "x-csrf-token", "x-xsrf-token"}

# Volatile JSON keys stripped before any body comparison (semantic-diff oracle).
VOLATILE_KEY_RE = re.compile(
    r"^(?:created_?at|updated_?at|modified_?at|deleted_?at|timestamp|ts|date|time|"
    r"expires?|expiry|last_?(?:modified|seen|login|update)|rev|__v|version|nonce|random|"
    r"request_?id|trace_?id|correlation_?id|session_?id|jti|iat|exp|"
    r"csrf(?:_?token)?|xsrf(?:_?token)?|auth_?token|access_?token|refresh_?token|token)$",
    re.IGNORECASE,
)
LOGIN_REDIRECT_RE = re.compile(r"(?:login|signin|sign-in|auth|sso|oidc|cas|logon|account)", re.IGNORECASE)
# Paths whose function is privileged/tier-gated -> an ALLOW there is vertical (BFLA).
PRIVILEGED_PATH_RE = re.compile(
    r"/(?:admin|internal|staff|backoffice|support|ops|console|superuser|root|privileged|"
    r"manager|premium|pro|enterprise|vip|executive|moderation)(?:/|$)",
    re.IGNORECASE,
)
# Object-addressed paths (horizontal surface).
OBJECT_PATH_RE = re.compile(r"/(?:\d+|[0-9a-f]{8}-[0-9a-f]{4}|[0-9a-f]{24,})(?:/|$)", re.IGNORECASE)
# Profile/settings shapes eligible for mass assignment + canary seeding.
PROFILE_PATH_RE = re.compile(r"(?:^|/)(?:me|profile|account|settings|preferences|user(?:s)?/me)(?:$|/)", re.IGNORECASE)
CANARY_FIELD_RE = re.compile(r"^(?:name|first_?name|full_?name|bio|description|username|alias|nickname|label|city|occupation)$", re.IGNORECASE)
# Single-value operation envelopes are never treated as data-bearing evidence.
ENVELOPE_KEY_RE = re.compile(r"^(?:ok|status|success|message|result|data|error|detail)$", re.IGNORECASE)
ID_SEGMENT_RE = re.compile(r"^(?:\d+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{24,})$", re.IGNORECASE)

# Privileged fields to inject for mass assignment (spec list + camelCase variants).
MA_DEFAULT_FIELDS: tuple[tuple[str, Any], ...] = (
    ("role", "admin"),
    ("tier", "premium"),
    ("plan", "premium"),
    ("is_admin", True),
    ("isAdmin", True),
    ("tenant_id", "1"),
    ("tenantId", "1"),
    ("subscription_status", "active"),
)
PRIVILEGED_SCHEMA_FIELD_RE = re.compile(
    r"(?:role|tier|plan|admin|verif|status|balance|credit|permission|tenant|owner|subscri|entitle|level|rank)",
    re.IGNORECASE,
)

VARIANT_CLASSES = {
    "identity_b": ("BOLA", "BFLA"),      # (base, privileged)
    "anon": ("MISSING_AUTH", "MISSING_AUTH"),
    "xorig_anon": ("MISSING_AUTH", "MISSING_AUTH"),
    "xrew_anon": ("MISSING_AUTH", "MISSING_AUTH"),
    "method_override": ("BOLA", "BFLA"),
    "method_swap": ("BOLA", "BFLA"),
    "path_dotdot": ("BOLA", "BFLA"),
    "path_slash": ("BOLA", "BFLA"),
    "path_dot": ("BOLA", "BFLA"),
    "path_doubleenc": ("BOLA", "BFLA"),
    "ma_self": ("MA", "MA"),
    "ma_b": ("BOLA", "BOLA"),
}
CLASS_CWE = {"BOLA": "CWE-639", "BFLA": "CWE-863", "MA": "CWE-915", "MISSING_AUTH": "CWE-862"}

WRITE_METHODS = ("POST", "PUT", "PATCH", "DELETE")
SAFE_METHODS = ("GET", "HEAD", "OPTIONS")


# ---------------------------------------------------------------- data classes

@dataclass
class CandidateFinding:
    """Graph/verifier-ready candidate (TASK-22/TASK-27 handoff record).

    Field names follow harness/core/verifiers.py contracts:
    - bola_cross_identity_diff: owner_status/attacker_status/unauth_status/similarity
    - mass_assignment_readback: parameter + readback_confirmed
    - http_auth_bypass_diff: verified_access (or unauth_status==200 + leaked_marker)
    """

    cls: str
    title: str
    severity: str
    confidence: str
    affected_asset: str
    endpoint_template: str
    variant: str
    verifier_type: str = "autorize_diff"
    cve_cwe: str = ""
    proof_summary: str = ""
    evidence_ids: list[str] = field(default_factory=list)
    baseline_status: int = 0
    replay_status: int = 0
    anon_status: int = 0
    confirmed: bool = True
    evidence_tokens: list[str] = field(default_factory=list)
    similarity: float = 0.0
    parameter: str = ""
    readback_confirmed: bool = False
    verified_access: bool = False
    leaked_marker: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "class": self.cls,
            "cve_cwe": self.cve_cwe or CLASS_CWE.get(self.cls, ""),
            "title": self.title,
            "severity": self.severity,
            "confidence": self.confidence,
            "affected_asset": self.affected_asset,
            "endpoint_template": self.endpoint_template,
            "variant": self.variant,
            "verifier_type": self.verifier_type,
            "proof_summary": self.proof_summary,
            "evidence_ids": list(self.evidence_ids),
            "baseline_status": self.baseline_status,
            "replay_status": self.replay_status,
            "anon_status": self.anon_status,
            "confirmed": self.confirmed,
            "evidence_tokens": list(self.evidence_tokens),
            # verifier-contract aliases (harness/core/verifiers.py)
            "owner_status": self.baseline_status,
            "attacker_status": self.replay_status,
            "unauth_status": self.anon_status,
            "similarity": self.similarity,
            "parameter": self.parameter,
            "readback_confirmed": self.readback_confirmed,
            "verified_access": self.verified_access,
            "leaked_marker": self.leaked_marker,
        }


class RateBudget:
    """RPS pacing + wall-clock budget + hard request cap (interim rate discipline)."""

    def __init__(self, rps: float, budget_s: float, max_requests: int) -> None:
        self.min_interval = 1.0 / max(0.05, rps)
        self.deadline = time.monotonic() + budget_s if budget_s and budget_s > 0 else float("inf")
        self.max_requests = max(1, int(max_requests))
        self.sent = 0
        self._last = 0.0

    def allow(self) -> bool:
        return self.sent < self.max_requests and time.monotonic() < self.deadline

    @property
    def exhausted(self) -> bool:
        return not self.allow()

    def pace(self) -> None:
        now = time.monotonic()
        wait = self._last + self.min_interval - now
        if wait > 0:
            time.sleep(wait)
        self._last = time.monotonic()
        self.sent += 1


class StormGuard:
    """Pause instead of burning requests when the session went dead mid-matrix."""

    def __init__(self, threshold: int = STORM_THRESHOLD) -> None:
        self.threshold = threshold
        self.consecutive = 0
        self.tripped = False

    def record(self, status: int, location: str, uses_identity: bool) -> None:
        if not uses_identity:
            return
        # 403 is a legitimate authorization DENY; only 401/login-redirect means the
        # session itself died mid-matrix (authenticated requests should never 401).
        denyish = status == 401 or (300 <= status < 400 and LOGIN_REDIRECT_RE.search(location or ""))
        if denyish:
            self.consecutive += 1
            if self.consecutive >= self.threshold:
                self.tripped = True
        else:
            self.consecutive = 0


# ---------------------------------------------------------------- http helpers

def _send(client: httpx.Client, method: str, url: str, headers: dict[str, str], body: str | None, budget: RateBudget) -> dict[str, Any]:
    if not budget.allow():
        return {"status": 0, "error": "budget_exhausted", "headers": {}, "body": "", "location": "", "elapsed_ms": 0}
    budget.pace()
    try:
        t0 = time.monotonic()
        client.cookies.clear()  # A response cannot authenticate B/anonymous.
        resp = client.request(
            method.upper(), url,
            headers=headers,
            content=body.encode("utf-8", "replace") if body else None,
        )
        client.cookies.clear()
        text = resp.text or ""
        return {
            "status": int(resp.status_code),
            "headers": {str(k).lower(): str(v) for k, v in resp.headers.items()},
            "body": text[:MAX_BODY_EXCERPT],
            "location": resp.headers.get("location", ""),
            "content_type": resp.headers.get("content-type", ""),
            "elapsed_ms": round((time.monotonic() - t0) * 1000, 1),
            "body_hash": hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:16],
            "error": "",
        }
    except httpx.HTTPError as exc:
        return {"status": 0, "error": type(exc).__name__, "headers": {}, "body": "", "location": "", "elapsed_ms": 0, "content_type": "", "body_hash": ""}


def _is_login_redirect(resp: dict[str, Any]) -> bool:
    status = int(resp.get("status") or 0)
    return 300 <= status < 400 and bool(LOGIN_REDIRECT_RE.search(str(resp.get("location") or "")))


# ---------------------------------------------------------------- semantic oracle

def _strip_volatile(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {k: _strip_volatile(v) for k, v in obj.items() if not VOLATILE_KEY_RE.match(str(k))}
    if isinstance(obj, list):
        return [_strip_volatile(v) for v in obj]
    return obj


def _load_json(text: str) -> Any:
    try:
        return json.loads(text or "")
    except (json.JSONDecodeError, TypeError):
        return None


def _skeleton(obj: Any) -> str:
    """Stable structural signature: JSON key/type tree (values ignored)."""
    obj = _strip_volatile(obj)
    return json.dumps(_skel(obj), sort_keys=True, separators=(",", ":"))


def _skel(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {str(k): _skel(v) for k, v in sorted(obj.items())}
    if isinstance(obj, list):
        return ["<list>", _skel(obj[0]) if obj else None, len(obj)]
    return type(obj).__name__


def _stable_signature(text: str) -> str | None:
    obj = _load_json(text)
    if obj is None:
        return None
    return json.dumps(_strip_volatile(obj), sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def _data_bearing(resp: dict[str, Any]) -> bool:
    """Bodies worth comparing for cross-account evidence; envelopes/acks are not."""
    obj = _load_json(str(resp.get("body") or ""))
    if isinstance(obj, dict):
        core = {k for k in obj if not ENVELOPE_KEY_RE.match(str(k))}
        if len(core) >= 2:
            return True
        # {"data": {...payload...}} envelope with real inner content
        inner = obj.get("data")
        return isinstance(inner, dict) and len(inner) >= 2
    if isinstance(obj, list):
        return len(obj) >= 1
    return False


def normalize_path(path: str) -> str:
    """Template-normalize a path: numeric/uuid/hex object IDs -> {id}."""
    parts = path.split("?", 1)[0].rstrip("/") or "/"
    segs = ["{id}" if ID_SEGMENT_RE.match(s) else s for s in parts.split("/")]
    return "/".join(segs) or "/"


def endpoint_template_for(template: dict[str, Any]) -> str:
    p = urlparse(str(template.get("url") or template.get("path") or "/"))
    return f"{str(template.get('method') or 'GET').upper()} {normalize_path(p.path or '/')}"


def apply_path_mutations(path: str) -> dict[str, str]:
    """Path-normalization mutations (PATTERNS: ..;/ insert, trailing slash/dot, double-encode)."""
    out: dict[str, str] = {}
    segs = path.split("/", 2)
    if len(segs) >= 3 and segs[2]:
        out["path_dotdot"] = f"/{segs[1]}/..;/" + segs[2]
    base = path.rstrip("/") or "/"
    out["path_slash"] = base + "/" if base != "/" else "//"
    out["path_dot"] = (base + "." if base != "/" else "/.")
    doubled = base.replace("%", "%25")
    if doubled != base:
        out["path_doubleenc"] = doubled
    return out


def classify_variant(
    variant: str,
    baseline: dict[str, Any],
    replay: dict[str, Any],
    *,
    anon_protected: bool,
    canary_value: str,
) -> tuple[str, bool, list[str], str]:
    """Return (verdict ALLOW|DENY|PENDING, confirmed, evidence_tokens, diff_summary)."""
    status = int(replay.get("status") or 0)
    if replay.get("error"):
        return "PENDING", False, [], f"transport_error:{replay['error']}"

    denyish = ""
    if status in (401, 403):
        denyish = f"auth_enforced_{status}"
    elif _is_login_redirect(replay):
        denyish = "login_redirect"
    elif status == 404:
        denyish = "route_not_found"
    elif status in (405, 501):
        denyish = f"method_not_allowed_{status}"
    elif status >= 500:
        return "PENDING", False, [], f"server_error_{status}"
    elif 300 <= status < 400:
        return "PENDING", False, [], f"redirect_{status}:{str(replay.get('location') or '')[:80]}"
    if denyish:
        return "DENY", False, [], denyish

    if status < 200 or status >= 300:
        return "DENY", False, [], f"non_success_{status}"

    # ---- 2xx: compare against the fresh A baseline ----
    evidence: list[str] = []
    canary_value = str(canary_value or "")
    if canary_value and canary_value in str(replay.get("body") or ""):
        evidence.append("canary")

    base_sig = _stable_signature(str(baseline.get("body") or ""))
    replay_sig = _stable_signature(str(replay.get("body") or ""))
    body_match = bool(base_sig) and base_sig == replay_sig and _data_bearing(baseline)
    skeleton_match = _skeleton(_load_json(str(replay.get("body") or "")) or replay.get("body", "")) == _skeleton(
        _load_json(str(baseline.get("body") or "")) or baseline.get("body", "")
    )
    if body_match:
        evidence.append("data_match")

    identity_variant = variant not in ("anon", "xorig_anon", "xrew_anon")
    if body_match:
        if not identity_variant:
            # Anonymous sees exactly what A sees: confirmed missing-auth ONLY when the
            # body carries the A-canary or the path is privileged AND data-bearing;
            # otherwise it is a public endpoint (never a finding).
            if "canary" in evidence or (PRIVILEGED_PATH_RE.search(_variant_path(variant)) and _data_bearing(baseline)):
                return "ALLOW", True, evidence, "anon_body_identical_to_owner"
            return "ALLOW", False, [], "public_endpoint_identical_body"
        if "canary" in evidence or (anon_protected and body_match):
            if not anon_protected:
                evidence = [e for e in evidence if e != "data_match"] or ["body_identical_public"]
                return "ALLOW", False, evidence, "body_identical_public_or_anon_unverified"
            return "ALLOW", True, evidence, "cross_account_body_identical"
        evidence = ["body_identical_public"]
        return "ALLOW", False, evidence, "body_identical_public_or_anon_unverified"

    if "canary" in evidence:
        return "ALLOW", True, ["canary"], f"canary_leaked_status_{status}"
    if skeleton_match:
        return "ALLOW", False, ["skeleton_only"], f"status_{status}_skeleton_similar_body_differs"
    if replay_sig is None or base_sig is None:
        return "PENDING", False, [], f"status_{status}_non_comparable_body"
    return "PENDING", False, [], f"status_{status}_skeleton_differs_queued"


# Path of the current template is needed by the privileged-path heuristic in the
# anonymous branch without threading it through every call — set at run time.
_CURRENT_TEMPLATE_CONTEXT: contextvars.ContextVar[str] = contextvars.ContextVar(
    "current_template_path", default="/"
)


def _variant_path(_variant: str) -> str:
    return _CURRENT_TEMPLATE_CONTEXT.get()


# ---------------------------------------------------------------- identities

def _identity_headers(ident: dict[str, Any] | None) -> dict[str, str]:
    if not ident:
        return {}
    headers: dict[str, str] = {}
    token = str(ident.get("token") or "")
    if token:
        headers["Authorization"] = f"{ident.get('scheme') or 'Bearer'} {token}".strip()
    cookie = str(ident.get("cookie") or "")
    if cookie:
        headers["Cookie"] = cookie
    for k, v in (ident.get("headers") or {}).items():
        if k and v:
            headers[str(k)] = str(v)
    return headers


def _vault_identity(mission_dir: Path | None, label: str, origin: str) -> dict[str, Any] | None:
    """Flat identity from the TASK-11 session vault (`<mission_dir>/sessions.json`)."""
    if not mission_dir:
        return None
    from harness.tools.http_repeater import resolve_session
    from harness.core.http_experiments import ExperimentError
    try:
        headers, _, _ = resolve_session(mission_dir, label, origin + "/")
    except (ExperimentError, ValueError):
        return None
    return {"kind": "vault", "obtained_via": "session_vault", "headers": dict(headers),
            "_vault_dir": str(mission_dir), "_vault_label": label}


def load_identities(args: argparse.Namespace, origin: str, mission_dir: Path | None) -> dict[str, dict[str, Any] | None]:
    """Account identities with precedence: operator env > tier2 bootstrap state > session vault."""
    out: dict[str, dict[str, Any] | None] = {"a": None, "b": None}
    state = _load_tier2_state(origin, args.state_file)
    for slot, suffix in (("a", "A"), ("b", "B")):
        ident = _env_identity(suffix) or None
        source = "operator_env" if ident else ""
        if not ident and isinstance(state.get(f"identity_{slot}"), dict):
            ident = dict(state[f"identity_{slot}"])
            source = "tier2_state"
        if not ident:
            ident = _vault_identity(mission_dir, args.account_label if slot == "a" else args.b_label, origin)
            source = "session_vault" if ident else ""
        if ident:
            ident["obtained_via"] = ident.get("obtained_via") or source
        out[slot] = ident
    return out


# ---------------------------------------------------------------- templates

def _render_headers(template: dict[str, Any], ident: dict[str, Any] | None, extra: dict[str, str] | None = None) -> dict[str, str]:
    headers: dict[str, str] = {}
    for k, v in (template.get("headers") or {}).items():
        low = str(k).lower()
        if low in STRIP_HEADER_NAMES or low in AUTH_HEADER_NAMES:
            continue
        headers[str(k)] = str(v)
    headers.update(_identity_headers(ident))
    headers["User-Agent"] = USER_AGENT
    if extra:
        headers.update(extra)
    return headers


def load_templates(args: argparse.Namespace, origin: str, store: Any, mission_id: str) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Replay templates from --templates-file, captured_traffic rows, or api_graph synthesis."""
    signals: dict[str, Any] = {}
    raw: list[dict[str, Any]] = []
    source = ""
    if args.templates_file:
        try:
            data = json.loads(Path(args.templates_file).expanduser().read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            return [], {"templates_error": f"templates_file:{type(exc).__name__}"}
        items = data.get("templates") if isinstance(data, dict) else data
        if isinstance(items, list):
            raw = [t for t in items if isinstance(t, dict)]
            source = "templates_file"
    if not raw and store is not None and mission_id:
        rows = store.list_captured_traffic(mission_id, account_label=args.account_label, limit=1000)
        seen: set[str] = set()
        for r in rows:
            key = endpoint_template_for({"method": r["method"], "url": r["url"]})
            if key in seen:
                continue
            seen.add(key)
            raw.append(
                {
                    "method": r["method"],
                    "url": r["url"],
                    "headers": r.get("request_headers") or {},
                    "body": r.get("request_body") or "",
                    "traffic_id": int(r["id"]),
                }
            )
        if raw:
            source = "captured_traffic"
    if not raw and store is not None and mission_id:
        raw, source = _templates_from_api_graph(args, origin, store, mission_id)
    if not raw:
        return [], {"reason": "no_templates", "hint": "capture traffic with TASK-11 session broker / mitmproxy or pass --templates-file"}

    # Dedupe by endpoint template; keep first (rows were ordered by id asc).
    templates: list[dict[str, Any]] = []
    seen_t: set[str] = set()
    skipped_unsafe = 0
    out_of_scope = 0
    for t in raw:
        method = str(t.get("method") or "GET").upper()
        url = str(t.get("url") or "")
        if url.startswith("/"):
            url = origin + url
        parsed = urlparse(url)
        if not parsed.netloc:
            continue
        if f"{parsed.scheme}://{parsed.netloc}".lower() != origin.lower():
            # Scope rail: replays must stay on the target origin (full allowlist = TASK-15).
            out_of_scope += 1
            continue
        template = {**t, "method": method, "url": url}
        key = json.dumps([method, url, t.get("body"), t.get("account_label")], sort_keys=True)
        if key in seen_t:
            continue
        if method in WRITE_METHODS and not args.allow_write:
            skipped_unsafe += 1
            # Keep write templates only for their GET-derived variants (method_swap + MA).
            template["method"] = "GET"
            template["write_template"] = method
            template["original_body"] = t.get("body") or ""
            key_get = json.dumps(["GET", url, t.get("body"), t.get("account_label")], sort_keys=True)
            if key_get in seen_t:
                continue
            seen_t.add(key_get)
            templates.append(template)
            continue
        seen_t.add(key)
        templates.append(template)
    signals["templates_source"] = source
    signals["templates_total"] = len(templates)
    if skipped_unsafe:
        signals["unsafe_templates_readonly"] = skipped_unsafe
    if out_of_scope:
        signals["templates_out_of_scope"] = out_of_scope
    return templates[: max(1, args.max_templates)], signals


def _templates_from_api_graph(args: argparse.Namespace, origin: str, store: Any, mission_id: str) -> tuple[list[dict[str, Any]], str]:
    endpoints = store.list_api_endpoints(mission_id, limit=500)
    ids_a = store.list_harvested_identifiers(mission_id, account_label=args.account_label, limit=500)
    if not endpoints or not ids_a:
        return [], ""
    by_name: dict[str, str] = {}
    for row in ids_a:
        by_name.setdefault(str(row["identifier_name"]), str(row["identifier_value"]))
    fallback_id = next(iter(by_name.values()), "")
    out: list[dict[str, Any]] = []
    for ep in endpoints:
        if str(ep.get("method", "GET")).upper() != "GET" or ep.get("is_graphql"):
            continue
        path = str(ep.get("path_template") or "/")

        def _fill(m: re.Match[str]) -> str:
            return str(by_name.get(m.group(1)) or fallback_id or m.group(0))

        filled = re.sub(r"\{(\w+)\}", _fill, path)
        if "{" in filled:
            continue
        if ep.get("auth_requirement") == "public":
            continue
        out.append({"method": "GET", "url": f"{origin}{filled}", "headers": {}, "body": ""})
    return out, "api_graph_synthesis"


# ---------------------------------------------------------------- persistence

def _artifact_dir(mission_dir: Path | None) -> Path | None:
    if not mission_dir:
        return None
    d = mission_dir / "artifacts" / "authz"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _redacted_headers(headers: dict[str, str]) -> dict[str, str]:
    out = {}
    for k, v in headers.items():
        if k.lower() in AUTH_HEADER_NAMES or k.lower() in {"set-cookie", "proxy-authenticate"}:
            out[k] = f"<fingerprint {_fingerprint(str(v))}>"
        else:
            out[k] = v
    return out


def _write_artifact(mission_dir: Path | None, template: dict[str, Any], variant: str, request: dict[str, Any], replay: dict[str, Any], baseline: dict[str, Any]) -> str:
    adir = _artifact_dir(mission_dir)
    if not adir:
        return ""
    key = uuid.uuid4().hex
    path = adir / f"{key}.json"
    payload = {
        "format_version": 2,
        "endpoint_template": endpoint_template_for(template),
        "variant": variant,
        "request": {**request, "headers": _redacted_headers(request.get("headers") or {})},
        "baseline": {"status": baseline.get("status"), "body_excerpt": str(baseline.get("body") or "")[:3000]},
        "replay": {
            "status": replay.get("status"),
            "headers": _redacted_headers({str(k): str(v) for k, v in (replay.get("headers") or {}).items()}),
            "body_excerpt": str(replay.get("body") or "")[:3000],
            "elapsed_ms": replay.get("elapsed_ms"),
            "body_hash": replay.get("body_hash"),
        },
    }
    try:
        from harness.tools.http_repeater import atomic_json
        from harness.core.http_experiments import sanitized
        atomic_json(path, sanitized(payload))
        return f"artifact:artifacts/authz/{path.name}"
    except OSError:
        return ""


# ---------------------------------------------------------------- canary

def seed_canary(client: httpx.Client, templates: list[dict[str, Any]], ident_a: dict[str, Any], budget: RateBudget, origin: str) -> tuple[str, dict[str, Any]]:
    """Seed a unique marker into A's own profile (spec: at session-capture time)."""
    info: dict[str, Any] = {"seeded": False, "via": ""}
    value = os.environ.get("BH_AUTHZ_CANARY", "").strip() or f"{CANARY_PREFIX}{hashlib.sha1(str(time.time()).encode()).hexdigest()[:10]}"
    for t in templates:
        method = str(t.get("method") or "GET").upper()
        body_obj = _load_json(str(t.get("body") or t.get("original_body") or ""))
        if method not in WRITE_METHODS or not isinstance(body_obj, dict):
            continue
        path = urlparse(str(t.get("url") or "")).path
        if not PROFILE_PATH_RE.search(path):
            continue
        target_field = next((k for k, v in body_obj.items() if CANARY_FIELD_RE.match(str(k)) and isinstance(v, str) and v), "")
        if not target_field:
            continue
        original = str(body_obj[target_field])
        seeded_body = {**body_obj, target_field: value}
        rendered = _render_headers(t, ident_a, {"Content-Type": "application/json"})
        write = _send(client, method, str(t["url"]), rendered, json.dumps(seeded_body), budget)
        read = _send(client, "GET", str(t["url"]), _render_headers(t, ident_a), None, budget)
        if value in str(read.get("body") or ""):
            info = {"seeded": True, "via": f"{method} {path} -> {target_field}", "write_status": write.get("status")}
            return value, info
        # Seed rejected (field allowlist): restore and continue looking.
        _send(client, method, str(t["url"]), rendered, json.dumps(body_obj), budget)
    return "", info


# ---------------------------------------------------------------- matrix core

def _persist(store: Any, mission_id: str, template: dict[str, Any], variant: str, baseline: dict[str, Any], replay: dict[str, Any], verdict: str, diff: str, evidence_ids: list[str], cls: str, confidence: str) -> None:
    if store is None or not mission_id:
        return
    store.upsert_authz_matrix_row(
        mission_id,
        endpoint_template=endpoint_template_for(template),
        variant=variant,
        baseline_status=int(baseline.get("status") or 0),
        replay_status=int(replay.get("status") or 0),
        verdict=verdict,
        diff_summary=diff[:500],
        evidence_ids=evidence_ids,
        cls=cls,
        confidence=confidence,
    )


def _verifier_for_cls(cls: str) -> str:
    return {
        "BOLA": "bola_cross_identity_diff",
        "BFLA": "bola_cross_identity_diff",
        "MA": "mass_assignment_readback",
        "MISSING_AUTH": "http_auth_bypass_diff",
    }.get(cls, "autorize_diff")


def _candidate(template: dict[str, Any], variant: str, cls: str, baseline: dict[str, Any], replay: dict[str, Any], anon_status: int, evidence_ids: list[str], tokens: list[str], diff: str) -> CandidateFinding:
    severity = "HIGH" if cls in ("BOLA", "BFLA", "MA") else "MEDIUM"
    title = {
        "BOLA": f"BOLA: {cls} cross-account access on {endpoint_template_for(template)} via {variant}",
        "BFLA": f"BFLA/tier escalation on privileged endpoint {endpoint_template_for(template)} via {variant}",
        "MA": f"Mass assignment persisted privileged fields on {endpoint_template_for(template)} (read-back verified)",
        "MISSING_AUTH": f"Missing function-level auth on {endpoint_template_for(template)} via {variant}",
    }[cls]
    hard_evidence = {"canary", "data_match", "state_change"} & set(tokens)
    ma_param = ""
    if cls == "MA":
        m = re.search(r"persisted_fields=\[(.*?)\]", diff)
        ma_param = m.group(1).replace("'", "").replace('"', "") if m else "privileged_fields"
    return CandidateFinding(
        cls=cls,
        title=title,
        severity=severity,
        confidence="confirmed",
        affected_asset=str(template["url"]),
        endpoint_template=endpoint_template_for(template),
        variant=variant,
        verifier_type=_verifier_for_cls(cls),
        proof_summary=f"Differential replay verdict ALLOW ({diff}); evidence tokens: {', '.join(tokens) or 'readback'}. {evidence_ids[:2]}",
        evidence_ids=evidence_ids,
        baseline_status=int(baseline.get("status") or 0),
        replay_status=int(replay.get("status") or 0),
        anon_status=int(anon_status or 0),
        evidence_tokens=tokens,
        similarity=1.0 if hard_evidence else 0.95,
        parameter=ma_param,
        readback_confirmed=cls == "MA" and "state_change" in tokens,
        verified_access=cls == "MISSING_AUTH",
        leaked_marker="canary" if "canary" in tokens else "",
    )


def run_matrix(args: argparse.Namespace) -> dict[str, Any]:
    origin = _origin(args.target)
    mission_dir = Path(args.mission_dir).expanduser() if args.mission_dir else None
    store = None
    mission_id = args.mission_id or ""
    if mission_dir:
        from harness.core.memory import MissionStore

        store = MissionStore(mission_dir)
        if mission_id and store.get_mission(mission_id) is None:
            store = None  # FK-safe: unknown mission id -> JSON-only run
            signals_note = "authz_matrix_skipped=unknown_mission"
        else:
            signals_note = ""
    else:
        signals_note = "authz_matrix_skipped=no_mission_store"

    identities = load_identities(args, origin, mission_dir)
    ident_a, ident_b = identities["a"], identities["b"]
    budget = RateBudget(
        args.rps if not args.stealth else min(args.rps, 0.5),
        args.budget_s,
        args.max_requests,
    )
    guard = StormGuard()
    signals: dict[str, Any] = {
        "mode": "run",
        "requests": 0,
        "verdict_counts": {"ALLOW": 0, "DENY": 0, "PENDING": 0},
        "variants_run": set(),
        "allow_write": bool(args.allow_write),
        "identities": {k: ({"kind": v.get("kind", ""), "token_fingerprint": _fingerprint(str(v.get("token") or "")), "obtained_via": v.get("obtained_via", "")} if v else None) for k, v in identities.items()},
    }
    if signals_note:
        signals["authz_matrix_skipped"] = signals_note.split("=", 1)[1]
    if not ident_a:
        return {"endpoints": [], "params": [], "assets": [], "candidate_findings": [], "signals": {**signals, "reason": "no_identity", "hint": "run auth_fuzz bootstrap or provide BH_AUTH_TOKEN_A / session vault"}}

    templates, tsignals = load_templates(args, origin, store, mission_id)
    signals.update(tsignals)
    if not templates:
        return {"endpoints": [], "params": [], "assets": [], "candidate_findings": [], "signals": signals}

    from harness.tools.authz_replay_transport import CURRENT_SERVICE
    if CURRENT_SERVICE.get() is not None and args.allow_write:
        return {"endpoints": [], "params": [], "assets": [], "candidate_findings": [],
                "signals": {"error_kind": "STATEFUL_SEQUENCE_UNSUPPORTED", "reason": "Shared matrix write sequences need reserved cleanup; use explicit replay on disposable fixtures"}}
    canary_value = (args.canary_value or "").strip()

    candidates: dict[str, CandidateFinding] = {}
    endpoints_seen: set[str] = set()
    params_seen: set[str] = set()
    client = _build_client(args)
    started = time.monotonic()

    if not canary_value and args.allow_write:
        canary_value, signals["canary"] = seed_canary(client, templates, ident_a, budget, origin)
    signals["canary"] = signals.get("canary") or {"seeded": False, "via": "not_attempted" if not args.allow_write else "no_profile_write_template"}

    allowed = {"identity_b", "anon", "xorig_anon", "xrew_anon", "method_override", "method_swap", "path_dotdot", "path_slash", "path_dot", "path_doubleenc", "ma_self", "ma_b"}
    wanted = allowed & {v.strip() for v in str(args.variants).split(",") if v.strip()} if args.variants else allowed

    try:
        for template in templates:
            if guard.tripped or not budget.allow():
                break
            _CURRENT_TEMPLATE_CONTEXT.set(urlparse(str(template["url"])).path)
            tmethod = str(template["method"]).upper()
            tpath = urlparse(str(template["url"])).path
            endpoints_seen.add(str(template["url"]))
            params_seen.update(parse_qs(urlparse(str(template["url"])).query).keys())

            # --- baseline: fresh A replay (must be A-allowed to enter the matrix) ---
            base_headers = _render_headers(template, ident_a, {"Content-Type": "application/json"} if template.get("body") else None)
            base_method = tmethod
            base_body = str(template.get("body") or "") or None
            if tmethod == "GET" and template.get("write_template"):
                if args.allow_write:
                    base_method = str(template["write_template"])
                    base_body = str(template.get("original_body") or "") or None
                else:
                    base_body = None  # read-only baseline: GET without a request body
            baseline = _send(client, base_method, str(template["url"]), base_headers, base_body, budget)
            if str(baseline.get("error") or "") == "budget_exhausted":
                signals["budget_exhausted"] = True
                break
            guard.record(int(baseline.get("status") or 0), str(baseline.get("location") or ""), True)
            if guard.tripped:
                break
            if not 200 <= int(baseline.get("status") or 0) < 300:
                signals["verdict_counts"]["PENDING"] += 0
                signals.setdefault("baseline_not_allowed", []).append(endpoint_template_for(template))
                continue

            # --- anonymous variant (also the public/protected discriminator) ---
            anon_resp: dict[str, Any] = {"status": 0}
            if "anon" in wanted:
                signals["variants_run"].add("anon")
                anon_method = "GET" if tmethod == "GET" and template.get("write_template") else tmethod
                if (anon_method in SAFE_METHODS or args.allow_write) and budget.allow():
                    anon_resp = _send(client, anon_method, str(template["url"]), _render_headers(template, None), base_body if anon_method == tmethod else None, budget)
                    anon_status = int(anon_resp.get("status") or 0)
                    anon_protected = anon_status in (401, 403) or _is_login_redirect(anon_resp)
                    verdict, confirmed, tokens, diff = classify_variant("anon", baseline, anon_resp, anon_protected=False, canary_value=canary_value)
                    _CURRENT_TEMPLATE_CONTEXT.set(tpath)
                    evidence_ids = _evidence(args, store, mission_id, template, "anon", anon_resp, baseline)
                    _record(signals, template, "anon", baseline, anon_resp, verdict, diff, evidence_ids, confirmed, tokens, candidates, args, store, mission_id, anon_status,
                            sent={"method": anon_method, "url": str(template["url"]), "headers": _render_headers(template, None)})

            anon_status = int(anon_resp.get("status") or 0)
            anon_protected = anon_status in (401, 403) or _is_login_redirect(anon_resp)

            def replay_variant(variant: str, method: str, url: str, headers: dict[str, str], body: str | None) -> None:
                if budget.exhausted:
                    signals["budget_exhausted"] = True
                    return
                signals["variants_run"].add(variant)
                resp = _send(client, method, url, headers, body, budget)
                if str(resp.get("error") or "") == "budget_exhausted":
                    signals["budget_exhausted"] = True
                    return
                guard.record(int(resp.get("status") or 0), str(resp.get("location") or ""), uses_identity=variant not in ("anon", "xorig_anon", "xrew_anon"))
                verdict, confirmed, tokens, diff = classify_variant(variant, baseline, resp, anon_protected=anon_protected, canary_value=canary_value)
                evidence_ids = _evidence(args, store, mission_id, template, variant, resp, baseline)
                _record(signals, template, variant, baseline, resp, verdict, diff, evidence_ids, confirmed, tokens, candidates, args, store, mission_id, anon_status, sent={"method": method, "url": url, "headers": headers, "body": body})

            if guard.tripped:
                break

            # --- Account-B identity replay (horizontal BOLA / vertical BFLA) ---
            if "identity_b" in wanted and ident_b and (tmethod in SAFE_METHODS or args.allow_write):
                b_body = base_body
                b_headers = _render_headers(template, ident_b, {"Content-Type": "application/json"} if b_body else None)
                replay_variant("identity_b", tmethod, str(template["url"]), b_headers, b_body)

            # --- header overrides (anonymous + rewrite headers to the protected path) ---
            if "xorig_anon" in wanted:
                replay_variant("xorig_anon", "GET", origin + "/", _render_headers(template, None, {"X-Original-URL": tpath}), None)
            if "xrew_anon" in wanted:
                replay_variant("xrew_anon", "GET", origin + "/", _render_headers(template, None, {"X-Rewrite-URL": tpath}), None)
            if "method_override" in wanted and ident_b and tmethod == "GET":
                replay_variant("method_override", "GET", str(template["url"]), _render_headers(template, ident_b, {"X-HTTP-Method-Override": "POST"}), None)

            # --- method swap ---
            if "method_swap" in wanted and ident_b:
                if template.get("write_template") or tmethod in WRITE_METHODS:
                    replay_variant("method_swap", "GET", str(template["url"]), _render_headers(template, ident_b), None)
                elif tmethod == "GET" and args.allow_write:
                    replay_variant("method_swap", "POST", str(template["url"]), _render_headers(template, ident_b), None)

            # --- path normalization mutations (as B) ---
            if ident_b:
                parsed_t = urlparse(str(template["url"]))
                for variant, mut_path in apply_path_mutations(parsed_t.path).items():
                    if variant not in wanted:
                        continue
                    mut_url = urlunparse(parsed_t._replace(path=mut_path))
                    replay_variant(variant, tmethod, mut_url, _render_headers(template, ident_b, {"Content-Type": "application/json"} if base_body else None), base_body)

            # --- mass assignment (write templates, --allow-write) ---
            if args.allow_write and ("ma_self" in wanted or "ma_b" in wanted):
                write_method = str(template.get("write_template") or tmethod)
                body_obj = _load_json(str(template.get("original_body") or template.get("body") or ""))
                if write_method in WRITE_METHODS and isinstance(body_obj, dict) and PROFILE_PATH_RE.search(tpath):
                    _mass_assign(args, client, store, mission_id, template, tpath, write_method, body_obj, ident_a, ident_b, wanted, baseline, budget, signals, candidates, guard, anon_status)

        signals["requests"] = budget.sent
        signals["elapsed_s"] = round(time.monotonic() - started, 2)
        signals["variants_run"] = sorted(signals["variants_run"])
        if guard.tripped:
            signals["needs_session_recapture"] = True
            signals["storm_detected"] = True
        if not budget.allow():
            signals["budget_exhausted"] = True
    finally:
        client.close()

    deduped = list(candidates.values())
    findings = [c.to_dict() for c in deduped]
    if store is not None and mission_id:
        for c in deduped:
            store.add_finding(
                mission_id,
                hypothesis_id=None,
                try_id=None,
                tier="TIER_A",
                severity=c.severity,
                title=c.title,
                cve_cwe=CLASS_CWE.get(c.cls, ""),
                affected_asset=c.affected_asset,
                verifier_type=c.verifier_type,
                proof_summary=c.proof_summary,
                evidence_paths=c.evidence_ids,
                root_cause=f"{c.cls} proven by dual-account differential replay ({c.variant}).",
                recommended_action="Enforce object/function-level authorization server-side with an allowlist for writable privileged fields.",
            )
    return {
        "endpoints": sorted(endpoints_seen),
        "params": sorted(params_seen),
        "assets": [],
        "candidate_findings": findings,
        "signals": signals,
    }


def _build_client(args):
    from harness.tools.authz_replay_transport import CURRENT_SERVICE, AuthzReplayTransport
    service = CURRENT_SERVICE.get()
    if service is not None:
        return httpx.Client(transport=AuthzReplayTransport(service, args.allow_write), timeout=args.timeout,
                            trust_env=False, follow_redirects=False)
    return httpx.Client(timeout=args.timeout, verify=True, trust_env=False, follow_redirects=False)


def _evidence(args: argparse.Namespace, store: Any, mission_id: str, template: dict[str, Any], variant: str, resp: dict[str, Any], baseline: dict[str, Any]) -> list[str]:
    ids: list[str] = []
    if template.get("traffic_id"):
        ids.append(f"captured_traffic:{template['traffic_id']}")
    return ids


def _record(
    signals: dict[str, Any],
    template: dict[str, Any],
    variant: str,
    baseline: dict[str, Any],
    resp: dict[str, Any],
    verdict: str,
    diff: str,
    evidence_ids: list[str],
    confirmed: bool,
    tokens: list[str],
    candidates: dict[str, CandidateFinding],
    args: argparse.Namespace,
    store: Any,
    mission_id: str,
    anon_status: int,
    sent: dict[str, Any] | None = None,
) -> None:
    counts = signals["verdict_counts"]
    counts[verdict] = counts.get(verdict, 0) + 1
    cls = ""
    if verdict == "ALLOW":
        base, priv_cls = VARIANT_CLASSES.get(variant, ("BOLA", "BFLA"))
        priv = bool(PRIVILEGED_PATH_RE.search(urlparse(str(template["url"])).path))
        cls = priv_cls if priv else base
    if (verdict == "ALLOW" and confirmed and cls in ("BOLA", "BFLA") and set(tokens) == {"data_match"}
            and "{id}" not in endpoint_template_for(template)):
        # Self-scoped endpoint (no object-id segment): Account-B reading its OWN
        # byte-identical default body is not proof of cross-account access.
        # Confirmation on such paths requires the canary (or a state change).
        confirmed = False
        diff += ";self_scope_data_match_needs_canary"
    confidence = "confirmed" if (verdict == "ALLOW" and confirmed) else ("allow_unconfirmed" if verdict == "ALLOW" else verdict.lower())
    if variant == "anon" and verdict == "ALLOW" and not confirmed:
        confidence = "public"
    if store is not None and mission_id:
        _persist(store, mission_id, template, variant, baseline, resp, verdict, diff, evidence_ids, cls, confidence)
    if verdict in ("ALLOW", "PENDING"):
        sent_req = {"method": (sent or {}).get("method") or variant,
                    "url": str((sent or {}).get("url") or template["url"]),
                    "headers": dict((sent or {}).get("headers") or {}),
                    "body": (sent or {}).get("body"), "auth_slot": "anonymous" if variant in ("anon", "xorig_anon", "xrew_anon") else ("account_a" if variant == "ma_self" else "account_b")}
        art = _write_artifact(Path(args.mission_dir).expanduser() if args.mission_dir else None, template, variant, sent_req, resp, baseline)
        if art:
            evidence_ids.append(art)
        if store is not None and mission_id:
            _persist(store, mission_id, template, variant, baseline, resp, verdict, diff, evidence_ids, cls, confidence)
    if verdict == "ALLOW" and confirmed:
        if cls in ("BOLA", "BFLA", "MA", "MISSING_AUTH"):
            key = f"{cls}|{endpoint_template_for(template)}"
            cand = _candidate(template, variant, cls, baseline, resp, anon_status, list(evidence_ids), tokens, diff)
            if key not in candidates:
                candidates[key] = cand


# ---------------------------------------------------------------- mass assignment

def _mass_assign(
    args: argparse.Namespace,
    client: httpx.Client,
    store: Any,
    mission_id: str,
    template: dict[str, Any],
    path: str,
    write_method: str,
    body_obj: dict[str, Any],
    ident_a: dict[str, Any],
    ident_b: dict[str, Any] | None,
    wanted: set[str],
    baseline: dict[str, Any],
    budget: RateBudget,
    signals: dict[str, Any],
    candidates: dict[str, CandidateFinding],
    guard: StormGuard,
    anon_status: int,
) -> None:
    """Inject privileged fields; NEVER trust the write status — GET read-back decides."""
    fields = _ma_fields(store, mission_id, template)
    injected = {**body_obj, **fields}
    json_headers_a = _render_headers(template, ident_a, {"Content-Type": "application/json"})
    readback_headers = _render_headers(template, ident_a)
    original_json = json.dumps(body_obj, ensure_ascii=False)

    if "ma_self" in wanted:
        signals["variants_run"].add("ma_self")
        write = _send(client, write_method, str(template["url"]), json_headers_a, json.dumps(injected), budget)
        read = _send(client, "GET", str(template["url"]), readback_headers, None, budget)
        guard.record(int(write.get("status") or 0), "", True)
        persisted = _fields_persisted(read, fields)
        diff = f"write_status={write.get('status')}; readback_status={read.get('status')}; persisted_fields={persisted}"
        if persisted:
            verdict, confirmed, tokens = "ALLOW", True, ["state_change"]
        elif 200 <= int(read.get("status") or 0) < 300:
            verdict, confirmed, tokens = "DENY", False, []  # silently ignored -> enforced allowlist
        else:
            verdict, confirmed, tokens = "PENDING", False, ["readback_unavailable"]
        evidence_ids = _evidence(args, store, mission_id, template, "ma_self", write, baseline)
        _record(signals, template, "ma_self", baseline, write if verdict != "PENDING" else read, verdict, diff, evidence_ids, confirmed, tokens, candidates, args, store, mission_id, anon_status, sent={"method": write_method, "url": str(template["url"]), "headers": json_headers_a})
        _send(client, write_method, str(template["url"]), json_headers_a, original_json, budget)  # restore

    if "ma_b" in wanted and ident_b and not guard.tripped:
        signals["variants_run"].add("ma_b")
        pre_read = _send(client, "GET", str(template["url"]), readback_headers, None, budget)
        json_headers_b = _render_headers(template, ident_b, {"Content-Type": "application/json"})
        write = _send(client, write_method, str(template["url"]), json_headers_b, json.dumps(injected), budget)
        guard.record(int(write.get("status") or 0), "", True)
        post_read = _send(client, "GET", str(template["url"]), readback_headers, None, budget)
        mutated = _fields_persisted(post_read, fields) and _stable_signature(str(pre_read.get("body") or "")) != _stable_signature(str(post_read.get("body") or ""))
        diff = f"B_write_status={write.get('status')}; A_readback_mutated={mutated}"
        if mutated:
            verdict, confirmed, tokens = "ALLOW", True, ["state_change"]
        elif 200 <= int(write.get("status") or 0) < 300 and not mutated:
            verdict, confirmed, tokens = "DENY", False, []  # B could not touch A's state
        else:
            verdict, confirmed, tokens = "DENY" if int(write.get("status") or 0) in (401, 403, 404) else "PENDING", False, []
        evidence_ids = _evidence(args, store, mission_id, template, "ma_b", write, baseline)
        _record(signals, template, "ma_b", baseline, write, verdict, diff, evidence_ids, confirmed, tokens, candidates, args, store, mission_id, anon_status, sent={"method": write_method, "url": str(template["url"]), "headers": json_headers_b})
        _send(client, write_method, str(template["url"]), json_headers_a, original_json, budget)  # restore


def _ma_fields(store: Any, mission_id: str, template: dict[str, Any]) -> dict[str, Any]:
    fields = dict(MA_DEFAULT_FIELDS)
    if store is not None and mission_id:
        try:
            endpoints = store.list_api_endpoints(mission_id, limit=500)
            tpath = urlparse(str(template.get("url") or "")).path
            for ep in endpoints:
                schema = ep.get("request_schema") or {}
                props = schema.get("properties") if isinstance(schema, dict) else None
                if isinstance(props, dict):
                    for name in props:
                        if PRIVILEGED_SCHEMA_FIELD_RE.search(str(name)) and not re.search("^(?:status)$", str(name), re.IGNORECASE):
                            fields.setdefault(str(name), "premium")
        except Exception:  # noqa: BLE001 - schema harvesting is best-effort enrichment
            pass
    return dict(list(fields.items())[:10])


def _fields_persisted(readback: dict[str, Any], fields: dict[str, Any]) -> list[str]:
    obj = _load_json(str(readback.get("body") or ""))
    if not isinstance(obj, dict):
        return []
    flat = dict(obj)
    if isinstance(obj.get("data"), dict):
        flat.update(obj["data"])
    return [k for k, v in fields.items() if k in flat and (flat[k] == v or str(flat[k]) == str(v))]


# ---------------------------------------------------------------- modes

def mode_status(args: argparse.Namespace) -> dict[str, Any]:
    from harness.core.memory import MissionStore

    if not args.mission_dir or not args.mission_id:
        return {"endpoints": [], "params": [], "assets": [], "candidate_findings": [], "signals": {"mode": "status", "reason": "mission_store_required"}}
    store = MissionStore(Path(args.mission_dir).expanduser())
    rows = store.list_authz_matrix(args.mission_id)
    verdicts: dict[str, int] = {}
    classes: dict[str, int] = {}
    for r in rows:
        verdicts[r["verdict"]] = verdicts.get(r["verdict"], 0) + 1
        if r.get("class"):
            classes[r["class"]] = classes.get(r["class"], 0) + 1
    return {
        "endpoints": sorted({r["endpoint_template"] for r in rows}),
        "params": [],
        "assets": [],
        "candidate_findings": [],
        "signals": {"mode": "status", "rows": len(rows), "verdict_counts": verdicts, "class_counts": classes, "pending_rows": sum(1 for r in rows if r["verdict"] == "PENDING")},
    }


def mode_recheck(args: argparse.Namespace) -> dict[str, Any]:
    """Re-run only PENDING matrix rows from their persisted request artifacts."""
    from harness.core.memory import MissionStore

    if not args.mission_dir or not args.mission_id:
        return {"endpoints": [], "params": [], "assets": [], "candidate_findings": [], "signals": {"mode": "recheck", "reason": "mission_store_required"}}
    store = MissionStore(Path(args.mission_dir).expanduser())
    pending = [r for r in store.list_authz_matrix(args.mission_id, verdict="PENDING")]
    # Mirror run-mode semantics: the persisted anon row is the public/protected discriminator.
    anon_rows = {str(r["endpoint_template"]): r for r in store.list_authz_matrix(args.mission_id) if str(r["variant"]) == "anon"}
    origin = _origin(args.target)
    identities = load_identities(args, origin, Path(args.mission_dir).expanduser())
    budget = RateBudget(args.rps, args.budget_s, args.max_requests)
    client = _build_client(args)
    counts = {"ALLOW": 0, "DENY": 0, "PENDING": 0, "still_pending": 0, "needs_recapture": 0}
    findings: list[dict[str, Any]] = []
    try:
        for row in pending:
            art_path = ""
            raw_ids = row.get("evidence_ids")
            if isinstance(raw_ids, str):
                try:
                    raw_ids = json.loads(raw_ids or "[]")
                except json.JSONDecodeError:
                    raw_ids = []
            for eid in raw_ids or []:
                if str(eid).startswith("artifact:"):
                    art_path = str(eid).split(":", 1)[1]
                    break
            artifact = {}
            if art_path:
                try:
                    artifact = json.loads((Path(args.mission_dir).expanduser() / art_path).read_text(encoding="utf-8"))
                except (OSError, json.JSONDecodeError):
                    artifact = {}
            url = str(artifact.get("request", {}).get("url") or "")
            variant = str(row["variant"])
            cls_name = str(row.get("class") or "")
            # Exact-manifest replay (spec §2): only the persisted original request may be
            # retried. Rows whose artifacts cannot prove the exact request become
            # NEEDS_RECAPTURE instead of silently retrying a different request.
            req = artifact.get("request") if isinstance(artifact.get("request"), dict) else {}
            method = str(req.get("method") or "").upper()
            slot = str(req.get("auth_slot") or "")
            url = str(req.get("url") or url)
            exact = (bool(art_path) and int(artifact.get("format_version") or 0) >= 2 and bool(url)
                     and method in ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")
                     and slot in ("account_a", "account_b", "anonymous"))
            if not exact:
                counts["PENDING"] += 1
                counts["still_pending"] += 1
                counts["needs_recapture"] += 1
                store.upsert_authz_matrix_row(
                    args.mission_id, endpoint_template=row["endpoint_template"], variant=variant,
                    baseline_status=int(row["baseline_status"] or 0), replay_status=0, verdict="PENDING",
                    diff_summary="needs_recapture: artifact lacks the exact request; nothing was re-sent",
                    evidence_ids=([f"authz_matrix:{row['id']}"] + ([f"artifact:{art_path}"] if art_path else [])),
                    cls=cls_name, confidence="pending")
                continue
            headers: dict[str, str] = {"User-Agent": USER_AGENT}
            if slot == "account_a":
                headers.update(_identity_headers(identities["a"]))
            elif slot == "account_b":
                headers.update(_identity_headers(identities["b"]))
            if variant == "xorig_anon":
                headers["X-Original-URL"] = urlparse(url).path
            if variant == "xrew_anon":
                headers["X-Rewrite-URL"] = urlparse(url).path
            body = req.get("body")
            replay = _send(client, method, url, headers, str(body) if body else None, budget)
            baseline = {"status": int(row["baseline_status"] or 0), "body": str(artifact.get("baseline", {}).get("body_excerpt") or "")}
            if variant == "anon":
                anon_protected = False
            else:
                anon_row = anon_rows.get(str(row["endpoint_template"]))
                anon_protected = bool(anon_row) and int(anon_row.get("replay_status") or 0) in (401, 403)
            verdict, confirmed, tokens, diff = classify_variant(variant, baseline, replay, anon_protected=anon_protected, canary_value=(args.canary_value or ""))
            if (verdict == "ALLOW" and confirmed and cls_name in ("BOLA", "BFLA") and set(tokens) == {"data_match"}
                    and "{id}" not in str(row["endpoint_template"])):
                confirmed = False  # self-scoped body match is not cross-account proof
                diff += ";self_scope_data_match_needs_canary"
            counts[verdict] = counts.get(verdict, 0) + 1
            if verdict == "PENDING":
                counts["still_pending"] += 1
            store.upsert_authz_matrix_row(
                args.mission_id,
                endpoint_template=row["endpoint_template"],
                variant=variant,
                baseline_status=int(row["baseline_status"] or 0),
                replay_status=int(replay.get("status") or 0),
                verdict=verdict,
                diff_summary=f"recheck: {diff}",
                evidence_ids=([f"authz_matrix:{row['id']}"] + ([f"artifact:{art_path}"] if art_path else [])),
                cls=cls_name,
                confidence="confirmed" if (verdict == "ALLOW" and confirmed) else ("allow_unconfirmed" if verdict == "ALLOW" else verdict.lower()),
            )
            if verdict == "ALLOW" and confirmed and cls_name:
                cand = CandidateFinding(
                    cls=cls_name,
                    title=f"{cls_name} confirmed on recheck: {row['endpoint_template']} ({variant})",
                    severity="HIGH",
                    confidence="confirmed",
                    affected_asset=url,
                    endpoint_template=row["endpoint_template"],
                    variant=variant,
                    verifier_type=_verifier_for_cls(cls_name),
                    proof_summary=f"recheck diff: {diff}",
                    evidence_ids=[f"authz_matrix:{row['id']}"] + ([f"artifact:{art_path}"] if art_path else []),
                    baseline_status=int(row["baseline_status"] or 0),
                    replay_status=int(replay.get("status") or 0),
                    similarity=1.0 if ({"canary", "data_match"} & set(tokens)) else 0.95,
                    evidence_tokens=tokens,
                )
                findings.append(cand.to_dict())
                # Persist recheck-confirmed findings like run mode does, so the two paths stay consistent.
                store.add_finding(
                    args.mission_id,
                    hypothesis_id=None,
                    try_id=None,
                    tier="TIER_A",
                    severity=cand.severity,
                    title=cand.title,
                    cve_cwe=CLASS_CWE.get(cls_name, ""),
                    affected_asset=cand.affected_asset,
                    verifier_type=cand.verifier_type,
                    proof_summary=cand.proof_summary,
                    evidence_paths=cand.evidence_ids,
                    root_cause=f"{cls_name} proven by dual-account differential replay recheck ({variant}).",
                    recommended_action="Enforce object/function-level authorization server-side with an allowlist for writable privileged fields.",
                )
    finally:
        client.close()
    return {
        "endpoints": [],
        "params": [],
        "assets": [],
        "candidate_findings": findings,
        "signals": {"mode": "recheck", "pending_rows": len(pending), "verdict_counts": {k: v for k, v in counts.items()}, "requests": budget.sent},
    }


# ---------------------------------------------------------------- CLI

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="autorize_engine", description="TASK-14 Autorize-style dual-account differential authorization engine")
    parser.add_argument("target")
    parser.add_argument("--mode", choices=("run", "status", "recheck"), default="run")
    parser.add_argument("--mission-dir", default=None, help="mission dir (enables authz_matrix persistence + artifacts)")
    parser.add_argument("--mission-id", default=None)
    parser.add_argument("--account-label", default="account_a", help="captured-traffic label of the baseline identity")
    parser.add_argument("--b-label", default="account_b", help="attacker identity label")
    parser.add_argument("--state-file", default=None, help="tier2_auth identity state file")
    parser.add_argument("--templates-file", default=None, help="JSON list of {method,url,headers,body[,traffic_id]}")
    parser.add_argument("--variants", default="", help="comma-separated variant subset (default: all applicable)")
    parser.add_argument("--allow-write", action="store_true", help="permit unsafe verbs (method swaps, mass assignment, write templates)")
    parser.add_argument("--rps", type=float, default=DEFAULT_RPS)
    parser.add_argument("--budget-s", type=float, default=DEFAULT_BUDGET_S)
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT_S)
    parser.add_argument("--max-requests", type=int, default=DEFAULT_MAX_REQUESTS)
    parser.add_argument("--max-templates", type=int, default=DEFAULT_MAX_TEMPLATES)
    parser.add_argument("--canary-value", default="", help="known A-canary string to confirm cross-account reads")
    parser.add_argument("--stealth", action="store_true", help="slow pacing (0.5 rps ceiling)")
    return parser


def _wire_http_service(args: argparse.Namespace) -> dict[str, Any]:
    """TASK-15 shared transport: when the server enables http_replay, every send from this
    process goes through the egress policy, the cross-process budget broker and immutable
    replay evidence. Direct sends happen only when the mode is explicitly disabled."""
    from harness.tools.authz_replay_transport import CURRENT_SERVICE

    if os.environ.get("REDLOOM_HTTP_REPLAY_ENABLED") != "1":
        return {"transport": "direct", "reason": "http_replay_disabled"}
    if args.mode == "status":
        return {"transport": "http_replay", "note": "read_only_mode"}
    from harness.core.http_experiments import ExperimentError
    if not args.mission_dir or not args.mission_id:
        raise ExperimentError("INTEGRATION_UNAVAILABLE", "http_replay-enabled autorize runs require --mission-dir and --mission-id")
    from harness.tools.http_repeater import service_from_mission

    service = service_from_mission(
        Path(args.mission_dir).expanduser().resolve(), args.mission_id, enabled=True,
        program_key=os.environ.get("REDLOOM_HTTP_PROGRAM_KEY", "default"),
        program_writes=os.environ.get("REDLOOM_HTTP_PROGRAM_WRITES") == "1",
        mission_writes=os.environ.get("REDLOOM_HTTP_MISSION_WRITES") == "1")
    CURRENT_SERVICE.set(service)
    return {"transport": "http_replay"}


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        wiring = _wire_http_service(args)
    except Exception as exc:  # explicit INTEGRATION_UNAVAILABLE, never a silent downgrade
        wiring = {"transport": "integration_unavailable",
                  "error_kind": getattr(exc, "kind", None) or "INTEGRATION_UNAVAILABLE",
                  "error": str(exc)[:200]}
    if wiring.get("error_kind"):
        print(json.dumps({"endpoints": [], "params": [], "assets": [], "candidate_findings": [],
                          "signals": {"mode": args.mode, **wiring}}, indent=2, ensure_ascii=False, default=str))
        return 2
    try:
        if args.mode == "status":
            result = mode_status(args)
        elif args.mode == "recheck":
            result = mode_recheck(args)
        else:
            result = run_matrix(args)
    finally:
        from harness.tools.authz_replay_transport import CURRENT_SERVICE
        service = CURRENT_SERVICE.get()
        if service is not None:
            service.close()
            CURRENT_SERVICE.set(None)
    if isinstance(result.get("signals", {}).get("variants_run"), set):
        result["signals"]["variants_run"] = sorted(result["signals"]["variants_run"])
    if isinstance(result.get("signals"), dict):
        result["signals"]["transport"] = wiring["transport"]
    print(json.dumps(result, indent=2, ensure_ascii=False, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())
