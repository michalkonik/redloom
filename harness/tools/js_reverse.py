"""JS Bundle & SourceMap Reverse Engineer (TASK-12).

Downloads and statically analyzes frontend JavaScript bundles, webpack/Vite chunk
manifests, and `.js.map` sourcemaps discovered during SPA crawling or direct page
inspection.

Capabilities:
1. Fetches captured `script_urls` (from `browser_crawl_*.json`, `captured_traffic`,
   or explicit CLI arguments) plus dynamically discovered webpack/Vite chunk
   manifests, strictly enforcing `ScopeGuard` and per-file / total byte caps.
2. Probes for `.js.map` sourcemaps (via `//# sourceMappingURL=`, `SourceMap` /
   `X-SourceMap` headers, inline base64 data URIs, and `.map` suffix probe) and
   safely unpacks `sources` / `sourcesContent` into `<mission_dir>/src/frontend/`
   with strict path-traversal containment for downstream white-box analyzers
   (`Semgrep`, `Vulnhuntr`, `Shannon`).
3. Runs structured static extractors over bundles and unpacked sources to emit:
   - Hidden / unvisited REST API routes & GraphQL operations
   - Client-side tier, role, permission, and feature-flag gates
   - Exposed BaaS/cloud configs (Firebase, Supabase, S3/GCS/Azure), OAuth client
     IDs, staging/internal hostnames, and high-entropy candidate keys (masked)
   - Client-side DOM sinks (`dangerouslySetInnerHTML`, `innerHTML`, `eval`,
     `postMessage` listeners missing origin validation)
4. Merges extracted API routes back into `DirectedApiGraph` tagged
   `source="js_bundle"` so downstream authorization engines cover unvisited
   backend endpoints as well.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import math
import re
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlparse

import httpx

from harness.core.api_graph import DirectedApiGraph
from harness.core.memory import MissionStore
from harness.models import Allowlist, utc_now_iso
from harness.policy.audit import AuditLogger
from harness.policy.scope_guard import ScopeGuard
from harness.tools.browser_crawler import load_account_browser_context

# ---------------------------------------------------------------------------
# Default Resource & Safety Caps
# ---------------------------------------------------------------------------

DEFAULT_MAX_BUNDLES = 80
DEFAULT_MAX_BUNDLE_BYTES = 5 * 1024 * 1024  # 5 MiB per JS bundle
DEFAULT_MAX_SOURCEMAP_BYTES = 15 * 1024 * 1024  # 15 MiB per .js.map
DEFAULT_MAX_TOTAL_BYTES = 60 * 1024 * 1024  # 60 MiB aggregate download cap
DEFAULT_MAX_UNPACKED_FILES = 2000
DEFAULT_MAX_UNPACKED_FILE_BYTES = 2 * 1024 * 1024  # 2 MiB per unpacked source
DEFAULT_TIMEOUT_S = 15.0
DEFAULT_RATE_LIMIT_MS = 50
DEFAULT_MAX_REDIRECTS = 3

# ---------------------------------------------------------------------------
# Static Asset / Noise Filters
# ---------------------------------------------------------------------------

_STATIC_ROUTE_EXTENSIONS = (
    ".js",
    ".mjs",
    ".cjs",
    ".css",
    ".scss",
    ".less",
    ".map",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".svg",
    ".ico",
    ".webp",
    ".avif",
    ".woff",
    ".woff2",
    ".ttf",
    ".eot",
    ".otf",
    ".mp4",
    ".webm",
    ".mp3",
    ".wav",
    ".pdf",
    ".zip",
    ".tar",
    ".gz",
    ".wasm",
)

_MIME_LIKE_PREFIXES = (
    "/plain",
    "/html",
    "/json",
    "/xml",
    "/javascript",
    "/octet-stream",
    "/x-www-form-urlencoded",
    "/form-data",
    "/css",
    "/svg+xml",
)

# ---------------------------------------------------------------------------
# HTML / Manifest / Chunk Discovery Regexes
# ---------------------------------------------------------------------------

_HTML_SCRIPT_SRC_RE = re.compile(
    r"""<script\b[^>]*\bsrc\s*=\s*["']([^"']+)["']""",
    re.IGNORECASE,
)
_HTML_PRELOAD_JS_RE = re.compile(
    r"""<link\b[^>]*\brel\s*=\s*["'](?:modulepreload|preload)["'][^>]*\bhref\s*=\s*["']([^"']+\.(?:m?js|cjs)(?:\?[^"']*)?)["']""",
    re.IGNORECASE,
)
_HTML_PRELOAD_JS_REV_RE = re.compile(
    r"""<link\b[^>]*\bhref\s*=\s*["']([^"']+\.(?:m?js|cjs)(?:\?[^"']*)?)["'][^>]*\brel\s*=\s*["'](?:modulepreload|preload)["']""",
    re.IGNORECASE,
)
_DYNAMIC_IMPORT_RE = re.compile(
    r"""\bimport\s*\(\s*(?:/\*.*?\*/\s*)?["']([^"']+\.(?:m?js|cjs)(?:\?[^"']*)?)["']\s*\)""",
    re.DOTALL,
)
_JS_CHUNK_STRING_RE = re.compile(
    r"""["']((?:https?://[^"'\s]+|(?:\.\.?/|/)?(?:assets|static|chunks|_next/static|js|build|dist)/[^"'\s]{2,180}\.(?:m?js|cjs)(?:\?[^"'\s]*)?))["']""",
)
_WEBPACK_PUBLIC_PATH_RE = re.compile(
    r"""(?:__webpack_require__\.p|__webpack_public_path__|[a-zA-Z_$][\w$]*\.p)\s*=\s*["']([^"']+)["']"""
)
# Webpack chunk-id -> hash map, e.g. ({0:"a1b2c3",1:"d4e5f6"}[e]||e)+".chunk.js"
_WEBPACK_CHUNK_MAP_PAIR_RE = re.compile(
    r"""(\{[^{}]{3,4000}\})\s*\[\s*[A-Za-z_$][\w$]*\s*\][^{};]{0,120}\.?(?:chunk\.)?m?js""",
)
_WEBPACK_MAP_ENTRY_RE = re.compile(
    r"""["']?([A-Za-z0-9_.\-/]+)["']?\s*:\s*["']([A-Za-z0-9_.\-/]{4,64})["']"""
)
_SOURCEMAP_COMMENT_RE = re.compile(
    r"""(?://[@#]\s*sourceMappingURL\s*=\s*(\S+)|/\*[@#]\s*sourceMappingURL\s*=\s*(\S+?)\s*\*/)"""
)

# ---------------------------------------------------------------------------
# Route & GraphQL Extraction Regexes
# ---------------------------------------------------------------------------

_API_PATH_RE = re.compile(
    r"""(?P<quote>["'`])(?P<path>(?:https?://[A-Za-z0-9.\-:]+)?/(?:(?:[A-Za-z0-9_\-]{2,32}/)?(?:api|v[1-9]\d*|admin|internal|private|graphql|gql|auth|oauth|oauth2|billing|checkout|payments?|subscriptions?|webhooks?|rpc|trpc|rest|backend|users?|accounts?|orgs?|organizations?|tenants?|orders?|invoices?|settings?|permissions?|roles?|flags?|features?|debug|metrics|health|status|management|ftp)(?:/[A-Za-z0-9_.\-:${}<>?=&%+@~]*)*))(?P=quote)""",
    re.IGNORECASE,
)

# Relative API paths without a leading slash (e.g. "api/auth/login", "api/v2/community/posts/<postId>")
_REL_API_PATH_RE = re.compile(
    r"""(?P<quote>["'`])(?P<path>(?:api|rest|graphql|gql|v[1-9]\d*)(?:/[A-Za-z0-9_.\-:${}<>?=&%+@~]+)+)(?P=quote)""",
    re.IGNORECASE,
)

# Constant table entries & service-prefix concatenations (e.g. APIService.IDENTITY_SERVICE + requestURLS.LOGIN)
_CONST_STR_ASSIGN_RE = re.compile(
    r"""(?:["']?(?P<key>[A-Za-z_][A-Za-z0-9_]{1,64})["']?\s*[:=]\s*["'](?P<val>[A-Za-z0-9_.\-/:${}<>]{2,160})["'])""",
)
_CONST_ALIAS_ASSIGN_RE = re.compile(
    r"""["']?(?P<key>[A-Za-z_][A-Za-z0-9_]{1,64})["']?\s*[:=]\s*[A-Za-z_$][\w$.]{0,40}\.(?P<target>[A-Za-z_][A-Za-z0-9_]{1,64})\b""",
)
_CONCAT_PROP_PROP_RE = re.compile(
    r"""[A-Za-z_$][\w$.]{0,40}\.(?P<left>[A-Za-z_][A-Za-z0-9_]{1,64})\s*\+\s*[A-Za-z_$][\w$.]{0,40}\.(?P<right>[A-Za-z_][A-Za-z0-9_]{1,64})""",
)
_CONCAT_PROP_LIT_RE = re.compile(
    r"""[A-Za-z_$][\w$.]{0,40}\.(?P<left>[A-Za-z_][A-Za-z0-9_]{1,64})\s*\+\s*["'](?P<lit>[A-Za-z0-9_.\-/${}<>]{2,140})["']""",
)
_TEMPLATE_PROP_JOIN_RE = re.compile(
    r"""`\$\{\s*[A-Za-z_$][\w$.]{0,40}\.(?P<left>[A-Za-z_][A-Za-z0-9_]{1,64})\s*\}(?P<mid>/?)(?:\$\{\s*[A-Za-z_$][\w$.]{0,40}\.(?P<right>[A-Za-z_][A-Za-z0-9_]{1,64})\s*\}|(?P<lit>[A-Za-z0-9_.\-/${}<>]{2,140}))`""",
)

# HTTP client method call patterns near a route
_METHOD_BEFORE_CALL_RE = re.compile(
    r"""\b(?:axios|http|https|api|client|request|req|ky|got|superagent|agent)\s*\.\s*(get|post|put|patch|delete|del|head|options)\s*(?:<[^>]+>)?\s*\(\s*$""",
    re.IGNORECASE,
)
_METHOD_IN_OPTIONS_RE = re.compile(
    r"""\bmethod\s*:\s*["'](GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)["']""",
    re.IGNORECASE,
)

_GQL_OPERATION_RE = re.compile(
    r"""\b(query|mutation|subscription)\s+([A-Za-z_][A-Za-z0-9_]{1,64})\s*(?:\([^)]{0,300}\))?\s*\{""",
)
_GQL_OPNAME_KV_RE = re.compile(
    r"""["']?operationName["']?\s*:\s*["']([A-Za-z_][A-Za-z0-9_]{1,64})["']""",
)

# ---------------------------------------------------------------------------
# Client-Side Tier / Role / Feature Gate Regexes
# ---------------------------------------------------------------------------

_ROLE_TIER_COMPARE_RE = re.compile(
    r"""\b((?:[A-Za-z_$][\w$]*\.)*(?:role|userRole|tier|plan|subscriptionTier|accountTier|accountType|membership|entitlement|accessLevel|privilege))\s*(===|!==|==|!=)\s*["']([A-Za-z0-9_.\-]{1,40})["']""",
    re.IGNORECASE,
)
_BOOL_GATE_IDENT_RE = re.compile(
    r"""\b((?:[A-Za-z_$][\w$]*\.)*(?:isPro|isAdmin|isSuperAdmin|isStaff|isEnterprise|isPremium|isInternal|isBeta(?:User)?|isOwner|isModerator|isPaid|isSubscribed|canAccessAdmin|canManageBilling|canEditUsers|canBypassPaywall|hasProAccess|hasAdminAccess|hasEnterprise))\b""",
)
_PERMISSION_CALL_RE = re.compile(
    r"""\b(hasPermission|hasRole|checkPermission|checkRole|requireRole|requirePermission|canAccess|isFeatureEnabled|useFeatureFlag|getFeatureFlag|isEnabled)\s*\(\s*["']([A-Za-z0-9_.:/\-]{2,80})["']""",
)
_FEATURE_FLAG_PROP_RE = re.compile(
    r"""\b(?:featureFlags|feature_flags|flags|features|entitlements)(?:\.([A-Za-z_][A-Za-z0-9_]{2,64})|\[\s*["']([A-Za-z0-9_.\-]{2,64})["']\s*\])""",
)

# ---------------------------------------------------------------------------
# Exposed Configs, BaaS & Secret Regexes
# ---------------------------------------------------------------------------

_FIREBASE_DB_RE = re.compile(r"""https://[A-Za-z0-9\-]+\.firebaseio\.com(?:/[^\s"'`]*)?""", re.IGNORECASE)
_FIREBASE_AUTH_DOMAIN_RE = re.compile(r"""[A-Za-z0-9\-]+\.firebaseapp\.com""", re.IGNORECASE)
_FIREBASE_BUCKET_RE = re.compile(r"""[A-Za-z0-9.\-]+\.(?:appspot\.com|firebasestorage\.app)""", re.IGNORECASE)
_SUPABASE_URL_RE = re.compile(r"""https://[A-Za-z0-9\-]{6,40}\.supabase\.co(?:/[^\s"'`]*)?""", re.IGNORECASE)
_S3_URL_RE = re.compile(
    r"""(?:https?://[A-Za-z0-9.\-]{3,63}\.s3(?:[.\-][a-z0-9\-]+)?\.amazonaws\.com(?:/[^\s"'`]*)?|s3://[A-Za-z0-9.\-]{3,63}(?:/[^\s"'`]*)?)""",
    re.IGNORECASE,
)
_GCS_URL_RE = re.compile(
    r"""(?:https?://storage\.googleapis\.com/[A-Za-z0-9._\-]{3,63}(?:/[^\s"'`]*)?|gs://[A-Za-z0-9._\-]{3,63}(?:/[^\s"'`]*)?)""",
    re.IGNORECASE,
)
_AZURE_BLOB_RE = re.compile(
    r"""https?://[a-z0-9]{3,24}\.blob\.core\.windows\.net(?:/[A-Za-z0-9.\-_]+)?""",
    re.IGNORECASE,
)
_GOOGLE_OAUTH_CLIENT_RE = re.compile(r"""[0-9]{6,20}-[a-z0-9]{16,48}\.apps\.googleusercontent\.com""")
_OAUTH_CLIENT_ID_ASSIGN_RE = re.compile(
    r"""["']?(?:oauth_?client_?id|client_?id|clientId|auth0ClientId|cognitoClientId)["']?\s*[:=]\s*["']([A-Za-z0-9_.\-]{12,128})["']""",
)
_INTERNAL_HOST_RE = re.compile(
    r"""https?://((?:[a-z0-9\-]+\.)*(?:staging|stg|dev|internal|intranet|sandbox|qa|uat|preprod|admin-api|corp|local)\.[a-z0-9.\-]{2,64}|[a-z0-9\-]+\.(?:internal|local|corp|lan|intranet))(?::\d+)?""",
    re.IGNORECASE,
)

_KNOWN_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("google_api_key", re.compile(r"""\b(AIza[0-9A-Za-z_\-]{35})\b""")),
    ("aws_access_key_id", re.compile(r"""\b((?:AKIA|ASIA)[0-9A-Z]{16})\b""")),
    ("github_token", re.compile(r"""\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,})\b""")),
    ("stripe_secret_key", re.compile(r"""\b(sk_(?:live|test)_[0-9A-Za-z]{20,})\b""")),
    ("stripe_publishable_key", re.compile(r"""\b(pk_(?:live|test)_[0-9A-Za-z]{20,})\b""")),
    ("slack_token", re.compile(r"""\b(xox[baprs]-[0-9A-Za-z\-]{10,64})\b""")),
    ("sentry_dsn", re.compile(r"""(https://[0-9a-f]{16,64}@[A-Za-z0-9.\-]+/\d+)""")),
    ("jwt_token", re.compile(r"""\b(eyJ[A-Za-z0-9_\-]{12,}\.eyJ[A-Za-z0-9_\-]{12,}\.[A-Za-z0-9_\-]{12,})\b""")),
)

_HIGH_ENTROPY_ASSIGN_RE = re.compile(
    r"""["']?(?P<key>[A-Za-z0-9_]*(?:api_?key|api_?secret|secret_?key|access_?token|private_?key|webhook_?secret|encryption_?key|auth_?token|client_?secret|service_?role_?key|supabase_?key|anon_?key))["']?\s*[:=]\s*["'](?P<val>[A-Za-z0-9_\-+/=.]{20,180})["']""",
    re.IGNORECASE,
)

# ---------------------------------------------------------------------------
# Client-Side DOM Sink Regexes
# ---------------------------------------------------------------------------

_DOM_SINK_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("dangerouslySetInnerHTML", "high", re.compile(r"""\bdangerouslySetInnerHTML\b""")),
    ("innerHTML", "medium", re.compile(r"""\.\s*(?:innerHTML|outerHTML)\s*(?:\+?=)""")),
    ("insertAdjacentHTML", "medium", re.compile(r"""\.\s*insertAdjacentHTML\s*\(""")),
    ("document.write", "medium", re.compile(r"""\bdocument\s*\.\s*write(?:ln)?\s*\(""")),
    ("eval", "high", re.compile(r"""(?<![.\w$])\beval\s*\(""")),
    ("new_Function", "high", re.compile(r"""\bnew\s+Function\s*\(""")),
)

_POSTMESSAGE_LISTENER_RE = re.compile(
    r"""\baddEventListener\s*\(\s*["']message["']\s*,""",
)
_ORIGIN_VALIDATION_RE = re.compile(
    r"""(?:\.\s*origin\s*(?:===|!==|==|!=)|\.origin\b[^;]{0,60}(?:includes|indexOf|match|test|startsWith|endsWith)|allowedOrigins|trustedOrigins|expectedOrigin)""",
    re.IGNORECASE,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    length = float(len(text))
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _mask_secret(value: str) -> str:
    """Return a non-recoverable masked preview + short hash so raw secrets stay out of logs."""
    v = value.strip()
    digest = hashlib.sha256(v.encode("utf-8", errors="ignore")).hexdigest()[:10]
    if len(v) <= 10:
        return f"*** (sha256:{digest})"
    return f"{v[:6]}...{v[-4:]} (sha256:{digest})"


def _line_number_at(text: str, offset: int) -> int:
    return text.count("\n", 0, max(0, offset)) + 1


def _snippet_at(text: str, start: int, end: int, radius: int = 50) -> str:
    lo = max(0, start - radius)
    hi = min(len(text), end + radius)
    return re.sub(r"\s+", " ", text[lo:hi]).strip()[:180]


def _normalize_template_path(raw_path: str) -> str:
    """Convert JS template-literal `${id}`, `<id>`, and Express `:id` segments into OpenAPI `{id}`."""
    p = raw_path.strip()
    if "#" in p:
        p = p.split("#", 1)[0]
    p = re.sub(r"\$\{\s*([A-Za-z_$][\w$.]*)\s*\}", lambda m: "{" + m.group(1).split(".")[-1] + "}", p)
    # Angle-bracket `<postId>` / `<orderId>` placeholders -> `{postId}`
    p = re.sub(r"<([A-Za-z_][A-Za-z0-9_]*)>", r"{\1}", p)
    # Express/React-Router style `:userId` path segments -> `{userId}`
    p = re.sub(r"(?<=/)[:]([A-Za-z_][A-Za-z0-9_]*)(?=/|$|\?)", r"{\1}", p)
    # Collapse duplicate slashes (preserving scheme://)
    if "://" in p:
        scheme, rest = p.split("://", 1)
        rest = re.sub(r"/{2,}", "/", rest)
        return f"{scheme}://{rest}"
    p = re.sub(r"/{2,}", "/", p)
    if not p.startswith("/"):
        p = "/" + p
    return p


def _is_noisy_route(path: str) -> bool:
    low = path.lower().split("?", 1)[0]
    if len(low) < 2 or len(low) > 220:
        return True
    if any(low.endswith(ext) for ext in _STATIC_ROUTE_EXTENSIONS):
        return True
    if any(low.startswith(pref) for pref in _MIME_LIKE_PREFIXES):
        return True
    if " " in low or "\n" in low or "\t" in low:
        return True
    return False


def _infer_http_method(text: str, match_start: int, match_end: int) -> str:
    before = text[max(0, match_start - 100) : match_start]
    m_before = _METHOD_BEFORE_CALL_RE.search(before)
    if m_before:
        meth = m_before.group(1).upper()
        return "DELETE" if meth == "DEL" else meth
    after = text[match_end : min(len(text), match_end + 180)]
    m_after = _METHOD_IN_OPTIONS_RE.search(after)
    if m_after:
        return m_after.group(1).upper()
    return "GET"


# ---------------------------------------------------------------------------
# Pure Static Extractors (Unit-Testable Without Network)
# ---------------------------------------------------------------------------


def extract_api_routes(text: str, source_name: str = "<bundle>") -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Extract hidden/unvisited REST API routes and GraphQL operations from JS/TS source."""
    routes: list[dict[str, Any]] = []
    seen_routes: set[tuple[str, str]] = set()

    for pattern in (_API_PATH_RE, _REL_API_PATH_RE):
        for m in pattern.finditer(text):
            raw = m.group("path").strip()
            norm = _normalize_template_path(raw)
            path_only = urlparse(norm).path if "://" in norm else norm.split("?", 1)[0]
            if _is_noisy_route(path_only):
                continue
            method = _infer_http_method(text, m.start(), m.end())
            key = (method, norm)
            if key in seen_routes:
                continue
            seen_routes.add(key)
            routes.append(
                {
                    "method": method,
                    "path": norm,
                    "source_file": source_name,
                    "line": _line_number_at(text, m.start()),
                    "is_graphql": bool(re.search(r"/(?:graphql|gql)(?:/|$)", path_only, re.IGNORECASE)),
                    "snippet": _snippet_at(text, m.start(), m.end(), radius=40),
                }
            )

    gql_ops: list[dict[str, Any]] = []
    seen_ops: set[tuple[str, str]] = set()
    for m in _GQL_OPERATION_RE.finditer(text):
        op_type = m.group(1).lower()
        op_name = m.group(2)
        key = (op_type, op_name)
        if key in seen_ops:
            continue
        seen_ops.add(key)
        gql_ops.append(
            {
                "operation_type": op_type,
                "operation_name": op_name,
                "source_file": source_name,
                "line": _line_number_at(text, m.start()),
                "snippet": _snippet_at(text, m.start(), m.end(), radius=40),
            }
        )

    for m in _GQL_OPNAME_KV_RE.finditer(text):
        op_name = m.group(1)
        if any(op["operation_name"] == op_name for op in gql_ops):
            continue
        gql_ops.append(
            {
                "operation_type": "query",
                "operation_name": op_name,
                "source_file": source_name,
                "line": _line_number_at(text, m.start()),
                "snippet": _snippet_at(text, m.start(), m.end(), radius=40),
            }
        )

    return routes, gql_ops


def _looks_like_service_prefix(val: str) -> bool:
    v = (val or "").strip()
    if not v or len(v) > 100 or " " in v:
        return False
    if v.startswith(("http://", "https://")):
        return True
    # e.g. "identity/", "/workshop/", "api/v2/", "/rest/"
    return v.endswith("/") and bool(re.match(r"^/?[A-Za-z0-9_\-]+(?:/[A-Za-z0-9_\-]+)*/$", v))


def _looks_like_route_suffix(val: str) -> bool:
    v = (val or "").strip().lstrip("/")
    if not v or len(v) > 160 or " " in v:
        return False
    if _is_noisy_route("/" + v):
        return False
    if "/" in v:
        return bool(re.match(r"^[A-Za-z0-9_.\-:${}<>]+(?:/[A-Za-z0-9_.\-:${}<>]+)+/?$", v))
    # Also allow clean single-segment route slugs (e.g. "plan-override", "secret", "login")
    return bool(re.match(r"^[a-z][A-Za-z0-9_\-]{2,48}$", v))


def resolve_composed_api_routes(
    corpus: list[tuple[str, str]],
    *,
    origin: str = "",
) -> list[dict[str, Any]]:
    """Resolve cross-file JS/TS service-prefix + route-table compositions (e.g. `APIService.WORKSHOP + URLS.PRODUCTS`)."""
    const_vals: dict[str, str] = {}
    aliases: dict[str, str] = {}

    for _src_name, text in corpus:
        for m in _CONST_STR_ASSIGN_RE.finditer(text):
            k = m.group("key")
            v = m.group("val").strip()
            if _looks_like_service_prefix(v) or _looks_like_route_suffix(v):
                # Prefer more specific / service-like values; keep first clean match
                const_vals.setdefault(k, v)
        for m in _CONST_ALIAS_ASSIGN_RE.finditer(text):
            k = m.group("key")
            tgt = m.group("target")
            if k != tgt:
                aliases.setdefault(k, tgt)

    # Resolve 1-2 hops of simple aliases (e.g. IDENTITY_SERVICE: crapienv.IDENTITY_SERVICE)
    for _ in range(2):
        for k, tgt in aliases.items():
            if k not in const_vals and tgt in const_vals:
                const_vals[k] = const_vals[tgt]

    if not const_vals:
        return []

    routes: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()

    def _emit(left_val: str, right_val: str, src_name: str, text: str, start: int, end: int) -> None:
        if not (_looks_like_service_prefix(left_val) and _looks_like_route_suffix(right_val)):
            return
        combined = left_val.rstrip("/") + "/" + right_val.lstrip("/")
        norm = _normalize_template_path(combined)
        path_only = urlparse(norm).path if "://" in norm else norm.split("?", 1)[0]
        if _is_noisy_route(path_only):
            return
        method = _infer_http_method(text, start, end)
        key = (method, norm)
        if key in seen:
            return
        seen.add(key)
        entry: dict[str, Any] = {
            "method": method,
            "path": norm,
            "source_file": src_name,
            "line": _line_number_at(text, start),
            "is_graphql": bool(re.search(r"/(?:graphql|gql)(?:/|$)", path_only, re.IGNORECASE)),
            "snippet": _snippet_at(text, start, end, radius=40),
        }
        if origin:
            entry["origin"] = origin
        routes.append(entry)

    for src_name, text in corpus:
        for m in _CONCAT_PROP_PROP_RE.finditer(text):
            lv = const_vals.get(m.group("left"), "")
            rv = const_vals.get(m.group("right"), "")
            if lv and rv:
                _emit(lv, rv, src_name, text, m.start(), m.end())
        for m in _CONCAT_PROP_LIT_RE.finditer(text):
            lv = const_vals.get(m.group("left"), "")
            rv = m.group("lit")
            if lv and rv:
                _emit(lv, rv, src_name, text, m.start(), m.end())
        for m in _TEMPLATE_PROP_JOIN_RE.finditer(text):
            lv = const_vals.get(m.group("left"), "")
            rv = const_vals.get(m.group("right") or "", "") or (m.group("lit") or "")
            if lv and rv:
                _emit(lv, rv, src_name, text, m.start(), m.end())

    return routes


def extract_client_gates(text: str, source_name: str = "<bundle>") -> list[dict[str, Any]]:
    """Extract client-side tier, role, permission, and feature-flag gating expressions."""
    gates: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()

    for m in _ROLE_TIER_COMPARE_RE.finditer(text):
        ident, op, val = m.group(1), m.group(2), m.group(3)
        kind = "role_check" if "role" in ident.lower() or "privilege" in ident.lower() else "tier_check"
        expr = f'{ident} {op} "{val}"'
        key = (kind, ident, val)
        if key in seen:
            continue
        seen.add(key)
        gates.append(
            {
                "kind": kind,
                "identifier": ident,
                "target_value": val,
                "expression": expr,
                "source_file": source_name,
                "line": _line_number_at(text, m.start()),
                "snippet": _snippet_at(text, m.start(), m.end(), radius=45),
            }
        )

    for m in _PERMISSION_CALL_RE.finditer(text):
        fn_name, arg_val = m.group(1), m.group(2)
        kind = "feature_flag" if "feature" in fn_name.lower() or "enabled" in fn_name.lower() else "permission_check"
        key = (kind, fn_name, arg_val)
        if key in seen:
            continue
        seen.add(key)
        gates.append(
            {
                "kind": kind,
                "identifier": fn_name,
                "target_value": arg_val,
                "expression": f'{fn_name}("{arg_val}")',
                "source_file": source_name,
                "line": _line_number_at(text, m.start()),
                "snippet": _snippet_at(text, m.start(), m.end(), radius=45),
            }
        )

    for m in _BOOL_GATE_IDENT_RE.finditer(text):
        ident = m.group(1)
        kind = "tier_check" if any(k in ident.lower() for k in ("pro", "enterprise", "premium", "paid", "subscrib", "paywall")) else "role_check"
        key = (kind, ident, "boolean")
        if key in seen:
            continue
        seen.add(key)
        gates.append(
            {
                "kind": kind,
                "identifier": ident,
                "target_value": "boolean",
                "expression": ident,
                "source_file": source_name,
                "line": _line_number_at(text, m.start()),
                "snippet": _snippet_at(text, m.start(), m.end(), radius=45),
            }
        )

    for m in _FEATURE_FLAG_PROP_RE.finditer(text):
        flag_name = m.group(1) or m.group(2) or ""
        if not flag_name:
            continue
        key = ("feature_flag", "featureFlags", flag_name)
        if key in seen:
            continue
        seen.add(key)
        gates.append(
            {
                "kind": "feature_flag",
                "identifier": f"featureFlags.{flag_name}",
                "target_value": flag_name,
                "expression": m.group(0),
                "source_file": source_name,
                "line": _line_number_at(text, m.start()),
                "snippet": _snippet_at(text, m.start(), m.end(), radius=45),
            }
        )

    return gates


def extract_exposed_configs(text: str, source_name: str = "<bundle>") -> list[dict[str, Any]]:
    """Extract exposed BaaS/cloud endpoints, OAuth client IDs, internal hosts, and candidate keys."""
    items: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()

    def _add(kind: str, value: str, offset: int, *, sensitive: bool = False, key_name: str = "") -> None:
        clean = value.strip()
        if not clean:
            return
        dedup_val = hashlib.sha256(clean.encode("utf-8", errors="ignore")).hexdigest()[:16] if sensitive else clean
        key = (kind, dedup_val)
        if key in seen:
            return
        seen.add(key)
        items.append(
            {
                "kind": kind,
                "value": _mask_secret(clean) if sensitive else clean,
                "sensitive": sensitive,
                "key_name": key_name,
                "source_file": source_name,
                "line": _line_number_at(text, offset),
            }
        )

    for m in _FIREBASE_DB_RE.finditer(text):
        _add("firebase_database_url", m.group(0), m.start())
    for m in _FIREBASE_AUTH_DOMAIN_RE.finditer(text):
        _add("firebase_auth_domain", m.group(0), m.start())
    for m in _FIREBASE_BUCKET_RE.finditer(text):
        _add("firebase_storage_bucket", m.group(0), m.start())
    for m in _SUPABASE_URL_RE.finditer(text):
        _add("supabase_url", m.group(0), m.start())
    for m in _S3_URL_RE.finditer(text):
        _add("s3_bucket", m.group(0), m.start())
    for m in _GCS_URL_RE.finditer(text):
        _add("gcs_bucket", m.group(0), m.start())
    for m in _AZURE_BLOB_RE.finditer(text):
        _add("azure_blob_storage", m.group(0), m.start())
    for m in _GOOGLE_OAUTH_CLIENT_RE.finditer(text):
        _add("oauth_client_id", m.group(0), m.start())
    for m in _OAUTH_CLIENT_ID_ASSIGN_RE.finditer(text):
        _add("oauth_client_id", m.group(1), m.start())
    for m in _INTERNAL_HOST_RE.finditer(text):
        _add("internal_or_staging_host", m.group(0), m.start())

    for kind, pat in _KNOWN_SECRET_PATTERNS:
        for m in pat.finditer(text):
            _add(kind, m.group(1), m.start(), sensitive=True)

    for m in _HIGH_ENTROPY_ASSIGN_RE.finditer(text):
        key_name = m.group("key")
        val = m.group("val")
        # Ignore obvious placeholder values
        low_val = val.lower()
        if any(tok in low_val for tok in ("example", "placeholder", "changeme", "your_", "xxxxxx", "dummy")):
            continue
        if _shannon_entropy(val) >= 3.7:
            _add("high_entropy_key", val, m.start(), sensitive=True, key_name=key_name)

    return items


def extract_dom_sinks(text: str, source_name: str = "<bundle>") -> list[dict[str, Any]]:
    """Extract client-side DOM XSS sinks and postMessage listeners lacking origin validation."""
    sinks: list[dict[str, Any]] = []
    seen: set[tuple[str, int]] = set()

    for sink_type, severity, pat in _DOM_SINK_PATTERNS:
        for m in pat.finditer(text):
            line = _line_number_at(text, m.start())
            key = (sink_type, line)
            if key in seen:
                continue
            seen.add(key)
            sinks.append(
                {
                    "sink_type": sink_type,
                    "severity": severity,
                    "source_file": source_name,
                    "line": line,
                    "snippet": _snippet_at(text, m.start(), m.end(), radius=50),
                }
            )

    for m in _POSTMESSAGE_LISTENER_RE.finditer(text):
        line = _line_number_at(text, m.start())
        raw_window = text[m.start() : min(len(text), m.start() + 500)]
        # Stop the window at the end of this listener callback or the next addEventListener
        next_listener = raw_window.find("addEventListener", len(m.group(0)))
        if next_listener > 0:
            raw_window = raw_window[:next_listener]
        close_idx = raw_window.find("});")
        if close_idx > 0:
            raw_window = raw_window[: close_idx + 3]
        has_origin_check = bool(_ORIGIN_VALIDATION_RE.search(raw_window))
        key = ("postMessage_listener", line)
        if key in seen:
            continue
        seen.add(key)
        sinks.append(
            {
                "sink_type": "postMessage_no_origin_check" if not has_origin_check else "postMessage_listener",
                "severity": "high" if not has_origin_check else "info",
                "missing_origin_check": not has_origin_check,
                "source_file": source_name,
                "line": line,
                "snippet": _snippet_at(text, m.start(), m.end() + 80, radius=20),
            }
        )

    return sinks


# ---------------------------------------------------------------------------
# Chunk Manifest & SourceMap Helpers
# ---------------------------------------------------------------------------


def discover_scripts_from_html(html: str, base_url: str) -> list[str]:
    """Extract script and modulepreload URLs from an HTML document."""
    found: list[str] = []
    seen: set[str] = set()
    for pat in (_HTML_SCRIPT_SRC_RE, _HTML_PRELOAD_JS_RE, _HTML_PRELOAD_JS_REV_RE):
        for m in pat.finditer(html):
            raw = m.group(1).strip()
            if not raw or raw.startswith(("data:", "javascript:", "blob:")):
                continue
            resolved = urljoin(base_url, raw)
            if resolved not in seen:
                seen.add(resolved)
                found.append(resolved)
    return found


def discover_chunks_from_js(js_text: str, bundle_url: str) -> list[str]:
    """Discover webpack/Vite lazy chunk URLs referenced inside a JS bundle."""
    found: list[str] = []
    seen: set[str] = set()

    def _add(candidate: str) -> None:
        c = candidate.strip()
        if not c or c.startswith(("data:", "javascript:", "blob:")):
            return
        resolved = urljoin(bundle_url, c)
        if resolved not in seen and resolved != bundle_url:
            seen.add(resolved)
            found.append(resolved)

    # 1. Dynamic import("./chunks/admin.js")
    for m in _DYNAMIC_IMPORT_RE.finditer(js_text):
        _add(m.group(1))

    # 2. Explicit chunk/asset JS strings (Vite __vite__mapDeps, Next.js buildManifest, etc.)
    for m in _JS_CHUNK_STRING_RE.finditer(js_text):
        _add(m.group(1))

    # 3. Webpack runtime chunk maps: {0:"admin",1:"billing"}[e] + ".chunk.js"
    pub_path = ""
    pm = _WEBPACK_PUBLIC_PATH_RE.search(js_text)
    if pm:
        pub_path = pm.group(1).strip()
    base_for_chunks = urljoin(bundle_url, pub_path) if pub_path else bundle_url

    for m in _WEBPACK_CHUNK_MAP_PAIR_RE.finditer(js_text):
        map_body = m.group(1)
        tail = js_text[m.end() - 12 : m.end() + 4]
        suffix = ".chunk.js" if ".chunk.js" in tail else ".js"
        for em in _WEBPACK_MAP_ENTRY_RE.finditer(map_body):
            chunk_id, chunk_hash = em.group(1), em.group(2)
            # Emit both <id>.<hash><suffix> and <hash><suffix> patterns when plausible
            if chunk_hash.endswith((".js", ".mjs", ".cjs")):
                _add(urljoin(base_for_chunks, chunk_hash))
            else:
                _add(urljoin(base_for_chunks, f"{chunk_id}.{chunk_hash}{suffix}"))

    return found


def parse_manifest_json(manifest_data: Any, base_url: str) -> list[str]:
    """Parse Vite (`manifest.json` / `.vite/manifest.json`) or CRA (`asset-manifest.json`) manifests."""
    found: list[str] = []
    seen: set[str] = set()

    def _add(rel: Any) -> None:
        if not isinstance(rel, str):
            return
        s = rel.strip()
        if not s or not re.search(r"\.(?:m?js|cjs)(?:\?.*)?$", s, re.IGNORECASE):
            return
        resolved = urljoin(base_url, s)
        if resolved not in seen:
            seen.add(resolved)
            found.append(resolved)

    if not isinstance(manifest_data, dict):
        return found

    # CRA asset-manifest.json: {"files": {"main.js": "/static/js/main.abc.js"}, "entrypoints": [...]}
    if isinstance(manifest_data.get("files"), dict):
        for v in manifest_data["files"].values():
            _add(v)
    if isinstance(manifest_data.get("entrypoints"), list):
        for v in manifest_data["entrypoints"]:
            _add(v)

    # Vite manifest.json: {"src/main.tsx": {"file": "assets/index-abc.js", "imports": [...], "dynamicImports": [...]}}
    for val in manifest_data.values():
        if isinstance(val, dict) and isinstance(val.get("file"), str):
            _add(val["file"])
            for k in ("imports", "dynamicImports"):
                refs = val.get(k)
                if isinstance(refs, list):
                    for ref in refs:
                        if isinstance(ref, str) and isinstance(manifest_data.get(ref), dict):
                            _add(manifest_data[ref].get("file"))
        elif isinstance(val, str):
            _add(val)

    return found


def extract_sourcemap_url(js_text: str, bundle_url: str, response_headers: dict[str, str] | None = None) -> str | None:
    """Locate a sourcemap URL from HTTP headers or trailing `//# sourceMappingURL=` directive."""
    if response_headers:
        for k, v in response_headers.items():
            if k.lower() in ("sourcemap", "x-sourcemap") and str(v).strip():
                raw = str(v).strip()
                return raw if raw.startswith("data:") else urljoin(bundle_url, raw)

    # Check the trailing 4 KiB first (standard location), fallback to full text if short
    tail = js_text[-4096:] if len(js_text) > 4096 else js_text
    matches = list(_SOURCEMAP_COMMENT_RE.finditer(tail))
    if not matches:
        return None
    raw = (matches[-1].group(1) or matches[-1].group(2) or "").strip()
    if not raw:
        return None
    if raw.startswith("data:"):
        return raw
    return urljoin(bundle_url, raw)


def decode_inline_sourcemap(data_uri: str, max_bytes: int = DEFAULT_MAX_SOURCEMAP_BYTES) -> dict[str, Any] | None:
    """Decode an inline `data:application/json;base64,...` sourcemap safely."""
    if not data_uri.startswith("data:") or "," not in data_uri:
        return None
    header, payload = data_uri.split(",", 1)
    if len(payload) > max_bytes * 2:
        return None
    try:
        if ";base64" in header.lower():
            raw = base64.b64decode(payload, validate=False)
        else:
            raw = payload.encode("utf-8")
        if len(raw) > max_bytes:
            return None
        obj = json.loads(raw.decode("utf-8", errors="replace"))
        return obj if isinstance(obj, dict) else None
    except Exception:
        return None


def _sanitize_sourcemap_source_path(raw_source: str) -> Path | None:
    """Sanitize a sourcemap `sources[i]` entry into a safe relative Path (no traversal)."""
    s = (raw_source or "").strip().replace("\\", "/")
    if not s or "\x00" in s:
        return None
    # Strip bundler virtual schemes (webpack://app/, vite://, file://, ng://, turbopack://[project]/)
    s = re.sub(r"^[a-zA-Z][a-zA-Z0-9+.\-]*://[^/]*/?", "", s)
    s = re.sub(r"^\[[^\]]+\]/", "", s)
    # Strip query strings (e.g., ?vue&type=script)
    if "?" in s:
        s = s.split("?", 1)[0]
    parts: list[str] = []
    for seg in s.split("/"):
        seg = seg.strip()
        if not seg or seg in (".", ".."):
            continue
        # Remove unsafe characters from path segment
        seg = re.sub(r"[^A-Za-z0-9._\-@+]", "_", seg)
        if seg and seg not in (".", ".."):
            parts.append(seg)
    if not parts:
        return None
    return Path(*parts)


def unpack_sourcemap(
    sourcemap_obj: dict[str, Any],
    output_root: str | Path,
    *,
    bundle_namespace: str = "",
    skip_node_modules: bool = True,
    max_files: int = DEFAULT_MAX_UNPACKED_FILES,
    max_file_bytes: int = DEFAULT_MAX_UNPACKED_FILE_BYTES,
) -> dict[str, Any]:
    """Safely unpack a SourceMap v3 `sources` / `sourcesContent` into `output_root`.

    Enforces strict path-traversal containment (`resolved.is_relative_to(root)`).
    """
    root = Path(output_root).resolve()
    root.mkdir(parents=True, exist_ok=True)

    if not isinstance(sourcemap_obj, dict):
        return {"valid": False, "unpacked_files": [], "skipped_node_modules": 0, "skipped_invalid": 0}

    sources = sourcemap_obj.get("sources")
    contents = sourcemap_obj.get("sourcesContent")
    if not isinstance(sources, list) or not isinstance(contents, list):
        return {"valid": False, "unpacked_files": [], "skipped_node_modules": 0, "skipped_invalid": 0}

    ns_clean = re.sub(r"[^A-Za-z0-9._\-]", "_", bundle_namespace.strip()) if bundle_namespace else ""
    unpacked: list[str] = []
    unpacked_texts: dict[str, str] = {}
    skipped_nm = 0
    skipped_invalid = 0

    for idx, src_name in enumerate(sources):
        if len(unpacked) >= max_files:
            break
        if idx >= len(contents) or not isinstance(contents[idx], str):
            skipped_invalid += 1
            continue
        rel = _sanitize_sourcemap_source_path(str(src_name))
        if rel is None:
            skipped_invalid += 1
            continue
        if skip_node_modules and "node_modules" in rel.parts:
            skipped_nm += 1
            continue

        content_str = contents[idx]
        if len(content_str.encode("utf-8", errors="ignore")) > max_file_bytes:
            skipped_invalid += 1
            continue

        target_rel = (Path(ns_clean) / rel) if ns_clean else rel
        dest = (root / target_rel).resolve()
        # Hard path-traversal invariant
        if not dest.is_relative_to(root):
            skipped_invalid += 1
            continue

        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(content_str, encoding="utf-8")
        rel_posix = dest.relative_to(root).as_posix()
        unpacked.append(rel_posix)
        unpacked_texts[rel_posix] = content_str

    return {
        "valid": True,
        "output_root": str(root),
        "unpacked_files": unpacked,
        "unpacked_texts": unpacked_texts,
        "skipped_node_modules": skipped_nm,
        "skipped_invalid": skipped_invalid,
    }


# ---------------------------------------------------------------------------
# Main Reverse Engineer Class
# ---------------------------------------------------------------------------


@dataclass
class JsReverseConfig:
    max_bundles: int = DEFAULT_MAX_BUNDLES
    max_bundle_bytes: int = DEFAULT_MAX_BUNDLE_BYTES
    max_sourcemap_bytes: int = DEFAULT_MAX_SOURCEMAP_BYTES
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES
    max_unpacked_files: int = DEFAULT_MAX_UNPACKED_FILES
    max_unpacked_file_bytes: int = DEFAULT_MAX_UNPACKED_FILE_BYTES
    timeout_s: float = DEFAULT_TIMEOUT_S
    rate_limit_ms: int = DEFAULT_RATE_LIMIT_MS
    probe_maps: bool = True
    probe_manifests: bool = True
    skip_node_modules: bool = True
    merge_api_graph: bool = True
    max_chunk_depth: int = 2
    verify_tls: bool = True


class JsBundleReverseEngineer:
    """Downloads and analyzes SPA JS bundles & sourcemaps under ScopeGuard + size caps."""

    def __init__(
        self,
        *,
        mission_id: str,
        mission_dir: str | Path,
        allowlist: Allowlist,
        account_label: str = "anonymous",
        config: JsReverseConfig | None = None,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.mission_id = mission_id
        self.mission_dir = Path(mission_dir)
        self.mission_dir.mkdir(parents=True, exist_ok=True)
        self.allowlist = allowlist
        self.account_label = (account_label or "anonymous").strip().lower() or "anonymous"
        self.config = config or JsReverseConfig()
        self._transport = transport

        audit_path = self.mission_dir / "audit.jsonl"
        self.scope_guard = ScopeGuard(allowlist=self.allowlist, audit_logger=AuditLogger(audit_path))

        self._total_bytes_downloaded = 0
        self._skipped_out_of_scope: list[dict[str, str]] = []
        self._skipped_oversized: list[dict[str, Any]] = []
        self._errors: list[dict[str, str]] = []
        self._last_request_ts = 0.0

    def _build_auth_headers_and_cookies(self) -> tuple[dict[str, str], dict[str, str]]:
        headers: dict[str, str] = {"User-Agent": "RedLoom-JSReverse/1.0"}
        cookies: dict[str, str] = {}
        if self.account_label and self.account_label != "anonymous":
            storage_state, _, extra_headers = load_account_browser_context(
                mission_dir=self.mission_dir,
                account_label=self.account_label,
            )
            headers.update(extra_headers)
            if isinstance(storage_state, dict):
                for c in storage_state.get("cookies") or []:
                    if isinstance(c, dict) and c.get("name"):
                        cookies[str(c["name"])] = str(c.get("value") or "")
        return headers, cookies

    def _check_scope(self, url: str) -> bool:
        decision = self.scope_guard.check(tool="js_reverse", target=url)
        if not decision.allowed:
            self._skipped_out_of_scope.append({"url": url, "reason": decision.reason})
            return False
        return True

    def _respect_rate_limit(self) -> None:
        if self.config.rate_limit_ms <= 0:
            return
        now = time.monotonic()
        wait_s = (self.config.rate_limit_ms / 1000.0) - (now - self._last_request_ts)
        if wait_s > 0:
            time.sleep(wait_s)
        self._last_request_ts = time.monotonic()

    def _fetch_bounded(
        self,
        client: httpx.Client,
        url: str,
        *,
        max_bytes: int,
    ) -> tuple[int, dict[str, str], bytes] | None:
        """Fetch a URL with strict ScopeGuard (including redirects) and streaming byte caps."""
        current_url = url
        for _ in range(DEFAULT_MAX_REDIRECTS + 1):
            if not self._check_scope(current_url):
                return None
            remaining_total = self.config.max_total_bytes - self._total_bytes_downloaded
            if remaining_total <= 0:
                self._skipped_oversized.append(
                    {"url": current_url, "bytes": 0, "limit": self.config.max_total_bytes, "reason": "total_budget_exhausted"}
                )
                return None
            cap = min(max_bytes, remaining_total)

            self._respect_rate_limit()
            try:
                with client.stream("GET", current_url, follow_redirects=False) as resp:
                    if resp.status_code in (301, 302, 303, 307, 308):
                        loc = resp.headers.get("location")
                        if not loc:
                            return None
                        current_url = urljoin(current_url, loc)
                        continue
                    cl_header = resp.headers.get("content-length")
                    if cl_header and cl_header.isdigit() and int(cl_header) > cap:
                        self._skipped_oversized.append(
                            {"url": current_url, "bytes": int(cl_header), "limit": cap, "reason": "content_length_exceeds_cap"}
                        )
                        return None
                    chunks: list[bytes] = []
                    received = 0
                    for chunk in resp.iter_bytes():
                        received += len(chunk)
                        if received > cap:
                            self._skipped_oversized.append(
                                {"url": current_url, "bytes": received, "limit": cap, "reason": "stream_exceeds_cap"}
                            )
                            return None
                        chunks.append(chunk)
                    body = b"".join(chunks)
                    self._total_bytes_downloaded += len(body)
                    hdrs = {k.lower(): v for k, v in resp.headers.items()}
                    return resp.status_code, hdrs, body
            except Exception as exc:
                self._errors.append({"url": current_url, "error": f"{type(exc).__name__}: {exc}"})
                return None
        return None

    def collect_seed_scripts_from_mission(self) -> list[str]:
        """Load script URLs from `browser_crawl_*.json` artifacts and `captured_traffic`."""
        urls: list[str] = []
        seen: set[str] = set()

        def _add(u: str) -> None:
            s = (u or "").strip()
            if s and s.startswith(("http://", "https://")) and s not in seen:
                seen.add(s)
                urls.append(s)

        # 1. Playwright crawl artifacts
        for crawl_file in sorted(self.mission_dir.glob("browser_crawl_*.json")):
            try:
                data = json.loads(crawl_file.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    for u in data.get("script_urls") or []:
                        _add(str(u))
            except (OSError, ValueError):
                continue

        # 2. Captured traffic in mission.db
        db_path = self.mission_dir / "mission.db"
        if db_path.exists():
            try:
                store = MissionStore(self.mission_dir)
                rows = store.list_captured_traffic(self.mission_id, limit=2000)
                for row in rows:
                    u = str(row.get("url") or "")
                    ctype = str(row.get("content_type") or "").lower()
                    path_low = urlparse(u).path.lower()
                    if path_low.endswith((".js", ".mjs", ".cjs")) or "javascript" in ctype:
                        _add(u)
            except Exception:
                pass

        return urls

    def analyze(
        self,
        *,
        target_url: str = "",
        script_urls: list[str] | None = None,
        load_from_mission: bool = True,
    ) -> dict[str, Any]:
        """Run full JS bundle download, sourcemap unpacking, static extraction, and API graph merge."""
        seeds: list[str] = []
        seen_seeds: set[str] = set()

        def _add_seed(u: str) -> None:
            s = (u or "").strip()
            if s and s.startswith(("http://", "https://")) and s not in seen_seeds:
                seen_seeds.add(s)
                seeds.append(s)

        for u in script_urls or []:
            _add_seed(u)
        if load_from_mission:
            for u in self.collect_seed_scripts_from_mission():
                _add_seed(u)

        headers, cookies = self._build_auth_headers_and_cookies()
        client_kwargs: dict[str, Any] = {
            "headers": headers,
            "cookies": cookies,
            "timeout": self.config.timeout_s,
            "verify": self.config.verify_tls,
        }
        if self._transport is not None:
            client_kwargs["transport"] = self._transport

        frontend_dir = (self.mission_dir / "src" / "frontend").resolve()
        bundles_analyzed: list[dict[str, Any]] = []
        unpacked_files_all: list[str] = []
        api_routes_all: list[dict[str, Any]] = []
        gql_ops_all: list[dict[str, Any]] = []
        client_gates_all: list[dict[str, Any]] = []
        exposed_configs_all: list[dict[str, Any]] = []
        dom_sinks_all: list[dict[str, Any]] = []

        target_origin = ""
        if target_url:
            p_t = urlparse(target_url)
            if p_t.scheme and p_t.netloc:
                target_origin = f"{p_t.scheme}://{p_t.netloc}"

        with httpx.Client(**client_kwargs) as client:
            # 1. Inspect target HTML entrypoint & common Vite/CRA manifests if target_url provided
            if target_url:
                fetched_html = self._fetch_bounded(client, target_url, max_bytes=self.config.max_bundle_bytes)
                if fetched_html is not None:
                    status, _, body = fetched_html
                    if status == 200 and body:
                        html_text = body.decode("utf-8", errors="replace")
                        for sc in discover_scripts_from_html(html_text, target_url):
                            _add_seed(sc)

                if self.config.probe_manifests and target_origin:
                    for manifest_path in ("/.vite/manifest.json", "/manifest.json", "/asset-manifest.json"):
                        m_url = urljoin(target_origin + "/", manifest_path.lstrip("/"))
                        fetched_m = self._fetch_bounded(client, m_url, max_bytes=1024 * 1024)
                        if fetched_m is not None:
                            m_status, _, m_body = fetched_m
                            if m_status == 200 and m_body:
                                try:
                                    m_obj = json.loads(m_body.decode("utf-8", errors="replace"))
                                    for sc in parse_manifest_json(m_obj, target_origin + "/"):
                                        _add_seed(sc)
                                except ValueError:
                                    pass

            # 2. BFS over JS bundles & discovered webpack/Vite lazy chunks (bounded by max_bundles & depth)
            queue: list[tuple[str, int]] = [(u, 0) for u in seeds]
            visited_bundles: set[str] = set()

            while queue and len(bundles_analyzed) < self.config.max_bundles:
                b_url, depth = queue.pop(0)
                if b_url in visited_bundles:
                    continue
                visited_bundles.add(b_url)

                fetched = self._fetch_bounded(client, b_url, max_bytes=self.config.max_bundle_bytes)
                if fetched is None:
                    continue
                status, resp_headers, body = fetched
                if status != 200 or not body:
                    continue

                js_text = body.decode("utf-8", errors="replace")
                # Skip accidental HTML fallback responses (e.g., SPA index.html on 200)
                stripped_head = js_text.lstrip()[:64].lower()
                if stripped_head.startswith(("<!doctype html", "<html")):
                    continue

                sha = hashlib.sha256(body).hexdigest()[:16]
                b_parsed = urlparse(b_url)
                b_origin = f"{b_parsed.scheme}://{b_parsed.netloc}" if b_parsed.netloc else target_origin
                b_name = Path(b_parsed.path).name or f"bundle_{sha}.js"

                # Discover lazy chunks referenced inside this bundle
                discovered_chunks: list[str] = []
                if depth < self.config.max_chunk_depth:
                    for ch_url in discover_chunks_from_js(js_text, b_url):
                        discovered_chunks.append(ch_url)
                        if ch_url not in visited_bundles:
                            queue.append((ch_url, depth + 1))

                # Probe & unpack .js.map sourcemap
                sm_url = extract_sourcemap_url(js_text, b_url, resp_headers)
                if sm_url is None and self.config.probe_maps and b_parsed.path.endswith((".js", ".mjs", ".cjs")):
                    sm_url = b_url.split("?", 1)[0] + ".map"

                sm_obj: dict[str, Any] | None = None
                sm_unpacked_count = 0
                unpacked_texts: dict[str, str] = {}

                if sm_url:
                    if sm_url.startswith("data:"):
                        sm_obj = decode_inline_sourcemap(sm_url, max_bytes=self.config.max_sourcemap_bytes)
                    else:
                        fetched_sm = self._fetch_bounded(client, sm_url, max_bytes=self.config.max_sourcemap_bytes)
                        if fetched_sm is not None:
                            sm_status, _, sm_body = fetched_sm
                            if sm_status == 200 and sm_body:
                                try:
                                    parsed_sm = json.loads(sm_body.decode("utf-8", errors="replace"))
                                    if isinstance(parsed_sm, dict) and isinstance(parsed_sm.get("sources"), list):
                                        sm_obj = parsed_sm
                                except ValueError:
                                    sm_obj = None

                if sm_obj is not None:
                    remaining_files = max(0, self.config.max_unpacked_files - len(unpacked_files_all))
                    if remaining_files > 0:
                        unpack_res = unpack_sourcemap(
                            sm_obj,
                            frontend_dir,
                            bundle_namespace="",
                            skip_node_modules=self.config.skip_node_modules,
                            max_files=remaining_files,
                            max_file_bytes=self.config.max_unpacked_file_bytes,
                        )
                        if unpack_res.get("valid"):
                            new_files = unpack_res.get("unpacked_files") or []
                            sm_unpacked_count = len(new_files)
                            unpacked_files_all.extend(new_files)
                            unpacked_texts = unpack_res.get("unpacked_texts") or {}

                # Run structured static extractors over the bundle itself
                b_routes, b_gql = extract_api_routes(js_text, source_name=b_name)
                for r in b_routes:
                    r.setdefault("origin", b_origin)
                api_routes_all.extend(b_routes)
                gql_ops_all.extend(b_gql)
                client_gates_all.extend(extract_client_gates(js_text, source_name=b_name))
                exposed_configs_all.extend(extract_exposed_configs(js_text, source_name=b_name))
                dom_sinks_all.extend(extract_dom_sinks(js_text, source_name=b_name))

                # Also analyze unpacked original sources (often cleaner / unminified)
                bundle_corpus: list[tuple[str, str]] = [(b_name, js_text)]
                for rel_path, src_text in unpacked_texts.items():
                    bundle_corpus.append((rel_path, src_text))
                    s_routes, s_gql = extract_api_routes(src_text, source_name=rel_path)
                    for r in s_routes:
                        r.setdefault("origin", b_origin)
                    api_routes_all.extend(s_routes)
                    gql_ops_all.extend(s_gql)
                    client_gates_all.extend(extract_client_gates(src_text, source_name=rel_path))
                    exposed_configs_all.extend(extract_exposed_configs(src_text, source_name=rel_path))
                    dom_sinks_all.extend(extract_dom_sinks(src_text, source_name=rel_path))

                # Resolve cross-file service-prefix + route-table concatenations
                api_routes_all.extend(resolve_composed_api_routes(bundle_corpus, origin=b_origin))

                bundles_analyzed.append(
                    {
                        "url": b_url,
                        "origin": b_origin,
                        "bytes": len(body),
                        "sha256": sha,
                        "sourcemap_url": sm_url if sm_obj is not None else "",
                        "sourcemap_unpacked": sm_unpacked_count,
                        "chunks_discovered": len(discovered_chunks),
                    }
                )

        # 3. Deduplicate aggregated artifacts
        api_routes_dedup = _dedup_dicts(api_routes_all, key_fn=lambda d: (d.get("method"), d.get("path")))
        gql_ops_dedup = _dedup_dicts(gql_ops_all, key_fn=lambda d: (d.get("operation_type"), d.get("operation_name")))
        client_gates_dedup = _dedup_dicts(
            client_gates_all, key_fn=lambda d: (d.get("kind"), d.get("identifier"), d.get("target_value"))
        )
        exposed_configs_dedup = _dedup_dicts(exposed_configs_all, key_fn=lambda d: (d.get("kind"), d.get("value")))
        dom_sinks_dedup = _dedup_dicts(
            dom_sinks_all, key_fn=lambda d: (d.get("sink_type"), d.get("source_file"), d.get("line"))
        )
        unpacked_files_dedup = sorted(set(unpacked_files_all))

        # 4. Merge extracted routes into DirectedApiGraph tagged source="js_bundle"
        api_graph_summary: dict[str, Any] = {"routes_merged": 0, "graphql_ops_merged": 0, "openapi_path": ""}
        if self.config.merge_api_graph and (api_routes_dedup or gql_ops_dedup):
            api_graph_summary = self._merge_into_api_graph(
                api_routes=api_routes_dedup,
                gql_ops=gql_ops_dedup,
                default_origin=target_origin or (bundles_analyzed[0]["origin"] if bundles_analyzed else ""),
            )

        report: dict[str, Any] = {
            "mission_id": self.mission_id,
            "target_url": target_url,
            "account_label": self.account_label,
            "timestamp": utc_now_iso(),
            "bundles_analyzed": bundles_analyzed,
            "unpacked_source_dir": str(frontend_dir) if unpacked_files_dedup else "",
            "unpacked_files": unpacked_files_dedup,
            "api_routes": api_routes_dedup,
            "graphql_operations": gql_ops_dedup,
            "client_gates": client_gates_dedup,
            "exposed_configs": exposed_configs_dedup,
            "dom_sinks": dom_sinks_dedup,
            "skipped_out_of_scope": self._skipped_out_of_scope,
            "skipped_oversized": self._skipped_oversized,
            "errors": self._errors,
            "api_graph": api_graph_summary,
            "stats": {
                "bundles_analyzed": len(bundles_analyzed),
                "total_bytes_downloaded": self._total_bytes_downloaded,
                "sourcemaps_unpacked": sum(1 for b in bundles_analyzed if b.get("sourcemap_unpacked", 0) > 0),
                "unpacked_files": len(unpacked_files_dedup),
                "api_routes": len(api_routes_dedup),
                "graphql_operations": len(gql_ops_dedup),
                "client_gates": len(client_gates_dedup),
                "exposed_configs": len(exposed_configs_dedup),
                "dom_sinks": len(dom_sinks_dedup),
                "skipped_out_of_scope": len(self._skipped_out_of_scope),
                "skipped_oversized": len(self._skipped_oversized),
            },
        }

        artifact_path = self.mission_dir / "js_reverse_report.json"
        artifact_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        report["artifact_path"] = str(artifact_path)
        return report

    def _merge_into_api_graph(
        self,
        *,
        api_routes: list[dict[str, Any]],
        gql_ops: list[dict[str, Any]],
        default_origin: str,
    ) -> dict[str, Any]:
        """Register discovered JS routes and GraphQL operations in DirectedApiGraph (`source='js_bundle'`)."""
        store = MissionStore(self.mission_dir)
        # Ensure parent mission row exists for standalone/CLI invocations
        if store.get_mission(self.mission_id) is None:
            store.create_mission(
                mission_id=self.mission_id,
                prompt="js_reverse analysis",
                target=default_origin or "unknown",
                autonomy_mode="interactive",
            )

        graph = DirectedApiGraph(store, self.mission_id)
        routes_merged = 0
        gql_merged = 0
        gql_paths: list[tuple[str, str]] = []

        for r in api_routes:
            raw_path = str(r.get("path") or "").strip()
            method = str(r.get("method") or "GET").upper()
            origin = str(r.get("origin") or default_origin).strip()

            if raw_path.startswith(("http://", "https://")):
                decision = self.scope_guard.check(tool="js_reverse", target=raw_path)
                if not decision.allowed:
                    continue
                p = urlparse(raw_path)
                origin = f"{p.scheme}://{p.netloc}"
                rel_path = p.path or "/"
            else:
                rel_path = raw_path.split("?", 1)[0] or "/"

            if not origin:
                continue

            is_gql = bool(r.get("is_graphql"))
            if is_gql:
                gql_paths.append((origin, rel_path))

            graph.register_discovered_endpoint(
                origin=origin,
                method=method,
                path=rel_path,
                source="js_bundle",
                is_graphql=is_gql,
            )
            routes_merged += 1

        # Register discovered GraphQL operations on observed GraphQL endpoint (or default /graphql)
        if gql_ops and (gql_paths or default_origin):
            gql_origin, gql_path = gql_paths[0] if gql_paths else (default_origin, "/graphql")
            for op in gql_ops:
                graph.register_discovered_endpoint(
                    origin=gql_origin,
                    method="POST",
                    path=gql_path,
                    source="js_bundle",
                    is_graphql=True,
                    graphql_op_name=str(op.get("operation_name") or ""),
                    graphql_op_type=str(op.get("operation_type") or "query"),
                )
                gql_merged += 1

        openapi_path = ""
        try:
            spec_path = graph.export_openapi()
            openapi_path = str(spec_path)
        except Exception:
            pass

        return {
            "routes_merged": routes_merged,
            "graphql_ops_merged": gql_merged,
            "openapi_path": openapi_path,
        }


def _dedup_dicts(items: list[dict[str, Any]], *, key_fn: Any) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    seen: set[Any] = set()
    for item in items:
        k = key_fn(item)
        if k not in seen:
            seen.add(k)
            out.append(item)
    return out


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="RedLoom JS Bundle & SourceMap Reverse Engineer (TASK-12)")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_an = sub.add_parser("analyze", help="Download and statically analyze JS bundles & sourcemaps")
    p_an.add_argument("target", help="Target SPA URL or origin")
    p_an.add_argument("--mission-id", default="cli-js-reverse")
    p_an.add_argument("--mission-dir", default="")
    p_an.add_argument("--account", default="anonymous")
    p_an.add_argument("--script-url", action="append", default=[], help="Additional JS bundle URL (repeatable)")
    p_an.add_argument("--max-bundles", type=int, default=DEFAULT_MAX_BUNDLES)
    p_an.add_argument("--max-bundle-bytes", type=int, default=DEFAULT_MAX_BUNDLE_BYTES)
    p_an.add_argument("--max-sourcemap-bytes", type=int, default=DEFAULT_MAX_SOURCEMAP_BYTES)
    p_an.add_argument("--rate-limit-ms", type=int, default=DEFAULT_RATE_LIMIT_MS)
    p_an.add_argument("--timeout-s", type=float, default=DEFAULT_TIMEOUT_S)
    p_an.add_argument("--no-probe-maps", action="store_true")
    p_an.add_argument("--no-probe-manifests", action="store_true")
    p_an.add_argument("--include-node-modules", action="store_true")
    p_an.add_argument("--no-api-graph", action="store_true")
    p_an.add_argument("--insecure", action="store_true")

    args = parser.parse_args(argv)
    if args.cmd == "analyze":
        target = args.target.strip()
        if not target.startswith(("http://", "https://")):
            target = "https://" + target
        parsed = urlparse(target)
        host = parsed.hostname or ""
        m_dir = Path(args.mission_dir) if args.mission_dir else Path(tempfile.mkdtemp(prefix="rl_js_reverse_"))
        allowlist = Allowlist(mission_id=args.mission_id, hosts=[host] if host else [], urls=[target])
        cfg = JsReverseConfig(
            max_bundles=args.max_bundles,
            max_bundle_bytes=args.max_bundle_bytes,
            max_sourcemap_bytes=args.max_sourcemap_bytes,
            rate_limit_ms=args.rate_limit_ms,
            timeout_s=args.timeout_s,
            probe_maps=not args.no_probe_maps,
            probe_manifests=not args.no_probe_manifests,
            skip_node_modules=not args.include_node_modules,
            merge_api_graph=not args.no_api_graph,
            verify_tls=not args.insecure,
        )
        engine = JsBundleReverseEngineer(
            mission_id=args.mission_id,
            mission_dir=m_dir,
            allowlist=allowlist,
            account_label=args.account,
            config=cfg,
        )
        report = engine.analyze(target_url=target, script_urls=args.script_url)
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0
    return 2


__all__ = [
    "DEFAULT_MAX_BUNDLES",
    "DEFAULT_MAX_BUNDLE_BYTES",
    "DEFAULT_MAX_SOURCEMAP_BYTES",
    "DEFAULT_MAX_TOTAL_BYTES",
    "JsBundleReverseEngineer",
    "JsReverseConfig",
    "decode_inline_sourcemap",
    "discover_chunks_from_js",
    "discover_scripts_from_html",
    "extract_api_routes",
    "extract_client_gates",
    "extract_dom_sinks",
    "extract_exposed_configs",
    "extract_sourcemap_url",
    "parse_manifest_json",
    "resolve_composed_api_routes",
    "unpack_sourcemap",
]

if __name__ == "__main__":
    raise SystemExit(main())
