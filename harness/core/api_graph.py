"""Directed API Graph & Object-ID Harvester (TASK-10).

Transforms raw captured HTTP/HTTPS/GraphQL traffic from ``mission.db``
(``captured_traffic``) into:
1. Normalized, parameterized API endpoint templates in ``api_endpoints`` with
   merged path/query parameters, JSON request/response schemas, GraphQL
   operation metadata, and authentication requirements.
2. Owner-tagged concrete resource identifiers (``user_id``, ``order_id``,
   ``account_id``, ``room_id``, ``org_id``, UUIDs, numeric IDs, etc.) in
   ``harvested_identifiers`` for downstream authorization testing.
3. A valid synthetic OpenAPI 3.0.3 stub (``<mission_dir>/captured_openapi.json``)
   that ``SchemathesisAdapter`` and secondary harnesses can consume immediately
   even when the target publishes no official Swagger/OpenAPI specification.
"""

from __future__ import annotations

import argparse
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from harness.core.memory import MissionStore
from harness.models import utc_now_iso

REDACTED_SENTINEL = "[REDACTED]"

# Dynamic path segment & identifier classification regexes
_UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.IGNORECASE,
)
_INT_ID_RE = re.compile(r"^\d{1,20}$")
_HEX_ID_RE = re.compile(r"^[0-9a-f]{16,64}$", re.IGNORECASE)
_ULID_RE = re.compile(r"^[0-9A-HJKMNP-TV-Z]{26}$")
_PREFIXED_ID_RE = re.compile(r"^([a-z]{2,8})_([A-Za-z0-9]{6,48})$")
_ISO_DATETIME_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?$"
)
_EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")
_JWT_RE = re.compile(r"^eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*$")
_CAMEL_TO_SNAKE_1 = re.compile(r"(.)([A-Z][a-z]+)")
_CAMEL_TO_SNAKE_2 = re.compile(r"([a-z0-9])([A-Z])")
_GQL_OP_RE = re.compile(
    r"\b(query|mutation|subscription)\s+([A-Za-z_][A-Za-z0-9_]*)",
    re.IGNORECASE,
)
_GQL_ANON_TYPE_RE = re.compile(r"^\s*(query|mutation|subscription)\b", re.IGNORECASE)
_TRUNCATED_KV_STR_RE = re.compile(r'"([A-Za-z_][A-Za-z0-9_]{0,48})"\s*:\s*"([^"\\]{1,128})"')
_TRUNCATED_KV_INT_RE = re.compile(r'"([A-Za-z_][A-Za-z0-9_]{0,48})"\s*:\s*(\d{1,20})(?=[,\}\]\s])')

# Auth header detection (keys remain visible even when values are redacted)
_BEARER_HEADERS = frozenset({"authorization", "x-auth-token", "x-access-token", "x-session-token"})
_COOKIE_HEADERS = frozenset({"cookie"})
_API_KEY_HEADERS = frozenset({"x-api-key", "api-key"})

# Sensitive keys that must NEVER be harvested as object identifiers
_SENSITIVE_KEYS = frozenset(
    {
        "password",
        "passwd",
        "pass",
        "secret",
        "client_secret",
        "token",
        "access_token",
        "refresh_token",
        "id_token",
        "jwt",
        "api_key",
        "session_id",
        "csrf_token",
        "xsrf_token",
        "cookie",
        "authorization",
        "signature",
        "hash",
        "salt",
        "private_key",
        "otp",
        "pin",
    }
)

# Keys that strongly indicate resource/object identifiers
_EXPLICIT_ID_KEYS = frozenset(
    {
        "id",
        "uuid",
        "guid",
        "uid",
        "oid",
        "user_id",
        "order_id",
        "account_id",
        "room_id",
        "org_id",
        "organization_id",
        "tenant_id",
        "owner_id",
        "member_id",
        "team_id",
        "project_id",
        "workspace_id",
        "customer_id",
        "client_id",
        "invoice_id",
        "payment_id",
        "subscription_id",
        "ticket_id",
        "document_id",
        "file_id",
        "vehicle_id",
        "product_id",
        "item_id",
        "post_id",
        "comment_id",
        "message_id",
        "report_id",
        "profile_id",
        "company_id",
        "cart_id",
        "booking_id",
        "reservation_id",
        "session_key",
    }
)

_ID_KEY_SUFFIXES = ("_id", "_uuid", "_guid", "_uid", "_oid", "_key", "_ref", "_number", "_no")

# Common irregular/domain singularizations for path segments -> semantic ID names
_SINGULAR_OVERRIDES: dict[str, str] = {
    "organizations": "org",
    "organisations": "org",
    "orgs": "org",
    "people": "person",
    "companies": "company",
    "categories": "category",
    "entries": "entry",
    "policies": "policy",
    "addresses": "address",
    "businesses": "business",
    "statuses": "status",
    "indices": "index",
    "children": "child",
    "media": "media",
    "data": "data",
}

_STATIC_ASSET_EXTENSIONS = frozenset(
    {
        ".js",
        ".mjs",
        ".cjs",
        ".css",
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
    }
)

_REST_HTTP_METHODS = frozenset({"get", "post", "put", "patch", "delete", "head", "options"})


@dataclass(frozen=True)
class ExtractedPathParam:
    """Concrete dynamic segment extracted while normalizing a URL path."""

    param_name: str
    semantic_name: str
    value: str
    id_type: str
    schema: dict[str, Any]


@dataclass(frozen=True)
class HarvestedIdentifier:
    """Concrete resource identifier observed in traffic."""

    account_label: str
    identifier_name: str
    identifier_value: str
    id_type: str
    source_endpoint: str
    location: str
    source_traffic_id: int | None = None


def to_snake_case(name: str) -> str:
    """Normalize camelCase / kebab-case / PascalCase identifiers to snake_case."""
    cleaned = (name or "").strip().replace("-", "_").replace(".", "_")
    s1 = _CAMEL_TO_SNAKE_1.sub(r"\1_\2", cleaned)
    s2 = _CAMEL_TO_SNAKE_2.sub(r"\1_\2", s1)
    return re.sub(r"_+", "_", s2).strip("_").lower()


def _singularize_segment(segment: str) -> str:
    raw = to_snake_case(segment)
    if not raw:
        return ""
    if raw in _SINGULAR_OVERRIDES:
        return _SINGULAR_OVERRIDES[raw]
    if len(raw) > 4 and raw.endswith("ies"):
        return raw[:-3] + "y"
    if len(raw) > 4 and raw.endswith(("ses", "xes", "ches", "shes", "zes")):
        return raw[:-2]
    if len(raw) > 2 and raw.endswith("s") and not raw.endswith("ss"):
        return raw[:-1]
    return raw


def classify_identifier_value(raw_value: Any) -> str | None:
    """Classify a concrete scalar value into an identifier type, or None if ineligible."""
    if raw_value is None or isinstance(raw_value, bool):
        return None
    if isinstance(raw_value, float):
        return None
    if isinstance(raw_value, int):
        if raw_value < 0:
            return None
        return "int_id"
    if not isinstance(raw_value, str):
        return None

    val = raw_value.strip()
    if not val or len(val) > 128 or val == REDACTED_SENTINEL:
        return None
    if val.lower().startswith(("http://", "https://", "bearer ", "basic ")):
        return None
    if _JWT_RE.match(val):
        return None
    if _UUID_RE.match(val):
        return "uuid"
    if _INT_ID_RE.match(val):
        return "int_id"
    if _ULID_RE.match(val) and any(c.isdigit() for c in val) and any(c.isalpha() for c in val):
        return "ulid"
    if _HEX_ID_RE.match(val):
        return "hex_id"
    m = _PREFIXED_ID_RE.match(val)
    if m and any(c.isdigit() for c in m.group(2)):
        return "prefixed_id"
    return "string_id"


def _is_dynamic_path_segment(seg: str) -> tuple[str, str, dict[str, Any]] | None:
    """Return ``(placeholder_base, id_type, openapi_schema)`` if ``seg`` is dynamic."""
    if not seg:
        return None
    if _UUID_RE.match(seg):
        return ("uuid", "uuid", {"type": "string", "format": "uuid"})
    if _INT_ID_RE.match(seg):
        return ("int_id", "int_id", {"type": "integer"})
    if _ULID_RE.match(seg) and any(c.isdigit() for c in seg) and any(c.isalpha() for c in seg):
        return ("ulid", "ulid", {"type": "string"})
    if _HEX_ID_RE.match(seg):
        return ("hex_id", "hex_id", {"type": "string"})
    m = _PREFIXED_ID_RE.match(seg)
    if m and any(c.isdigit() for c in m.group(2)):
        return ("prefixed_id", "prefixed_id", {"type": "string"})
    return None


def normalize_path_with_params(path: str) -> tuple[str, list[ExtractedPathParam]]:
    """Normalize dynamic path segments into OpenAPI-safe templates and extract concrete params.

    Examples:
    - ``/api/v2/orders/48291`` -> ``("/api/v2/orders/{int_id}", [ExtractedPathParam(...)])``
    - ``/users/550e8400-e29b-41d4-a716-446655440000`` -> ``("/users/{uuid}", [...])``
    - ``/orgs/10/orders/48291`` -> ``("/orgs/{int_id}/orders/{int_id_2}", [...])``
    """
    raw = (path or "/").split("?", 1)[0].split("#", 1)[0].strip() or "/"
    if not raw.startswith("/"):
        raw = "/" + raw
    parts = raw.split("/")
    out_parts: list[str] = []
    extracted: list[ExtractedPathParam] = []
    placeholder_counts: dict[str, int] = {}
    last_static = ""

    for seg in parts:
        if not seg:
            out_parts.append("")
            continue
        dyn = _is_dynamic_path_segment(seg)
        if dyn is not None:
            base_name, id_type, schema = dyn
            count = placeholder_counts.get(base_name, 0) + 1
            placeholder_counts[base_name] = count
            param_name = base_name if count == 1 else f"{base_name}_{count}"
            out_parts.append(f"{{{param_name}}}")

            singular = _singularize_segment(last_static)
            if singular and not re.fullmatch(r"v\d+", singular) and singular not in {"api", "rest", "public", "internal"}:
                semantic_name = singular if singular.endswith("_id") else f"{singular}_id"
            else:
                semantic_name = base_name

            extracted.append(
                ExtractedPathParam(
                    param_name=param_name,
                    semantic_name=semantic_name,
                    value=seg,
                    id_type=id_type,
                    schema=dict(schema),
                )
            )
        else:
            out_parts.append(seg)
            last_static = seg

    template = "/".join(out_parts)
    if not template.startswith("/"):
        template = "/" + template
    if len(template) > 1 and template.endswith("/"):
        template = template.rstrip("/")
    return template, extracted


def normalize_path_template(path: str) -> str:
    """Return only the normalized path template for a URL path."""
    template, _ = normalize_path_with_params(path)
    return template


def _infer_scalar_string_schema(raw: str) -> dict[str, Any]:
    val = raw.strip()
    if _UUID_RE.match(val):
        return {"type": "string", "format": "uuid"}
    if _ISO_DATETIME_RE.match(val):
        return {"type": "string", "format": "date-time"}
    if _EMAIL_RE.match(val):
        return {"type": "string", "format": "email"}
    return {"type": "string"}


def _infer_query_value_schema(values: list[str]) -> dict[str, Any]:
    if not values:
        return {"type": "string"}
    schemas: list[dict[str, Any]] = []
    for raw in values:
        v = (raw or "").strip()
        low = v.lower()
        if low in {"true", "false"}:
            schemas.append({"type": "boolean"})
        elif re.fullmatch(r"-?\d{1,18}", v):
            schemas.append({"type": "integer"})
        elif re.fullmatch(r"-?\d+\.\d+", v):
            schemas.append({"type": "number"})
        else:
            schemas.append(_infer_scalar_string_schema(v))
    merged = schemas[0]
    for s in schemas[1:]:
        merged = merge_json_schemas(merged, s)
    if len(values) > 1:
        return {"type": "array", "items": merged}
    return merged


def infer_json_schema(value: Any, *, max_depth: int = 8) -> dict[str, Any]:
    """Infer an OpenAPI 3.0.3-compatible JSON Schema from a concrete JSON value."""
    if max_depth <= 0:
        return {}
    if value is None:
        return {"nullable": True}
    if isinstance(value, bool):
        return {"type": "boolean"}
    if isinstance(value, int):
        return {"type": "integer"}
    if isinstance(value, float):
        return {"type": "number"}
    if isinstance(value, str):
        return _infer_scalar_string_schema(value)
    if isinstance(value, list):
        item_schema: dict[str, Any] = {}
        for item in value[:25]:
            item_schema = merge_json_schemas(item_schema, infer_json_schema(item, max_depth=max_depth - 1))
        return {"type": "array", "items": item_schema}
    if isinstance(value, dict):
        props: dict[str, Any] = {}
        for k, v in list(value.items())[:100]:
            props[str(k)] = infer_json_schema(v, max_depth=max_depth - 1)
        return {"type": "object", "properties": props}
    return {"type": "string"}


def merge_json_schemas(schema_a: dict[str, Any] | None, schema_b: dict[str, Any] | None) -> dict[str, Any]:
    """Merge two OpenAPI 3.0.3-compatible JSON Schemas cleanly."""
    a = dict(schema_a or {})
    b = dict(schema_b or {})
    if not a:
        return b
    if not b:
        return a

    nullable = bool(a.get("nullable") or b.get("nullable"))
    type_a = a.get("type")
    type_b = b.get("type")

    # One side is pure {"nullable": True}
    if not type_a and "oneOf" not in a:
        out = dict(b)
        if nullable:
            out["nullable"] = True
        return out
    if not type_b and "oneOf" not in b:
        out = dict(a)
        if nullable:
            out["nullable"] = True
        return out

    # Both objects -> recursively merge properties
    if type_a == "object" and type_b == "object":
        props_a = dict(a.get("properties") or {})
        props_b = dict(b.get("properties") or {})
        merged_props: dict[str, Any] = {}
        for key in sorted(set(props_a) | set(props_b)):
            if key in props_a and key in props_b:
                merged_props[key] = merge_json_schemas(props_a[key], props_b[key])
            elif key in props_a:
                merged_props[key] = props_a[key]
            else:
                merged_props[key] = props_b[key]
        out = {"type": "object", "properties": merged_props}
        if nullable:
            out["nullable"] = True
        return out

    # Both arrays -> recursively merge item schemas
    if type_a == "array" and type_b == "array":
        out = {
            "type": "array",
            "items": merge_json_schemas(a.get("items") or {}, b.get("items") or {}),
        }
        if nullable:
            out["nullable"] = True
        return out

    # Same scalar type
    if type_a and type_a == type_b:
        out = {"type": type_a}
        fmt_a = a.get("format")
        fmt_b = b.get("format")
        if fmt_a and fmt_a == fmt_b:
            out["format"] = fmt_a
        if nullable:
            out["nullable"] = True
        return out

    # Numeric widening: integer + number -> number
    if {type_a, type_b} == {"integer", "number"}:
        out = {"type": "number"}
        if nullable:
            out["nullable"] = True
        return out

    # Incompatible types -> deduplicated oneOf
    variants: list[dict[str, Any]] = []
    for side in (a, b):
        if "oneOf" in side and isinstance(side["oneOf"], list):
            for v in side["oneOf"]:
                if isinstance(v, dict):
                    variants.append({k: val for k, val in v.items() if k != "nullable"})
        else:
            variants.append({k: val for k, val in side.items() if k != "nullable"})

    deduped: list[dict[str, Any]] = []
    seen_sigs: set[str] = set()
    for v in variants:
        sig = json.dumps(v, sort_keys=True)
        if sig not in seen_sigs:
            seen_sigs.add(sig)
            deduped.append(v)

    if len(deduped) == 1:
        out = dict(deduped[0])
    else:
        out = {"oneOf": deduped}
    if nullable:
        out["nullable"] = True
    return out


def _detect_auth_from_headers(headers: dict[str, Any]) -> list[str]:
    schemes: set[str] = set()
    for key in (headers or {}).keys():
        low = str(key).strip().lower()
        if low in _BEARER_HEADERS:
            schemes.add("bearer")
        elif low in _COOKIE_HEADERS:
            schemes.add("cookie")
        elif low in _API_KEY_HEADERS:
            schemes.add("api_key")
    return sorted(schemes)


def _merge_auth_requirement(
    existing: str,
    *,
    has_auth: bool,
    response_status: int,
) -> str:
    """Compute endpoint auth requirement (`authenticated`, `anonymous`, or `unknown`)."""
    cur = (existing or "unknown").lower()
    if not has_auth:
        if response_status in (401, 403):
            return "authenticated"
        if 200 <= response_status < 400:
            return "anonymous"
        return cur if cur != "unknown" else "anonymous"
    # Request carried auth credentials/label
    if cur == "anonymous":
        return "anonymous"
    return "authenticated"


def _parse_json_safe(text: str) -> Any:
    raw = (text or "").strip()
    if not raw or raw[0] not in "{[":
        return None
    try:
        return json.loads(raw)
    except (ValueError, TypeError):
        return None


def _parse_request_payload(
    body: str,
    headers: dict[str, Any],
) -> tuple[Any, str]:
    """Parse JSON or form-urlencoded request body into a Python structure + content_type."""
    ctype = ""
    for k, v in (headers or {}).items():
        if str(k).lower() == "content-type":
            ctype = str(v).split(";", 1)[0].strip().lower()
            break

    raw = (body or "").strip()
    if not raw:
        return None, ctype

    parsed_json = _parse_json_safe(raw)
    if parsed_json is not None:
        return parsed_json, ctype or "application/json"

    if "application/x-www-form-urlencoded" in ctype or ("=" in raw and "&" in raw and "\n" not in raw):
        form = parse_qs(raw, keep_blank_values=True)
        if form:
            collapsed = {k: (vals[0] if len(vals) == 1 else vals) for k, vals in form.items()}
            return collapsed, ctype or "application/x-www-form-urlencoded"

    return None, ctype


def _extract_graphql_details(
    *,
    url: str,
    body_obj: Any,
    existing_is_graphql: bool,
    existing_op_name: str,
) -> tuple[bool, str, str, dict[str, Any]]:
    """Extract ``(is_graphql, op_name, op_type, variables_schema)`` from a traffic row."""
    path_low = (urlparse(url).path or "").lower()
    is_gql = bool(existing_is_graphql) or "/graphql" in path_low or path_low.endswith("/gql")
    op_name = (existing_op_name or "").strip()
    op_type = ""
    variables_schema: dict[str, Any] = {}

    candidate: dict[str, Any] | None = None
    if isinstance(body_obj, dict):
        if "query" in body_obj or "operationName" in body_obj:
            is_gql = True
            candidate = body_obj
    elif isinstance(body_obj, list) and body_obj and isinstance(body_obj[0], dict):
        if "query" in body_obj[0] or "operationName" in body_obj[0]:
            is_gql = True
            candidate = body_obj[0]

    if candidate is not None:
        if not op_name and isinstance(candidate.get("operationName"), str):
            op_name = candidate["operationName"].strip()
        query_str = candidate.get("query")
        if isinstance(query_str, str) and query_str.strip():
            m = _GQL_OP_RE.search(query_str)
            if m:
                op_type = m.group(1).lower()
                if not op_name:
                    op_name = m.group(2)
            else:
                m2 = _GQL_ANON_TYPE_RE.search(query_str)
                if m2:
                    op_type = m2.group(1).lower()
                elif query_str.lstrip().startswith("{"):
                    op_type = "query"
        variables = candidate.get("variables")
        if isinstance(variables, dict) and variables:
            variables_schema = infer_json_schema(variables)

    return is_gql, op_name, op_type, variables_schema


def _is_identifier_key(norm_key: str) -> bool:
    if not norm_key or norm_key in _SENSITIVE_KEYS:
        return False
    if norm_key in _EXPLICIT_ID_KEYS:
        return True
    return norm_key.endswith(_ID_KEY_SUFFIXES)


def _qualify_id_name(raw_key: str, *, parent_key: str = "", path_hint: str = "") -> str:
    norm = to_snake_case(raw_key)
    if norm != "id":
        return norm
    parent = _singularize_segment(parent_key)
    if parent and parent not in {"data", "result", "results", "item", "items", "node", "nodes", "edge", "edges", "payload", "response", "body", "variables"}:
        return parent if parent.endswith("_id") else f"{parent}_id"
    if path_hint:
        return path_hint if path_hint.endswith("_id") else f"{path_hint}_id"
    return "id"


def _infer_resource_hint_from_template(path_template: str) -> str:
    """Infer a singular resource hint (e.g. 'order') from ``/api/v2/orders/{int_id}``."""
    parts = [p for p in (path_template or "/").split("/") if p and not p.startswith("{")]
    for seg in reversed(parts):
        low = seg.lower()
        if re.fullmatch(r"v\d+", low) or low in {"api", "rest", "graphql", "gql", "public", "internal", "admin", "me", "current", "list", "search"}:
            continue
        return _singularize_segment(low)
    return ""


def _walk_json_for_identifiers(
    obj: Any,
    *,
    account_label: str,
    source_endpoint: str,
    location: str,
    source_traffic_id: int | None,
    path_hint: str,
    out: list[HarvestedIdentifier],
    parent_key: str = "",
    depth: int = 0,
) -> None:
    if depth > 8 or len(out) >= 200:
        return
    if isinstance(obj, list):
        for item in obj[:50]:
            _walk_json_for_identifiers(
                item,
                account_label=account_label,
                source_endpoint=source_endpoint,
                location=location,
                source_traffic_id=source_traffic_id,
                path_hint=path_hint,
                out=out,
                parent_key=parent_key,
                depth=depth + 1,
            )
        return
    if not isinstance(obj, dict):
        return

    for k, v in list(obj.items())[:100]:
        key_str = str(k)
        norm_key = to_snake_case(key_str)
        if norm_key in _SENSITIVE_KEYS:
            continue
        if isinstance(v, (dict, list)):
            _walk_json_for_identifiers(
                v,
                account_label=account_label,
                source_endpoint=source_endpoint,
                location=location,
                source_traffic_id=source_traffic_id,
                path_hint=path_hint,
                out=out,
                parent_key=norm_key,
                depth=depth + 1,
            )
            continue

        id_type = classify_identifier_value(v)
        if id_type is None:
            continue

        key_is_id = _is_identifier_key(norm_key)
        value_is_strong_id = id_type in {"uuid", "ulid", "hex_id", "prefixed_id"}
        if not key_is_id and not value_is_strong_id:
            continue

        semantic_name = _qualify_id_name(key_str, parent_key=parent_key, path_hint=path_hint)
        out.append(
            HarvestedIdentifier(
                account_label=account_label,
                identifier_name=semantic_name,
                identifier_value=str(v).strip(),
                id_type=id_type,
                source_endpoint=source_endpoint,
                location=location,
                source_traffic_id=source_traffic_id,
            )
        )


def _harvest_from_truncated_json(
    text: str,
    *,
    account_label: str,
    source_endpoint: str,
    location: str,
    source_traffic_id: int | None,
    path_hint: str,
    out: list[HarvestedIdentifier],
) -> None:
    """Best-effort fallback when ``response_body_excerpt`` was truncated mid-JSON."""
    for match in _TRUNCATED_KV_STR_RE.finditer(text):
        key_str, val_str = match.group(1), match.group(2)
        norm_key = to_snake_case(key_str)
        if norm_key in _SENSITIVE_KEYS:
            continue
        id_type = classify_identifier_value(val_str)
        if id_type is None:
            continue
        if _is_identifier_key(norm_key) or id_type in {"uuid", "ulid", "hex_id", "prefixed_id"}:
            out.append(
                HarvestedIdentifier(
                    account_label=account_label,
                    identifier_name=_qualify_id_name(key_str, path_hint=path_hint),
                    identifier_value=val_str.strip(),
                    id_type=id_type,
                    source_endpoint=source_endpoint,
                    location=location,
                    source_traffic_id=source_traffic_id,
                )
            )
    for match in _TRUNCATED_KV_INT_RE.finditer(text):
        key_str, val_str = match.group(1), match.group(2)
        norm_key = to_snake_case(key_str)
        if norm_key in _SENSITIVE_KEYS or not _is_identifier_key(norm_key):
            continue
        out.append(
            HarvestedIdentifier(
                account_label=account_label,
                identifier_name=_qualify_id_name(key_str, path_hint=path_hint),
                identifier_value=val_str,
                id_type="int_id",
                source_endpoint=source_endpoint,
                location=location,
                source_traffic_id=source_traffic_id,
            )
        )


def harvest_identifiers_from_record(
    *,
    account_label: str,
    source_endpoint: str,
    path_template: str,
    path_params: list[ExtractedPathParam],
    query_dict: dict[str, list[str]],
    request_obj: Any,
    is_graphql: bool,
    response_obj: Any,
    response_body_raw: str,
    source_traffic_id: int | None = None,
) -> list[HarvestedIdentifier]:
    """Extract all owner-tagged resource identifiers from a single HTTP/GraphQL exchange."""
    out: list[HarvestedIdentifier] = []
    acct = (account_label or "anonymous").strip() or "anonymous"
    path_hint = _infer_resource_hint_from_template(path_template)

    # 1. Path parameters
    for p in path_params:
        out.append(
            HarvestedIdentifier(
                account_label=acct,
                identifier_name=p.semantic_name,
                identifier_value=p.value,
                id_type=p.id_type,
                source_endpoint=source_endpoint,
                location="path",
                source_traffic_id=source_traffic_id,
            )
        )

    # 2. Query parameters
    for qk, qvals in (query_dict or {}).items():
        norm_qk = to_snake_case(qk)
        if norm_qk in _SENSITIVE_KEYS:
            continue
        for val in qvals:
            id_type = classify_identifier_value(val)
            if id_type is None:
                continue
            if _is_identifier_key(norm_qk) or id_type in {"uuid", "ulid", "hex_id", "prefixed_id"}:
                out.append(
                    HarvestedIdentifier(
                        account_label=acct,
                        identifier_name=_qualify_id_name(qk, path_hint=path_hint),
                        identifier_value=str(val).strip(),
                        id_type=id_type,
                        source_endpoint=source_endpoint,
                        location="query",
                        source_traffic_id=source_traffic_id,
                    )
                )

    # 3. Request JSON body / GraphQL variables
    if request_obj is not None:
        if is_graphql and isinstance(request_obj, dict) and isinstance(request_obj.get("variables"), dict):
            _walk_json_for_identifiers(
                request_obj["variables"],
                account_label=acct,
                source_endpoint=source_endpoint,
                location="graphql_variables",
                source_traffic_id=source_traffic_id,
                path_hint=path_hint,
                out=out,
            )
        else:
            _walk_json_for_identifiers(
                request_obj,
                account_label=acct,
                source_endpoint=source_endpoint,
                location="request_body",
                source_traffic_id=source_traffic_id,
                path_hint=path_hint,
                out=out,
            )

    # 4. Response JSON body (or truncated JSON fallback)
    if response_obj is not None:
        _walk_json_for_identifiers(
            response_obj,
            account_label=acct,
            source_endpoint=source_endpoint,
            location="response_body",
            source_traffic_id=source_traffic_id,
            path_hint=path_hint,
            out=out,
        )
    elif response_body_raw and response_body_raw.lstrip().startswith(("{", "[")):
        _harvest_from_truncated_json(
            response_body_raw,
            account_label=acct,
            source_endpoint=source_endpoint,
            location="response_body",
            source_traffic_id=source_traffic_id,
            path_hint=path_hint,
            out=out,
        )

    # Deduplicate within this single traffic record
    deduped: list[HarvestedIdentifier] = []
    seen: set[tuple[str, str, str, str, str]] = set()
    for item in out:
        key = (item.account_label, item.identifier_name, item.identifier_value, item.source_endpoint, item.location)
        if key not in seen:
            seen.add(key)
            deduped.append(item)
    return deduped


def _is_static_asset_path(path_template: str) -> bool:
    low = (path_template or "/").lower()
    for ext in _STATIC_ASSET_EXTENSIONS:
        if low.endswith(ext):
            return True
    return False


class DirectedApiGraph:
    """Builds, queries, and exports a mission's Directed API Graph from captured traffic."""

    def __init__(self, store: MissionStore, mission_id: str) -> None:
        self.store = store
        self.mission_id = mission_id

    def ingest_traffic_row(self, row: dict[str, Any]) -> dict[str, Any]:
        """Ingest a single ``captured_traffic`` row into ``api_endpoints`` & ``harvested_identifiers``."""
        url = str(row.get("url") or "").strip()
        if not url:
            return {"skipped": True, "reason": "empty_url"}

        parsed = urlparse(url)
        scheme = (parsed.scheme or "http").lower()
        origin = f"{scheme}://{parsed.netloc}" if parsed.netloc else ""
        method = str(row.get("method") or "GET").upper()
        account_label = str(row.get("account_label") or "anonymous").strip() or "anonymous"
        response_status = int(row.get("response_status") or 0)
        timestamp = str(row.get("timestamp") or utc_now_iso())
        traffic_id = int(row["id"]) if row.get("id") is not None else None

        req_headers = row.get("request_headers")
        if not isinstance(req_headers, dict):
            req_headers = _parse_json_safe(str(row.get("request_headers_json") or "{}")) or {}
        resp_headers = row.get("response_headers")
        if not isinstance(resp_headers, dict):
            resp_headers = _parse_json_safe(str(row.get("response_headers_json") or "{}")) or {}

        # 1. Path normalization & path param extraction
        path_template, extracted_path_params = normalize_path_with_params(parsed.path or "/")

        # 2. Query parameter schemas
        query_dict = parse_qs(parsed.query, keep_blank_values=True)
        query_params_schema: dict[str, Any] = {
            k: _infer_query_value_schema(vals) for k, vals in query_dict.items()
        }

        # 3. Request & Response payload parsing + schema inference
        request_body_raw = str(row.get("request_body") or "")
        request_obj, req_ctype = _parse_request_payload(request_body_raw, req_headers)
        request_schema = infer_json_schema(request_obj) if request_obj is not None else {}

        response_body_raw = str(row.get("response_body_excerpt") or "")
        response_obj = _parse_json_safe(response_body_raw)
        response_schema = infer_json_schema(response_obj) if response_obj is not None else {}

        resp_ctype = str(row.get("content_type") or "").split(";", 1)[0].strip().lower()
        if not resp_ctype:
            for k, v in resp_headers.items():
                if str(k).lower() == "content-type":
                    resp_ctype = str(v).split(";", 1)[0].strip().lower()
                    break

        content_types = [ct for ct in (req_ctype, resp_ctype) if ct]

        # 4. GraphQL extraction
        is_graphql, gql_op_name, gql_op_type, gql_vars_schema = _extract_graphql_details(
            url=url,
            body_obj=request_obj,
            existing_is_graphql=bool(row.get("is_graphql")),
            existing_op_name=str(row.get("graphql_op_name") or ""),
        )

        # 5. Auth requirements
        detected_schemes = _detect_auth_from_headers(req_headers)
        has_auth = (account_label != "anonymous") or bool(detected_schemes)

        # 6. Merge with existing api_endpoints row if present
        existing = self.store.get_api_endpoint(
            self.mission_id,
            origin=origin,
            method=method,
            path_template=path_template,
            graphql_op_name=gql_op_name,
        )

        merged_path_params: dict[str, Any] = dict((existing or {}).get("path_params") or {})
        for p in extracted_path_params:
            if p.param_name in merged_path_params:
                merged_path_params[p.param_name] = merge_json_schemas(merged_path_params[p.param_name], p.schema)
            else:
                merged_path_params[p.param_name] = dict(p.schema)

        merged_query_params: dict[str, Any] = dict((existing or {}).get("query_params") or {})
        for qk, qschema in query_params_schema.items():
            merged_query_params[qk] = merge_json_schemas(merged_query_params.get(qk), qschema)

        merged_req_schema = merge_json_schemas((existing or {}).get("request_schema"), request_schema)
        merged_resp_schema = merge_json_schemas((existing or {}).get("response_schema"), response_schema)
        merged_gql_vars = merge_json_schemas((existing or {}).get("graphql_variables_schema"), gql_vars_schema)

        merged_auth_req = _merge_auth_requirement(
            str((existing or {}).get("auth_requirement") or "unknown"),
            has_auth=has_auth,
            response_status=response_status,
        )
        merged_schemes = sorted(set((existing or {}).get("auth_schemes") or []) | set(detected_schemes))
        merged_accounts = sorted(set((existing or {}).get("observed_accounts") or []) | {account_label})
        merged_statuses = sorted(
            set((existing or {}).get("response_statuses") or [])
            | ({response_status} if response_status > 0 else set())
        )
        merged_ctypes = sorted(set((existing or {}).get("content_types") or []) | set(content_types))
        merged_sample_ids = list((existing or {}).get("sample_traffic_ids") or [])
        if traffic_id is not None and traffic_id not in merged_sample_ids:
            merged_sample_ids.append(traffic_id)
        hit_count = int((existing or {}).get("hit_count") or 0) + 1

        endpoint_id = self.store.upsert_api_endpoint(
            self.mission_id,
            origin=origin,
            method=method,
            path_template=path_template,
            graphql_op_name=gql_op_name,
            graphql_op_type=gql_op_type or str((existing or {}).get("graphql_op_type") or ""),
            is_graphql=is_graphql or bool((existing or {}).get("is_graphql")),
            auth_requirement=merged_auth_req,
            auth_schemes=merged_schemes,
            observed_accounts=merged_accounts,
            path_params=merged_path_params,
            query_params=merged_query_params,
            request_schema=merged_req_schema,
            response_schema=merged_resp_schema,
            response_statuses=merged_statuses,
            content_types=merged_ctypes,
            graphql_variables_schema=merged_gql_vars,
            source="proxy_capture",
            hit_count=hit_count,
            sample_traffic_ids=merged_sample_ids,
            first_seen_at=str((existing or {}).get("first_seen_at") or timestamp),
            last_seen_at=timestamp,
        )

        # 7. Harvest concrete identifiers tagged with owning account_label
        source_endpoint = f"{method} {path_template}" + (f"#{gql_op_name}" if gql_op_name else "")
        harvested = harvest_identifiers_from_record(
            account_label=account_label,
            source_endpoint=source_endpoint,
            path_template=path_template,
            path_params=extracted_path_params,
            query_dict=query_dict,
            request_obj=request_obj,
            is_graphql=is_graphql,
            response_obj=response_obj,
            response_body_raw=response_body_raw,
            source_traffic_id=traffic_id,
        )
        for ident in harvested:
            self.store.upsert_harvested_identifier(
                self.mission_id,
                account_label=ident.account_label,
                identifier_name=ident.identifier_name,
                identifier_value=ident.identifier_value,
                id_type=ident.id_type,
                source_endpoint=ident.source_endpoint,
                location=ident.location,
                source_traffic_id=ident.source_traffic_id,
                observed_at=timestamp,
            )

        return {
            "skipped": False,
            "endpoint_id": endpoint_id,
            "endpoint": source_endpoint,
            "harvested_count": len(harvested),
        }

    def ingest_from_store(
        self,
        *,
        limit: int = 5000,
        account_label: str | None = None,
        rebuild: bool = False,
    ) -> dict[str, Any]:
        """Build or update the mission's API graph from ``captured_traffic`` rows."""
        if rebuild:
            self.store.delete_api_endpoints(self.mission_id)
            self.store.delete_harvested_identifiers(self.mission_id)

        rows = self.store.list_captured_traffic(
            self.mission_id,
            account_label=account_label,
            limit=limit,
            offset=0,
        )
        processed = 0
        harvested_events = 0
        for row in rows:
            res = self.ingest_traffic_row(row)
            if not res.get("skipped"):
                processed += 1
                harvested_events += int(res.get("harvested_count") or 0)

        return {
            "mission_id": self.mission_id,
            "traffic_rows_processed": processed,
            "endpoints_total": self.store.count_api_endpoints(self.mission_id),
            "identifiers_total": self.store.count_harvested_identifiers(self.mission_id),
            "identifier_observations": harvested_events,
        }

    def register_discovered_endpoint(
        self,
        *,
        origin: str,
        method: str,
        path: str,
        source: str = "js_bundle",
        auth_requirement: str = "unknown",
        graphql_op_name: str = "",
        graphql_op_type: str = "",
        is_graphql: bool = False,
        query_params: dict[str, Any] | None = None,
        request_schema: dict[str, Any] | None = None,
    ) -> int:
        """Merge a statically discovered route (e.g. from JS bundles in TASK-12) into the graph."""
        path_template, extracted_params = normalize_path_with_params(path)
        existing = self.store.get_api_endpoint(
            self.mission_id,
            origin=origin,
            method=method.upper(),
            path_template=path_template,
            graphql_op_name=graphql_op_name,
        )
        merged_path_params = dict((existing or {}).get("path_params") or {})
        for p in extracted_params:
            merged_path_params.setdefault(p.param_name, dict(p.schema))
        # Ensure any pre-templated `{param}` segments (e.g. from JS bundles) have OpenAPI schemas
        for placeholder in re.findall(r"\{([A-Za-z_][A-Za-z0-9_]*)\}", path_template):
            merged_path_params.setdefault(placeholder, {"type": "string"})
        merged_query = dict((existing or {}).get("query_params") or {})
        for k, v in (query_params or {}).items():
            merged_query[k] = merge_json_schemas(merged_query.get(k), v)

        # Preserve live proxy_capture provenance if already observed in real traffic
        effective_source = (
            str(existing["source"])
            if (existing and existing.get("source") == "proxy_capture")
            else source
        )

        return self.store.upsert_api_endpoint(
            self.mission_id,
            origin=origin,
            method=method.upper(),
            path_template=path_template,
            graphql_op_name=graphql_op_name,
            graphql_op_type=graphql_op_type or str((existing or {}).get("graphql_op_type") or ""),
            is_graphql=is_graphql or bool((existing or {}).get("is_graphql")),
            auth_requirement=(existing or {}).get("auth_requirement") or auth_requirement,
            auth_schemes=(existing or {}).get("auth_schemes") or [],
            observed_accounts=(existing or {}).get("observed_accounts") or [],
            path_params=merged_path_params,
            query_params=merged_query,
            request_schema=merge_json_schemas((existing or {}).get("request_schema"), request_schema),
            response_schema=(existing or {}).get("response_schema") or {},
            response_statuses=(existing or {}).get("response_statuses") or [],
            content_types=(existing or {}).get("content_types") or [],
            graphql_variables_schema=(existing or {}).get("graphql_variables_schema") or {},
            source=effective_source,
            hit_count=int((existing or {}).get("hit_count") or 1),
            sample_traffic_ids=(existing or {}).get("sample_traffic_ids") or [],
        )

    def list_endpoints(
        self,
        *,
        method: str | None = None,
        auth_requirement: str | None = None,
        is_graphql: bool | None = None,
        source: str | None = None,
        origin: str | None = None,
        limit: int = 1000,
    ) -> list[dict[str, Any]]:
        return self.store.list_api_endpoints(
            self.mission_id,
            method=method,
            auth_requirement=auth_requirement,
            is_graphql=is_graphql,
            source=source,
            origin=origin,
            limit=limit,
        )

    def list_identifiers(
        self,
        *,
        account_label: str | None = None,
        identifier_name: str | None = None,
        id_type: str | None = None,
        source_endpoint: str | None = None,
        location: str | None = None,
        limit: int = 2000,
    ) -> list[dict[str, Any]]:
        return self.store.list_harvested_identifiers(
            self.mission_id,
            account_label=account_label,
            identifier_name=identifier_name,
            id_type=id_type,
            source_endpoint=source_endpoint,
            location=location,
            limit=limit,
        )

    def get_object_ids_by_account(self) -> dict[str, list[dict[str, Any]]]:
        """Group harvested object IDs by owning ``account_label`` for authorization testing."""
        grouped: dict[str, list[dict[str, Any]]] = {}
        for rec in self.list_identifiers():
            acct = str(rec.get("account_label") or "anonymous")
            grouped.setdefault(acct, []).append(rec)
        return grouped

    def get_graph_summary(self) -> dict[str, Any]:
        endpoints = self.list_endpoints()
        identifiers = self.list_identifiers()
        auth_counts: dict[str, int] = {}
        graphql_ops: list[str] = []
        origins: set[str] = set()
        for ep in endpoints:
            req = str(ep.get("auth_requirement") or "unknown")
            auth_counts[req] = auth_counts.get(req, 0) + 1
            if ep.get("origin"):
                origins.add(str(ep["origin"]))
            if ep.get("is_graphql") and ep.get("graphql_op_name"):
                graphql_ops.append(str(ep["graphql_op_name"]))
        accounts = sorted({str(i.get("account_label") or "anonymous") for i in identifiers})
        return {
            "mission_id": self.mission_id,
            "origins": sorted(origins),
            "endpoints_total": len(endpoints),
            "auth_breakdown": auth_counts,
            "graphql_operations": sorted(set(graphql_ops)),
            "identifiers_total": len(identifiers),
            "identifier_accounts": accounts,
        }

    def build_openapi_spec(
        self,
        *,
        title: str | None = None,
        base_url: str | None = None,
        include_static: bool = False,
    ) -> dict[str, Any]:
        """Synthesize a valid OpenAPI 3.0.3 document from the mission's API graph."""
        endpoints = self.list_endpoints()
        origins: list[str] = []
        if base_url and base_url.strip():
            origins.append(base_url.strip().rstrip("/"))
        for ep in endpoints:
            orig = str(ep.get("origin") or "").strip().rstrip("/")
            if orig and orig not in origins:
                origins.append(orig)
        if not origins:
            origins = ["http://127.0.0.1"]

        used_security_schemes: set[str] = set()
        paths: dict[str, dict[str, Any]] = {}

        # Group by (path_template, method_lower) so multiple GraphQL ops on POST /graphql merge cleanly
        grouped: dict[tuple[str, str], list[dict[str, Any]]] = {}
        for ep in endpoints:
            path_template = str(ep.get("path_template") or "/")
            if not include_static and _is_static_asset_path(path_template):
                continue
            method_low = str(ep.get("method") or "GET").lower()
            if method_low not in _REST_HTTP_METHODS:
                continue
            grouped.setdefault((path_template, method_low), []).append(ep)

        for (path_template, method_low), group in sorted(grouped.items()):
            operation = self._build_openapi_operation(
                path_template=path_template,
                method_low=method_low,
                endpoints=group,
                used_security_schemes=used_security_schemes,
            )
            paths.setdefault(path_template, {})[method_low] = operation

        security_schemes: dict[str, Any] = {}
        if "bearerAuth" in used_security_schemes:
            security_schemes["bearerAuth"] = {
                "type": "http",
                "scheme": "bearer",
                "bearerFormat": "JWT",
            }
        if "cookieAuth" in used_security_schemes:
            security_schemes["cookieAuth"] = {
                "type": "apiKey",
                "in": "cookie",
                "name": "session",
            }
        if "apiKeyAuth" in used_security_schemes:
            security_schemes["apiKeyAuth"] = {
                "type": "apiKey",
                "in": "header",
                "name": "X-API-Key",
            }

        spec: dict[str, Any] = {
            "openapi": "3.0.3",
            "info": {
                "title": title or f"RedLoom Captured API ({self.mission_id})",
                "version": "1.0.0",
                "description": (
                    "Synthetic OpenAPI 3.0.3 specification generated automatically by "
                    "RedLoom DirectedApiGraph from observed in-scope traffic."
                ),
            },
            "servers": [{"url": u} for u in origins],
            "paths": paths,
            "x-redloom-metadata": {
                "mission_id": self.mission_id,
                "generated_at": utc_now_iso(),
                "endpoint_count": len(endpoints),
                "identifier_count": self.store.count_harvested_identifiers(self.mission_id),
            },
        }
        if security_schemes:
            spec["components"] = {"securitySchemes": security_schemes}
        return spec

    def _build_openapi_operation(
        self,
        *,
        path_template: str,
        method_low: str,
        endpoints: list[dict[str, Any]],
        used_security_schemes: set[str],
    ) -> dict[str, Any]:
        merged_path_params: dict[str, Any] = {}
        merged_query_params: dict[str, Any] = {}
        merged_req_schema: dict[str, Any] = {}
        merged_resp_schema: dict[str, Any] = {}
        statuses: set[int] = set()
        auth_schemes: set[str] = set()
        requires_auth = False
        is_graphql = False
        gql_ops: list[dict[str, Any]] = []

        for ep in endpoints:
            for k, v in (ep.get("path_params") or {}).items():
                merged_path_params[k] = merge_json_schemas(merged_path_params.get(k), v)
            for k, v in (ep.get("query_params") or {}).items():
                merged_query_params[k] = merge_json_schemas(merged_query_params.get(k), v)
            merged_req_schema = merge_json_schemas(merged_req_schema, ep.get("request_schema"))
            merged_resp_schema = merge_json_schemas(merged_resp_schema, ep.get("response_schema"))
            statuses.update(int(s) for s in (ep.get("response_statuses") or []) if int(s) > 0)
            auth_schemes.update(ep.get("auth_schemes") or [])
            if ep.get("auth_requirement") == "authenticated":
                requires_auth = True
            if ep.get("is_graphql"):
                is_graphql = True
                if ep.get("graphql_op_name"):
                    gql_ops.append(
                        {
                            "operationName": ep["graphql_op_name"],
                            "operationType": ep.get("graphql_op_type") or "query",
                            "variablesSchema": ep.get("graphql_variables_schema") or {},
                        }
                    )

        # Build operationId
        slug = re.sub(r"[^A-Za-z0-9]+", "_", path_template.strip("/")).strip("_") or "root"
        op_id = f"{method_low}_{slug}"

        # Ensure EVERY {param} in path_template has a matching OpenAPI path parameter
        parameters: list[dict[str, Any]] = []
        template_param_names = re.findall(r"\{([^}]+)\}", path_template)
        for pname in template_param_names:
            pschema = merged_path_params.get(pname) or {"type": "string"}
            parameters.append(
                {
                    "name": pname,
                    "in": "path",
                    "required": True,
                    "schema": pschema,
                }
            )
        for qname in sorted(merged_query_params.keys()):
            parameters.append(
                {
                    "name": qname,
                    "in": "query",
                    "required": False,
                    "schema": merged_query_params[qname] or {"type": "string"},
                }
            )

        operation: dict[str, Any] = {
            "operationId": op_id,
            "summary": f"{method_low.upper()} {path_template}",
        }
        if parameters:
            operation["parameters"] = parameters

        if is_graphql and gql_ops:
            op_names = sorted({o["operationName"] for o in gql_ops})
            merged_vars: dict[str, Any] = {}
            for o in gql_ops:
                merged_vars = merge_json_schemas(merged_vars, o.get("variablesSchema"))
            gql_body_schema: dict[str, Any] = {
                "type": "object",
                "properties": {
                    "query": {"type": "string"},
                    "operationName": {"type": "string", "enum": op_names},
                    "variables": merged_vars or {"type": "object"},
                },
                "required": ["query"],
            }
            operation["requestBody"] = {
                "required": True,
                "content": {"application/json": {"schema": gql_body_schema}},
            }
            operation["x-graphql-operations"] = gql_ops
        elif method_low in {"post", "put", "patch"} or (merged_req_schema and method_low not in {"get", "head", "options"}):
            body_schema = merged_req_schema or {"type": "object"}
            operation["requestBody"] = {
                "required": False,
                "content": {"application/json": {"schema": body_schema}},
            }

        responses: dict[str, Any] = {}
        observed_codes = sorted(s for s in statuses if 100 <= s <= 599) or [200]
        for code in observed_codes:
            resp_obj: dict[str, Any] = {"description": f"Observed HTTP {code} response"}
            if 200 <= code < 300 and merged_resp_schema:
                resp_obj["content"] = {"application/json": {"schema": merged_resp_schema}}
            responses[str(code)] = resp_obj
        operation["responses"] = responses

        if requires_auth:
            sec_reqs: list[dict[str, list[str]]] = []
            if "bearer" in auth_schemes or not auth_schemes:
                used_security_schemes.add("bearerAuth")
                sec_reqs.append({"bearerAuth": []})
            if "cookie" in auth_schemes:
                used_security_schemes.add("cookieAuth")
                sec_reqs.append({"cookieAuth": []})
            if "api_key" in auth_schemes:
                used_security_schemes.add("apiKeyAuth")
                sec_reqs.append({"apiKeyAuth": []})
            operation["security"] = sec_reqs

        return operation

    def export_openapi(
        self,
        output_path: str | Path | None = None,
        *,
        title: str | None = None,
        base_url: str | None = None,
        include_static: bool = False,
    ) -> Path:
        """Write the synthetic OpenAPI 3.0.3 stub atomically to ``<mission_dir>/captured_openapi.json``."""
        target_path = Path(output_path) if output_path else (self.store.mission_dir / "captured_openapi.json")
        target_path.parent.mkdir(parents=True, exist_ok=True)
        spec = self.build_openapi_spec(title=title, base_url=base_url, include_static=include_static)
        tmp_path = target_path.with_suffix(".json.tmp")
        tmp_path.write_text(json.dumps(spec, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        tmp_path.replace(target_path)
        return target_path


def _cli(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="RedLoom Directed API Graph & Object-ID Harvester")
    parser.add_argument("action", choices=("build", "summary", "export-openapi"))
    parser.add_argument("--mission-id", required=True)
    parser.add_argument("--mission-dir", required=True)
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--output", default=None)
    parser.add_argument("--base-url", default=None)
    args = parser.parse_args(argv)

    store = MissionStore(args.mission_dir)
    graph = DirectedApiGraph(store, args.mission_id)

    if args.action == "build":
        result = graph.ingest_from_store(rebuild=args.rebuild)
        print(json.dumps(result, indent=2))
        return 0
    if args.action == "summary":
        print(json.dumps(graph.get_graph_summary(), indent=2))
        return 0
    if args.action == "export-openapi":
        graph.ingest_from_store(rebuild=args.rebuild)
        out = graph.export_openapi(output_path=args.output, base_url=args.base_url)
        print(json.dumps({"openapi_path": str(out), "summary": graph.get_graph_summary()}, indent=2))
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(_cli())
