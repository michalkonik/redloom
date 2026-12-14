"""Bounded application-level replay contracts. Never contains wire-framing controls."""
from __future__ import annotations

import base64
import difflib
import hashlib
import json
import re
from typing import Any, Literal
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from pydantic import BaseModel, ConfigDict, Field, model_validator
from harness.tools.mitm_capture_addon import redact_body, redact_headers

MAX_INPUT = 256 * 1024
AUTH = {'authorization', 'proxy-authorization', 'cookie', 'x-api-key', 'api-key',
        'x-auth-token', 'x-session-token', 'x-csrf-token', 'x-xsrf-token'}
FORBIDDEN = {'host', ':authority', 'content-length', 'transfer-encoding', 'connection',
             'upgrade', 'proxy-authorization', 'proxy-connection', 'te', 'trailer', 'expect'}
SECRET_KEY = re.compile(r'password|secret|token|api.?key|authorization|cookie|credential', re.I)


class ExperimentError(ValueError):
    def __init__(self, kind: str, message: str = ''):
        super().__init__(message or kind)
        self.kind = kind


class StrictModel(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)


class Overrides(StrictModel):
    method: str | None = None
    path: str | None = None
    query: list[tuple[str, str]] | None = None
    query_delete: list[str] = Field(default_factory=list)
    headers: list[tuple[str, str]] = Field(default_factory=list)
    headers_delete: list[str] = Field(default_factory=list)
    cookies: list[tuple[str, str]] = Field(default_factory=list)
    cookies_delete: list[str] = Field(default_factory=list)
    body_json: Any = None
    body_text: str | None = None
    body_base64: str | None = None

    @model_validator(mode='after')
    def body_modes(self):
        if sum(k in self.model_fields_set for k in ('body_json', 'body_text', 'body_base64')) > 1:
            raise ValueError('Provide exactly one body mode')
        return self


class ReplayManifest(StrictModel):
    traffic_id: int = Field(gt=0)
    auth_slot: Literal['account_a', 'account_b', 'anonymous'] = 'anonymous'
    auth_mode: Literal['slot', 'explicit_test'] = 'slot'
    overrides: Overrides = Field(default_factory=Overrides)
    baseline_replay_id: str | None = None
    purpose: str = Field(default='experiment', max_length=128)
    http2: bool = False
    allow_write: bool = False
    max_requests: int = Field(default=1, ge=1, le=20)
    timeout_s: float = Field(default=15.0, gt=0, le=60)


def incomplete(text: str) -> bool:
    return bool(re.search(r'\[REDACTED\]|<redacted>|<binary content omitted|\[TRUNCATED\]', text, re.I))


def origin(url: str) -> str:
    p = urlsplit(url)
    if p.scheme not in ('http', 'https') or not p.hostname or p.username or p.password or p.fragment:
        raise ExperimentError('INVALID_REQUEST', 'Only absolute HTTP(S) URLs without userinfo or fragments')
    port = p.port or (443 if p.scheme == 'https' else 80)
    return f'{p.scheme}://{p.hostname.lower()}:{port}'


def validate_headers(headers: list[tuple[str, str]]) -> None:
    seen: set[str] = set()
    for key, value in headers:
        low = key.lower()
        if not re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+", key) or any(c in value for c in ('\r', '\n', '\x00')):
            raise ExperimentError('INVALID_REQUEST', 'Invalid header')
        if low in FORBIDDEN or low.startswith('x-redloom-'):
            raise ExperimentError('UNSUPPORTED_FIDELITY', 'Authority, framing and internal headers cannot be overridden')
        if low in AUTH and low in seen:
            raise ExperimentError('INVALID_REQUEST', 'Duplicate authentication header')
        seen.add(low)


def render(row: dict, manifest: ReplayManifest) -> tuple[str, str, list[tuple[str, str]], bytes]:
    o = manifest.overrides
    method = (o.method or row['method']).upper()
    if method not in ('GET', 'HEAD', 'OPTIONS', 'POST', 'PUT', 'PATCH', 'DELETE'):
        raise ExperimentError('INVALID_REQUEST', 'Unsupported method')
    p = urlsplit(row['url'])
    origin(row['url'])
    path = o.path if o.path is not None else p.path or '/'
    if not path.startswith('/') or path.startswith('//') or any(c in path for c in ('?', '#', '\r', '\n', '\\', '\x00')):
        raise ExperimentError('INVALID_REQUEST', 'path must be an absolute path without query')
    query = o.query if o.query is not None else parse_qsl(p.query, keep_blank_values=True)
    query = [(k, v) for k, v in query if k not in o.query_delete]
    url = urlunsplit((p.scheme, p.netloc, path, urlencode(query), ''))
    headers = [(str(k), str(v)) for k, v in (row.get('request_headers') or {}).items()
               if k.lower() not in AUTH | FORBIDDEN and not k.lower().startswith('x-redloom-')]
    deletes = {k.lower() for k in o.headers_delete} | {k.lower() for k, _ in o.headers}
    headers = [(k, v) for k, v in headers if k.lower() not in deletes] + o.headers
    if manifest.auth_mode == 'slot' and any(k.lower() in AUTH for k, _ in o.headers):
        raise ExperimentError('INVALID_REQUEST', 'Auth overrides require explicit_test')
    if 'body_json' in o.model_fields_set:
        body = json.dumps(o.body_json, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()
        headers = [(k, v) for k, v in headers if k.lower() != 'content-type'] + [('Content-Type', 'application/json')]
    elif o.body_text is not None:
        body = o.body_text.encode()
    elif o.body_base64 is not None:
        try:
            body = base64.b64decode(o.body_base64, validate=True)
        except ValueError as exc:
            raise ExperimentError('INVALID_REQUEST', 'Invalid base64') from exc
    else:
        body = str(row.get('request_body') or '').encode()
        if body and row.get('request_fidelity', 'legacy') != 'complete':
            raise ExperimentError('TEMPLATE_INCOMPLETE', 'Supply a complete body for a legacy capture')
    if len(body) > MAX_INPUT or len(url) > 16384 or len(headers) > 128:
        raise ExperimentError('INVALID_REQUEST', 'Request too large')
    if incomplete(url) or incomplete(body.decode('utf-8', 'replace')) or any(incomplete(v) for _, v in headers):
        raise ExperimentError('TEMPLATE_INCOMPLETE')
    validate_headers(headers)
    return method, url, headers, body


def _already_redacted(value: Any) -> bool:
    """Fingerprint placeholders are evidence markers, not secrets; keep them."""
    return isinstance(value, str) and (value == '[REDACTED]' or value.startswith('<fingerprint '))


def sanitized(value: Any, secrets: tuple[str, ...] = ()) -> Any:
    """Redaction for every persisted/user-visible surface; bounded by caller."""
    if isinstance(value, dict):
        return {k: ('[REDACTED]' if SECRET_KEY.search(str(k)) and not _already_redacted(v) else sanitized(v, secrets))
                for k, v in value.items()}
    if isinstance(value, (tuple, list)):
        # Header pairs must be recognized, too.
        if len(value) == 2 and isinstance(value[0], str) and SECRET_KEY.search(value[0]):
            return [value[0], value[1] if _already_redacted(value[1]) else '[REDACTED]']
        return [sanitized(v, secrets) for v in value]
    if not isinstance(value, str):
        return value
    text = value
    for secret in sorted(set(secrets), key=len, reverse=True):
        if secret:
            text = text.replace(secret, '[REDACTED]')
    if text.startswith(('http://', 'https://')):
        try:
            p = urlsplit(text)
            text = urlunsplit((p.scheme, p.netloc, p.path, urlencode([(k, '[REDACTED]' if SECRET_KEY.search(k) else v) for k, v in parse_qsl(p.query, keep_blank_values=True)]), ''))
        except ValueError:
            return '[INVALID_URL]'
    return redact_body(text, max_chars=MAX_INPUT)


def comparison(a: dict, b: dict) -> dict:
    """Hashes compare original bounded bytes, before redaction; never promote findings."""
    complete = a.get('hash_scope') == b.get('hash_scope') == 'complete'
    text_a, text_b = str(a.get('body', '')), str(b.get('body', ''))
    delta = list(difflib.unified_diff(text_a[:16384].splitlines()[:256], text_b[:16384].splitlines()[:256], fromfile='baseline', tofile='test', n=2))[:256]
    semantic: dict[str, Any] = {}
    try:
        ja, jb = json.loads(text_a), json.loads(text_b)
        if isinstance(ja, dict) and isinstance(jb, dict):
            semantic = {'changed_keys': sorted(k for k in ja.keys() | jb.keys() if ja.get(k) != jb.get(k))[:128]}
    except (ValueError, RecursionError):
        pass
    return {'comparable': complete, 'strict_equal': complete and a.get('body_hash') == b.get('body_hash'),
            'status_changed': a.get('status') != b.get('status'), 'text_diff': '\n'.join(delta)[:16384],
            'semantic_diff': semantic, 'finding_confirmed': False}
