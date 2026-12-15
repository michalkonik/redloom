"""Credential & secret redaction helpers for CLI args, logs, ledgers, and chat outputs."""

from __future__ import annotations

import re
from typing import Sequence

REDACTED = "[REDACTED]"

_SENSITIVE_VALUE_FLAGS = frozenset(
    {
        "--password",
        "--passwd",
        "--pass",
        "--pwd",
        "--secret",
        "--token",
        "--bearer",
        "--api-key",
        "--apikey",
        "--auth-token",
        "--auth-header",
        "--access-token",
        "--refresh-token",
        "--session-token",
        "--cookie",
    }
)

_SENSITIVE_KV_RE = re.compile(
    r"(?i)(^|[?&;\s,\"'])(password|passwd|pass|pwd|secret|token|api[_-]?key|access[_-]?token|refresh[_-]?token|session[_-]?token)(\s*[:=]\s*)([^&\s\"'`,;]+)"
)
# Header values can contain arbitrary schemes, header names, and whitespace.
_AUTH_HEADER_FLAG_RE = re.compile(r"(?i)(?<![\w-])(--auth-header(?:=|[ \t]+))[^\r\n]+")
_AUTH_HEADER_RE = re.compile(
    r"(?i)(authorization\s*:\s*(?:bearer|basic|token)\s+)(\S+)"
)
_COOKIE_HEADER_RE = re.compile(
    r"(?i)(cookie\s*:\s*)([^\r\n]+)"
)
_FLAG_INLINE_RE = re.compile(
    r"(?i)(--(?:password|passwd|pass|pwd|secret|token|bearer|api-key|apikey|auth-token|access-token|refresh-token|session-token|cookie)=)(\S+)"
)
_FLAG_NEXT_IN_TEXT_RE = re.compile(
    r"(?i)(--(?:password|passwd|pass|pwd|secret|token|bearer|api-key|apikey|auth-token|access-token|refresh-token|session-token)\s+)(?:'[^']*'|\"[^\"]*\"|\S+)"
)
_EMAIL_PASS_SLASH_RE = re.compile(
    r"(`?[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`?\s*/\s*)(`[^`]+`|\S+)"
)


def redact_secrets_in_text(text: str) -> str:
    """Redact credentials, tokens, and auth headers from free-form text/logs."""
    if not text:
        return text
    out = _AUTH_HEADER_FLAG_RE.sub(r"\1" + REDACTED, text)
    out = _AUTH_HEADER_RE.sub(r"\1" + REDACTED, out)
    out = _COOKIE_HEADER_RE.sub(r"\1" + REDACTED, out)
    out = _FLAG_INLINE_RE.sub(r"\1" + REDACTED, out)
    out = _FLAG_NEXT_IN_TEXT_RE.sub(r"\1" + REDACTED, out)
    out = _SENSITIVE_KV_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}{m.group(3)}{REDACTED}", out)
    out = _EMAIL_PASS_SLASH_RE.sub(r"\1" + REDACTED, out)
    return out


def redact_cli_args(args: Sequence[str]) -> list[str]:
    """Return a copy of CLI args with sensitive credential/token values replaced by [REDACTED]."""
    out: list[str] = []
    redact_next = False
    for raw in args:
        tok = str(raw)
        low = tok.strip().lower()
        if redact_next:
            out.append(REDACTED)
            redact_next = low in _SENSITIVE_VALUE_FLAGS
            continue
        if low in _SENSITIVE_VALUE_FLAGS:
            out.append(tok)
            redact_next = True
            continue
        if any(low.startswith(f + "=") for f in _SENSITIVE_VALUE_FLAGS):
            flag_part, _, _ = tok.partition("=")
            out.append(f"{flag_part}={REDACTED}")
            continue
        out.append(redact_secrets_in_text(tok))
    return out
