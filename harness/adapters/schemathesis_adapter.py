"""First-class adapter for authenticated ``Schemathesis`` OpenAPI / GraphQL testing.

Wraps ``~/.tools/venvs/schemathesis/bin/schemathesis`` (v4.x) with:
- Support for discovered OpenAPI / Swagger / GraphQL schema URLs **and** local schema
  files (e.g. ``<mission_dir>/captured_openapi.json`` paired with ``--url <base_url>``).
- Automatic live auth header & cookie injection from a mission Session Vault JSON file
  (``--session-file <path>`` / ``--account <label>`` / ``BH_SESSION_FILE``) or explicit
  ``-H`` / ``--cookie`` flags.
- Strict RPS caps (default ``--rate-limit 5/s``, stealth ``1/s``), bounded wall-clock
  time (``--max-time``), worker caps, and output sanitization.
- Structured parsing of Schemathesis v4 JSON reports, NDJSON streams, and CLI text
  summaries into ``candidate_findings`` and rich ``signals``.
"""

from __future__ import annotations

import json
import os
import re
import shutil
from pathlib import Path
from typing import Any

from harness.adapters.base import ToolAdapter
from harness.core.host_doctor import probe_executable
from harness.models import RiskLevel, StructuredToolResult

ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
URL_RE = re.compile(r"^https?://", re.IGNORECASE)
LOCAL_SCHEMA_SUFFIXES = (".json", ".yaml", ".yml", ".graphql", ".gql")

DEFAULT_CHECKS = "not_a_server_error,ignored_auth,object_level_authorization,response_schema_conformance"
DEFAULT_RATE_LIMIT = "5/s"
DEFAULT_MAX_TIME = "90"
DEFAULT_MAX_EXAMPLES = "25"
DEFAULT_WORKERS = "2"

_CHECK_SEVERITY_MAP: dict[str, tuple[str, str, str]] = {
    "object_level_authorization": ("HIGH", "CWE-639", "api_auth_bypass"),
    "ignored_auth": ("HIGH", "CWE-862", "api_auth_bypass"),
    "not_a_server_error": ("MEDIUM", "CWE-755", "api_schema_error"),
    "use_after_free": ("MEDIUM", "CWE-672", "api_state_error"),
    "response_schema_conformance": ("LOW", "CWE-20", "api_schema_anomaly"),
    "status_code_conformance": ("LOW", "CWE-20", "api_schema_anomaly"),
    "content_type_conformance": ("LOW", "CWE-20", "api_schema_anomaly"),
    "response_headers_conformance": ("LOW", "CWE-20", "api_schema_anomaly"),
    "negative_data_rejection": ("LOW", "CWE-20", "api_schema_anomaly"),
}

_PASSTHROUGH_VALUE_FLAGS: frozenset[str] = frozenset(
    {
        "-u",
        "--url",
        "--origin",
        "-w",
        "--workers",
        "--max-time",
        "--phases",
        "--suppress-health-check",
        "--wait-for-schema",
        "-c",
        "--checks",
        "--exclude-checks",
        "--max-failures",
        "--max-response-time",
        "--include-path",
        "--include-path-regex",
        "--exclude-path",
        "--exclude-path-regex",
        "--include-method",
        "--exclude-method",
        "--include-tag",
        "--exclude-tag",
        "-H",
        "--header",
        "-a",
        "--auth",
        "--proxy",
        "--tls-verify",
        "--rate-limit",
        "--max-redirects",
        "--request-timeout",
        "--request-retries",
        "--report",
        "--report-dir",
        "--report-json-path",
        "--report-ndjson-path",
        "--report-junit-path",
        "-m",
        "--mode",
        "-n",
        "--max-examples",
        "--seed",
    }
)

_PASSTHROUGH_BOOL_FLAGS: frozenset[str] = frozenset(
    {
        "--continue-on-failure",
        "--exclude-deprecated",
        "--no-shrink",
        "--generation-deterministic",
        "--generation-unique-inputs",
        "--no-color",
    }
)


def _strip_ansi(text: str) -> str:
    return ANSI_ESCAPE_RE.sub("", text or "")


def _format_cookie_header(cookies: Any) -> str:
    """Convert dict, list[dict], or string cookies into an HTTP Cookie header value."""
    if isinstance(cookies, str):
        return cookies.strip()
    if isinstance(cookies, dict):
        pairs = [f"{k}={v}" for k, v in cookies.items() if str(k).strip()]
        return "; ".join(pairs)
    if isinstance(cookies, list):
        pairs = []
        for item in cookies:
            if isinstance(item, dict) and item.get("name"):
                pairs.append(f"{item['name']}={item.get('value', '')}")
        return "; ".join(pairs)
    return ""


def _extract_headers_from_record(rec: dict[str, Any]) -> list[tuple[str, str]]:
    headers: list[tuple[str, str]] = []
    seen_lower: set[str] = set()

    def _add(name: str, value: str) -> None:
        n = name.strip()
        v = value.strip()
        if not n or not v:
            return
        if n.lower() in seen_lower:
            return
        seen_lower.add(n.lower())
        headers.append((n, v))

    raw_headers = rec.get("headers")
    if isinstance(raw_headers, dict):
        for k, v in raw_headers.items():
            _add(str(k), str(v))

    auth = rec.get("authorization") or rec.get("Authorization")
    if isinstance(auth, str) and auth.strip():
        _add("Authorization", auth.strip())

    bearer = rec.get("bearer_token") or rec.get("access_token") or rec.get("token")
    if isinstance(bearer, str) and bearer.strip() and "authorization" not in seen_lower:
        val = bearer.strip()
        if not val.lower().startswith("bearer "):
            val = f"Bearer {val}"
        _add("Authorization", val)

    cookie_hdr = _format_cookie_header(rec.get("cookies"))
    if cookie_hdr:
        _add("Cookie", cookie_hdr)

    # Also support Playwright storage_state wrapped inside a record.
    storage = rec.get("storage_state")
    if isinstance(storage, dict):
        st_cookie = _format_cookie_header(storage.get("cookies"))
        if st_cookie and "cookie" not in seen_lower:
            _add("Cookie", st_cookie)

    return headers


def load_session_auth_headers(session_file: Path | str, account: str = "account_a") -> list[tuple[str, str]]:
    """Load live authentication headers & cookies for ``account`` from a Session Vault JSON file.

    Supports:
    - Phase-2 Session Vault: ``{"accounts": {"account_a": {"headers": ..., "cookies": ..., "bearer_token": ...}}}``
    - Account-keyed dict: ``{"account_a": {...}}``
    - ``tier2_auth`` state file: ``{"identities": [{"label": "account_a", "token": ..., "cookies": ...}]}``
    - Playwright ``storage_state`` JSON: ``{"cookies": [{"name": ..., "value": ...}]}``
    - Flat dict: ``{"headers": {...}, "cookies": {...}, "authorization": "..."}``
    """
    path = Path(session_file).expanduser()
    if not path.is_file():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return []
    if not isinstance(data, dict):
        return []

    accounts = data.get("accounts")
    if isinstance(accounts, dict):
        rec = accounts.get(account) or (next(iter(accounts.values()), None) if accounts else None)
        if isinstance(rec, dict):
            return _extract_headers_from_record(rec)

    if isinstance(data.get(account), dict):
        return _extract_headers_from_record(data[account])

    identities = data.get("identities")
    if isinstance(identities, list):
        for entry in identities:
            if isinstance(entry, dict) and str(entry.get("label", "")).lower() == account.lower():
                return _extract_headers_from_record(entry)
        if identities and isinstance(identities[0], dict):
            return _extract_headers_from_record(identities[0])

    return _extract_headers_from_record(data)


def _normalize_rate_limit(raw: str) -> str:
    val = raw.strip()
    if not val:
        return DEFAULT_RATE_LIMIT
    if val.lower() == "auto" or "/" in val:
        return val
    # Plain integer/float interpreted as requests per second.
    if re.fullmatch(r"\d+", val):
        return f"{val}/s"
    return DEFAULT_RATE_LIMIT


def _extract_report_path_from_args(args: list[str], flag: str) -> Path | None:
    for i, tok in enumerate(args):
        if tok == flag and i + 1 < len(args):
            return Path(args[i + 1]).expanduser()
        if tok.startswith(f"{flag}="):
            return Path(tok.split("=", 1)[1]).expanduser()
    return None


class SchemathesisAdapter(ToolAdapter):
    """First-class adapter for authenticated ``schemathesis`` API schema testing."""

    name = "schemathesis"
    aliases = ("openapi_fuzz", "graphql_fuzz", "schema_fuzz", "st")
    layer = "web_api"
    default_risk = RiskLevel.INTRUSIVE
    binary_name = "schemathesis"

    def resolve_binary(self, tools_root: Path | None = None) -> list[str]:
        root = (tools_root or Path("~/.tools")).expanduser()
        candidates = (
            root / "venvs" / "schemathesis" / "bin" / "schemathesis",
            root / "bin" / "schemathesis",
        )
        for cand in candidates:
            if cand.is_file() and os.access(cand, os.X_OK):
                return [str(cand)]
        found = shutil.which("schemathesis")
        return [found] if found else [str(candidates[0])]

    def binary_available(self, tools_root: Path | None = None) -> bool:
        cmd = self.resolve_binary(tools_root)
        if not cmd or not (Path(cmd[0]).is_file() or shutil.which(cmd[0])):
            return False
        ok, _probe_cmd, _out, _err = probe_executable(cmd, probe_flags=("--version", "--help"))
        return ok

    def build_command(
        self,
        target: str,
        args: list[str],
        *,
        tools_root: Path | None = None,
        env_overrides: dict[str, str] | None = None,
    ) -> tuple[list[str], dict[str, str]]:
        base_cmd = self.resolve_binary(tools_root)
        env = dict(os.environ)
        if env_overrides:
            env.update(env_overrides)

        schema_location = ""
        base_url = ""
        session_file = env.get("BH_SESSION_FILE", "").strip()
        account = "account_a"
        rate_limit = ""
        extra_headers: list[tuple[str, str]] = []
        clean_flags: list[str] = []

        # Determine whether target is a schema file, a schema URL, or a base URL.
        tgt = (target or "").strip()
        if tgt:
            low_tgt = tgt.lower()
            if (
                low_tgt.endswith(LOCAL_SCHEMA_SUFFIXES)
                or any(k in low_tgt for k in ("openapi", "swagger", "api-docs", "graphql", "schema"))
                or Path(tgt).expanduser().is_file()
            ):
                schema_location = tgt
            elif URL_RE.match(tgt):
                base_url = tgt

        i = 0
        while i < len(args):
            tok = str(args[i]).strip()
            if not tok or tok == "run":
                i += 1
                continue

            if tok in ("--schema", "--schema-url", "--schema-file") and i + 1 < len(args):
                schema_location = str(args[i + 1]).strip()
                i += 2
                continue
            if tok.startswith(("--schema=", "--schema-url=", "--schema-file=")):
                schema_location = tok.split("=", 1)[1].strip()
                i += 1
                continue
            if tok == "--session-file" and i + 1 < len(args):
                session_file = str(args[i + 1]).strip()
                i += 2
                continue
            if tok.startswith("--session-file="):
                session_file = tok.split("=", 1)[1].strip()
                i += 1
                continue
            if tok == "--account" and i + 1 < len(args):
                account = str(args[i + 1]).strip() or "account_a"
                i += 2
                continue
            if tok.startswith("--account="):
                account = tok.split("=", 1)[1].strip() or "account_a"
                i += 1
                continue
            if tok in ("--rps", "--rate-limit") and i + 1 < len(args):
                rate_limit = _normalize_rate_limit(str(args[i + 1]))
                i += 2
                continue
            if tok.startswith(("--rps=", "--rate-limit=")):
                rate_limit = _normalize_rate_limit(tok.split("=", 1)[1])
                i += 1
                continue
            if tok in ("--cookie", "-b") and i + 1 < len(args):
                extra_headers.append(("Cookie", str(args[i + 1]).strip()))
                i += 2
                continue
            if tok.startswith("--cookie="):
                extra_headers.append(("Cookie", tok.split("=", 1)[1].strip()))
                i += 1
                continue
            if tok in ("-H", "--header") and i + 1 < len(args):
                raw_h = str(args[i + 1]).strip()
                if ":" in raw_h:
                    hk, hv = raw_h.split(":", 1)
                    extra_headers.append((hk.strip(), hv.strip()))
                i += 2
                continue
            if tok in ("-u", "--url", "--base-url") and i + 1 < len(args):
                base_url = str(args[i + 1]).strip()
                i += 2
                continue
            if tok.startswith(("--url=", "--base-url=")):
                base_url = tok.split("=", 1)[1].strip()
                i += 1
                continue
            if tok in ("-m", "--mode") and i + 1 < len(args):
                raw_mode = str(args[i + 1]).strip().lower()
                if raw_mode in ("positive", "negative", "all"):
                    clean_flags.extend(["--mode", raw_mode])
                else:
                    # Clamp LLM-invented modes (e.g. 'introspection') to valid Schemathesis mode.
                    clean_flags.extend(["--mode", "all"])
                i += 2
                continue
            if tok.startswith(("--mode=", "-m=")):
                raw_mode = tok.split("=", 1)[1].strip().lower()
                clean_flags.extend(["--mode", raw_mode if raw_mode in ("positive", "negative", "all") else "all"])
                i += 1
                continue
            if tok in _PASSTHROUGH_VALUE_FLAGS and i + 1 < len(args):
                clean_flags.extend([tok, str(args[i + 1])])
                i += 2
                continue
            if any(tok.startswith(f + "=") for f in _PASSTHROUGH_VALUE_FLAGS):
                clean_flags.append(tok)
                i += 1
                continue
            if tok in _PASSTHROUGH_BOOL_FLAGS:
                clean_flags.append(tok)
                i += 1
                continue
            if not tok.startswith("-") and not schema_location:
                schema_location = tok
                i += 1
                continue
            if tok.startswith("-"):
                if i + 1 < len(args) and not str(args[i + 1]).startswith("-"):
                    i += 2
                else:
                    i += 1
                continue
            i += 1

        if not schema_location:
            schema_location = base_url or tgt

        # Inject session-vault headers (explicit -H flags take precedence over vault headers).
        merged_headers: list[tuple[str, str]] = []
        seen_names: set[str] = set()
        for hk, hv in extra_headers:
            if hk and hv and hk.lower() not in seen_names:
                seen_names.add(hk.lower())
                merged_headers.append((hk, hv))

        if session_file:
            for hk, hv in load_session_auth_headers(session_file, account=account):
                if hk.lower() not in seen_names:
                    seen_names.add(hk.lower())
                    merged_headers.append((hk, hv))

        env_auth = env.get("BH_AUTH_HEADER", "").strip()
        if env_auth and ":" in env_auth:
            hk, hv = env_auth.split(":", 1)
            if hk.strip().lower() not in seen_names:
                seen_names.add(hk.strip().lower())
                merged_headers.append((hk.strip(), hv.strip()))

        cmd = [*base_cmd, "run", schema_location]

        # When testing a local schema file, pass --url <base_url> if available.
        if base_url and base_url != schema_location:
            cmd.extend(["--url", base_url])

        for hk, hv in merged_headers:
            cmd.extend(["-H", f"{hk}: {hv}"])

        cmd.extend(["--rate-limit", rate_limit or DEFAULT_RATE_LIMIT])

        if not any(f in clean_flags or f.startswith("--checks=") for f in ("-c", "--checks")):
            cmd.extend(["--checks", DEFAULT_CHECKS])
        if not any(f in clean_flags for f in ("--max-time",)) and not any(t.startswith("--max-time=") for t in clean_flags):
            cmd.extend(["--max-time", DEFAULT_MAX_TIME])
        if not any(f in clean_flags for f in ("-n", "--max-examples")) and not any(t.startswith("--max-examples=") for t in clean_flags):
            cmd.extend(["--max-examples", DEFAULT_MAX_EXAMPLES])
        if not any(f in clean_flags for f in ("-w", "--workers")) and not any(t.startswith("--workers=") for t in clean_flags):
            cmd.extend(["--workers", DEFAULT_WORKERS])
        if "--no-color" not in clean_flags:
            cmd.append("--no-color")

        cmd.extend(clean_flags)
        return cmd, env

    def to_stealth_args(self, args: list[str]) -> list[str]:
        out: list[str] = []
        skip_next = False
        for i, tok in enumerate(args):
            if skip_next:
                skip_next = False
                continue
            if tok in ("--rate-limit", "--rps", "-w", "--workers", "-n", "--max-examples"):
                skip_next = i + 1 < len(args)
                continue
            if tok.startswith(("--rate-limit=", "--rps=", "--workers=", "--max-examples=")):
                continue
            out.append(tok)
        out.extend(["--rate-limit", "1/s", "-w", "1", "-n", "10"])
        return out

    def _parse_json_report(self, data: dict[str, Any], target: str) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        candidates: list[dict[str, Any]] = []
        anomalies: list[dict[str, Any]] = []
        operations: set[str] = set()
        seen_keys: set[tuple[str, str]] = set()

        # Support Schemathesis v4 JSON report structures: {"failures": [...]} or {"results": [...]}
        raw_items: list[dict[str, Any]] = []
        if isinstance(data.get("failures"), list):
            raw_items.extend(x for x in data["failures"] if isinstance(x, dict))
        if isinstance(data.get("results"), list):
            for res in data["results"]:
                if not isinstance(res, dict):
                    continue
                op = str(res.get("operation") or f"{res.get('method', '')} {res.get('path', '')}").strip()
                if op:
                    operations.add(op)
                for chk in res.get("checks") or []:
                    if isinstance(chk, dict) and str(chk.get("status", "")).lower() in ("failure", "failed"):
                        item = dict(chk)
                        item.setdefault("operation", op)
                        raw_items.append(item)

        for item in raw_items:
            check_name = str(item.get("check") or item.get("name") or item.get("type") or "schema_failure").strip()
            operation = str(item.get("operation") or f"{item.get('method', '')} {item.get('path', '')}").strip() or target
            if operation:
                operations.add(operation)
            message = str(item.get("message") or item.get("title") or f"Schemathesis check '{check_name}' failed").strip()
            status_code = item.get("status_code") or item.get("response_status")

            dedup_key = (check_name.lower(), operation)
            if dedup_key in seen_keys:
                continue
            seen_keys.add(dedup_key)

            severity, cwe, vtype = _CHECK_SEVERITY_MAP.get(
                check_name.lower(), ("MEDIUM", "CWE-20", "api_schema_error")
            )
            entry = {
                "verifier_type": vtype,
                "title": f"Schemathesis {check_name} on {operation}",
                "severity": severity,
                "cve_cwe": cwe,
                "affected_asset": f"{target} ({operation})" if target and operation != target else operation,
                "check_name": check_name,
                "operation": operation,
                "status_code": status_code,
                "proof_summary": message[:300],
            }
            if severity in ("CRITICAL", "HIGH", "MEDIUM"):
                candidates.append(entry)
            else:
                anomalies.append(entry)

        meta = {
            "operations_tested": sorted(operations),
            "operations_count": len(operations),
            "schema_anomalies": anomalies[:25],
            "anomalies_count": len(anomalies),
        }
        return candidates, meta

    def _parse_text_output(self, text: str, target: str) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        candidates: list[dict[str, Any]] = []
        anomalies: list[dict[str, Any]] = []
        seen: set[tuple[str, str]] = set()
        current_op = target

        op_re = re.compile(r"\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(/[^\s\]]+)")
        check_re = re.compile(
            r"\b(object_level_authorization|ignored_auth|not_a_server_error|use_after_free|"
            r"response_schema_conformance|status_code_conformance|content_type_conformance|"
            r"negative_data_rejection)\b",
            re.IGNORECASE,
        )
        server_err_re = re.compile(r"(?:Server error|Received a response with 5\d\d|HTTP/1\.[01]\s+5\d\d)", re.IGNORECASE)

        operations: set[str] = set()
        for raw_line in text.splitlines():
            line = raw_line.strip()
            if not line:
                continue
            m_op = op_re.search(line)
            if m_op:
                current_op = f"{m_op.group(1)} {m_op.group(2)}"
                operations.add(current_op)

            m_chk = check_re.search(line)
            if m_chk:
                chk_name = m_chk.group(1).lower()
                if any(tok in line.lower() for tok in ("fail", "error", "violat", "500", "502", "503", "unauth", "bola", "x ", "✗", "1.")):
                    key = (chk_name, current_op)
                    if key not in seen:
                        seen.add(key)
                        sev, cwe, vtype = _CHECK_SEVERITY_MAP.get(chk_name, ("MEDIUM", "CWE-20", "api_schema_error"))
                        entry = {
                            "verifier_type": vtype,
                            "title": f"Schemathesis {chk_name} on {current_op}",
                            "severity": sev,
                            "cve_cwe": cwe,
                            "affected_asset": f"{target} ({current_op})" if target and current_op != target else current_op,
                            "check_name": chk_name,
                            "operation": current_op,
                            "proof_summary": line[:300],
                        }
                        if sev in ("CRITICAL", "HIGH", "MEDIUM"):
                            candidates.append(entry)
                        else:
                            anomalies.append(entry)
            elif server_err_re.search(line):
                key = ("not_a_server_error", current_op)
                if key not in seen:
                    seen.add(key)
                    candidates.append(
                        {
                            "verifier_type": "api_schema_error",
                            "title": f"Schemathesis 5xx server error on {current_op}",
                            "severity": "MEDIUM",
                            "cve_cwe": "CWE-755",
                            "affected_asset": f"{target} ({current_op})" if target and current_op != target else current_op,
                            "check_name": "not_a_server_error",
                            "operation": current_op,
                            "proof_summary": line[:300],
                        }
                    )

        return candidates, {
            "operations_tested": sorted(operations),
            "operations_count": len(operations),
            "schema_anomalies": anomalies[:25],
            "anomalies_count": len(anomalies),
        }

    def parse_output(
        self,
        *,
        target: str,
        args: list[str],
        exit_code: int,
        duration_s: float,
        stdout: str,
        stderr: str,
        timed_out: bool = False,
    ) -> StructuredToolResult:
        clean_out = _strip_ansi(stdout)
        clean_err = _strip_ansi(stderr)

        candidates: list[dict[str, Any]] = []
        meta: dict[str, Any] = {}

        # 1. Prefer explicit --report-json-path file when written by Schemathesis.
        report_path = _extract_report_path_from_args(args, "--report-json-path")
        parsed_json = False
        if report_path and report_path.is_file():
            try:
                data = json.loads(report_path.read_text(encoding="utf-8", errors="replace"))
                if isinstance(data, dict):
                    candidates, meta = self._parse_json_report(data, target)
                    parsed_json = True
            except Exception:
                pass

        # 2. Otherwise check if stdout itself is JSON.
        if not parsed_json and clean_out.lstrip().startswith("{"):
            try:
                data = json.loads(clean_out)
                if isinstance(data, dict):
                    candidates, meta = self._parse_json_report(data, target)
                    parsed_json = True
            except Exception:
                pass

        # 3. Fall back to deterministic CLI text parser.
        if not parsed_json:
            candidates, meta = self._parse_text_output(clean_out, target)

        # Schemathesis exits 1 when API failures are detected (not a tool crash).
        if exit_code == 1 and not timed_out and (candidates or meta.get("anomalies_count") or meta.get("operations_count")):
            err_kind = ""
        elif exit_code == 2 and ("Usage: schemathesis" in clean_err or "Error: Invalid value" in clean_err or "No such option" in clean_err):
            err_kind = "SYNTAX_ERR"
        else:
            err_kind = self.classify_error(exit_code, clean_out, clean_err, timed_out=timed_out)

        auth_injected = any(
            tok in ("-H", "--header", "--session-file", "--cookie", "-b", "-a", "--auth")
            or tok.startswith(("--session-file=", "--cookie="))
            for tok in args
        )
        signals: dict[str, Any] = {
            **meta,
            "findings_count": len(candidates),
            "auth_headers_injected": auth_injected,
            "parsed_from_json": parsed_json,
        }

        summary = (
            f"schemathesis tested {meta.get('operations_count', 0)} operation(s) on {target}: "
            f"{len(candidates)} candidate finding(s), {meta.get('anomalies_count', 0)} schema anomaly/anomalies "
            f"(auth_injected={auth_injected}) in {duration_s:.1f}s."
        )
        return StructuredToolResult(
            tool_name=self.name,
            target=target,
            args=args,
            exit_code=exit_code,
            duration_s=duration_s,
            raw_stdout=clean_out,
            raw_stderr=clean_err,
            candidate_findings=candidates,
            signals=signals,
            error_kind=err_kind,
            summary_text=summary,
        )
