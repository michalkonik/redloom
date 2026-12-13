"""First-class adapter for ``jwt_tool`` (JSON Web Token inspection & security auditing).

Wraps ``~/.tools/src/jwt_tool/jwt_tool.py`` (executed through its dedicated virtualenv
when present) to:
- Decode JWT headers and payloads reliably (even offline / without a target URL).
- Audit header/algorithm configuration (``alg:none``, asymmetric/symmetric confusion
  surface, ``kid`` / ``jku`` / ``x5u`` / ``jwk`` header handling, missing ``exp``).
- Support target-backed verification (``-t <url>``), wordlist checks (``-C -d <dict>``),
  and session-vault token extraction (``--session-file <path>``).
- Parse ANSI-colored stdout into structured ``candidate_findings``, decoded token
  metadata, audit observations, and modified test tokens for follow-up replay.
"""

from __future__ import annotations

import base64
import json
import os
import re
import shutil
import sys
from pathlib import Path
from typing import Any

from harness.adapters.base import ToolAdapter
from harness.core.host_doctor import probe_executable
from harness.models import RiskLevel, StructuredToolResult

ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
JWT_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(eyJ[A-Za-z0-9_-]{4,}\.eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*)(?=$|[\s\"'`,;)\]}>])"
)
CRACKED_SECRET_RE = re.compile(
    r"(?:\[\+\]\s*(.+?)\s+is the CORRECT key!|CORRECT key found[:\s]+(.+))",
    re.IGNORECASE,
)
ACCEPTED_TEST_RE = re.compile(
    r"(?:\[\+\].*?(?:Response Code:\s*20\d|200\s+OK|EXPLOIT|valid signature|accepted|bypassed))",
    re.IGNORECASE,
)
URL_RE = re.compile(r"^https?://", re.IGNORECASE)

_FLAG_ALIASES: dict[str, str] = {
    "--mode": "-M",
    "--exploit": "-X",
    "--target": "-t",
    "--target-url": "-t",
    "--header": "-rh",
    "--cookie": "-rc",
    "--wordlist": "-d",
    "--dict": "-d",
    "--rate-limit": "-rt",
    "--rps": "-rt",
    "--pubkey": "-pk",
    "--privkey": "-pr",
    "--jwks-url": "-ju",
    "--jwks-file": "-jw",
    "--sign": "-S",
    "--password": "-p",
    "--bare": "-b",
}

_VALUE_FLAGS: frozenset[str] = frozenset(
    {
        "-t",
        "--targeturl",
        "-r",
        "--request",
        "-rt",
        "--rate",
        "-rc",
        "--cookies",
        "-rh",
        "--headers",
        "-pd",
        "--postdata",
        "-cv",
        "--canaryvalue",
        "-M",
        "--mode",
        "-X",
        "--exploit",
        "-ju",
        "--jwksurl",
        "-S",
        "--sign",
        "-pr",
        "--privkey",
        "-hc",
        "--headerclaim",
        "-pc",
        "--payloadclaim",
        "-hv",
        "--headervalue",
        "-pv",
        "--payloadvalue",
        "-d",
        "--dict",
        "-p",
        "--password",
        "-kf",
        "--keyfile",
        "-pk",
        "--pubkey",
        "-jw",
        "--jwksfile",
        "-Q",
        "--query",
    }
)

_BOOL_FLAGS: frozenset[str] = frozenset(
    {
        "-b",
        "--bare",
        "-i",
        "--injectclaims",
        "-np",
        "--noproxy",
        "-nr",
        "--noredir",
        "-T",
        "--tamper",
        "-I",
        "--inject",
        "-C",
        "--crack",
        "-V",
        "--verify",
        "-v",
        "--verbose",
    }
)


def strip_ansi(text: str) -> str:
    return ANSI_ESCAPE_RE.sub("", text or "")


def _b64url_decode_json(segment: str) -> dict[str, Any]:
    raw = segment.strip()
    if not raw:
        return {}
    padded = raw + "=" * ((4 - len(raw) % 4) % 4)
    try:
        decoded = base64.urlsafe_b64decode(padded.encode("ascii"))
        obj = json.loads(decoded.decode("utf-8", errors="replace"))
        return obj if isinstance(obj, dict) else {}
    except Exception:
        return {}


def decode_jwt_parts(token: str) -> tuple[dict[str, Any], dict[str, Any], str]:
    """Deterministically decode a JWT's header, payload, and raw signature segment."""
    parts = token.strip().split(".")
    if len(parts) != 3:
        return {}, {}, ""
    return _b64url_decode_json(parts[0]), _b64url_decode_json(parts[1]), parts[2]


def _extract_jwt_from_obj(obj: Any) -> str:
    """Recursively locate the first JWT string inside a session vault JSON structure."""
    if isinstance(obj, str):
        m = JWT_TOKEN_RE.search(obj)
        return m.group(1) if m else ""
    if isinstance(obj, dict):
        # Prioritize explicit token/authorization keys first.
        for key in ("jwt", "access_token", "bearer_token", "token", "Authorization", "authorization"):
            if key in obj:
                found = _extract_jwt_from_obj(obj[key])
                if found:
                    return found
        for val in obj.values():
            found = _extract_jwt_from_obj(val)
            if found:
                return found
    if isinstance(obj, list):
        for item in obj:
            found = _extract_jwt_from_obj(item)
            if found:
                return found
    return ""


def load_jwt_from_session(session_file: Path | str, account: str = "account_a") -> str:
    """Extract a JWT for ``account`` from a mission session vault file if present."""
    path = Path(session_file).expanduser()
    if not path.is_file():
        return ""
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return ""
    if not isinstance(data, dict):
        return ""

    # Support {"accounts": {"account_a": ...}}, {"account_a": ...}, or flat session JSON.
    accounts = data.get("accounts")
    if isinstance(accounts, dict) and account in accounts:
        tok = _extract_jwt_from_obj(accounts[account])
        if tok:
            return tok
    if account in data:
        tok = _extract_jwt_from_obj(data[account])
        if tok:
            return tok
    identities = data.get("identities")
    if isinstance(identities, list):
        for entry in identities:
            if isinstance(entry, dict) and str(entry.get("label", "")).lower() == account.lower():
                tok = _extract_jwt_from_obj(entry)
                if tok:
                    return tok
    return _extract_jwt_from_obj(data)


def _redact_token(token: str) -> str:
    """Compact non-secret preview of a JWT for summaries."""
    parts = token.split(".")
    if len(parts) != 3:
        return token[:24]
    sig_state = f"sig:{len(parts[2])}ch" if parts[2] else "unsigned"
    return f"{parts[0][:12]}...{parts[1][:12]}...({sig_state})"


def _audit_decoded_jwt(header: dict[str, Any], payload: dict[str, Any]) -> tuple[list[dict[str, Any]], list[str]]:
    """Inspect decoded JWT header and payload for static configuration risks."""
    findings: list[dict[str, Any]] = []
    notes: list[str] = []

    alg = str(header.get("alg", "")).strip()
    if alg.lower() == "none":
        findings.append(
            {
                "verifier_type": "jwt_config_audit",
                "title": "JWT uses unsecured 'alg: none' header",
                "severity": "HIGH",
                "cve_cwe": "CWE-347",
                "proof_summary": "Decoded JWT header specifies alg='none', disabling cryptographic signature verification.",
            }
        )
    elif alg.upper().startswith(("RS", "ES", "PS")):
        notes.append(f"Asymmetric algorithm '{alg}' detected: candidate for algorithm confusion (RS/ES->HS) and JWKS/kid audit.")
    elif alg.upper().startswith("HS"):
        notes.append(f"Symmetric HMAC algorithm '{alg}' detected: candidate for weak signing secret audit (-C -d).")

    for hdr_key, risk_note in (
        ("kid", "Header contains 'kid' (Key ID): check for path traversal, SQLi, or command injection in key lookup."),
        ("jku", "Header contains 'jku' (JWK Set URL): check for URL allowlist bypass or SSRF."),
        ("x5u", "Header contains 'x5u' (X.509 URL): check for untrusted certificate URL resolution."),
        ("jwk", "Header embeds inline 'jwk' public key: check whether server trusts caller-supplied key material."),
    ):
        if hdr_key in header:
            notes.append(risk_note)
            if hdr_key in ("jku", "x5u", "jwk"):
                findings.append(
                    {
                        "verifier_type": "jwt_config_audit",
                        "title": f"JWT header exposes key-source parameter '{hdr_key}'",
                        "severity": "MEDIUM",
                        "cve_cwe": "CWE-347",
                        "proof_summary": f"Decoded JWT header includes '{hdr_key}', requiring verification that untrusted key sources are rejected.",
                    }
                )

    if payload and "exp" not in payload:
        notes.append("JWT payload omits 'exp' (expiration) claim: tokens may remain valid indefinitely.")

    priv_claims = [k for k in ("role", "roles", "admin", "is_admin", "scope", "permissions", "tier") if k in payload]
    if priv_claims:
        notes.append(f"Authorization-bearing claims present in payload: {', '.join(priv_claims)}.")

    return findings, notes


class JwtToolAdapter(ToolAdapter):
    """First-class adapter for ``jwt_tool.py``."""

    name = "jwt_tool"
    aliases = ("jwt", "jwt_audit", "jwt-tool")
    layer = "auth_jwt"
    default_risk = RiskLevel.LOW
    binary_name = "jwt_tool.py"

    def _resolve_script_and_python(self, tools_root: Path | None = None) -> tuple[str, Path | None]:
        root = (tools_root or Path("~/.tools")).expanduser()
        script = root / "src" / "jwt_tool" / "jwt_tool.py"
        if not script.is_file():
            found = shutil.which("jwt_tool.py") or shutil.which("jwt_tool")
            script = Path(found) if found else script

        py_candidates = (
            root / "src" / "jwt_tool" / ".venv" / "bin" / "python",
            root / "src" / "jwt_tool" / ".venv" / "bin" / "python3",
            root / "venvs" / "jwt_tool" / "bin" / "python",
            root / "venvs" / "jwt_tool" / "bin" / "python3",
        )
        py_bin = next((str(p) for p in py_candidates if p.is_file() and os.access(p, os.X_OK)), "")
        if not py_bin:
            py_bin = shutil.which("python3") or sys.executable
        return py_bin, script if script.is_file() else None

    def resolve_binary(self, tools_root: Path | None = None) -> list[str]:
        py_bin, script = self._resolve_script_and_python(tools_root)
        if script is not None:
            return [py_bin, str(script)]
        return [py_bin, str((tools_root or Path("~/.tools")).expanduser() / "src" / "jwt_tool" / "jwt_tool.py")]

    def binary_available(self, tools_root: Path | None = None) -> bool:
        py_bin, script = self._resolve_script_and_python(tools_root)
        if script is None:
            return False
        ok, _cmd, _out, _err = probe_executable([py_bin, str(script)], probe_flags=("--help",))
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

        token = ""
        target_url = ""
        session_file = env.get("BH_SESSION_FILE", "").strip()
        account = "account_a"
        clean_flags: list[str] = []

        # Inspect target: could be a raw JWT or a target URL.
        if target:
            m_jwt = JWT_TOKEN_RE.search(target)
            if m_jwt and not URL_RE.match(target.strip()):
                token = m_jwt.group(1)
            elif URL_RE.match(target.strip()):
                target_url = target.strip()

        i = 0
        while i < len(args):
            tok = str(args[i]).strip()
            if not tok:
                i += 1
                continue

            if tok in ("--token", "--jwt") and i + 1 < len(args):
                token = str(args[i + 1]).strip()
                i += 2
                continue
            if tok.startswith(("--token=", "--jwt=")):
                token = tok.split("=", 1)[1].strip()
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

            mapped = _FLAG_ALIASES.get(tok, tok)
            if mapped in _VALUE_FLAGS and i + 1 < len(args):
                val = str(args[i + 1])
                if mapped in ("-t", "--targeturl"):
                    target_url = val
                else:
                    clean_flags.extend([mapped, val])
                i += 2
                continue
            if mapped in _BOOL_FLAGS:
                clean_flags.append(mapped)
                i += 1
                continue
            if JWT_TOKEN_RE.fullmatch(tok) and not token:
                token = tok
                i += 1
                continue
            if URL_RE.match(tok) and not target_url:
                target_url = tok
                i += 1
                continue
            if tok.startswith("-"):
                # Drop unknown LLM-invented flags cleanly.
                if i + 1 < len(args) and not str(args[i + 1]).startswith("-"):
                    i += 2
                else:
                    i += 1
                continue
            i += 1

        if not token and session_file:
            token = load_jwt_from_session(session_file, account=account)

        cmd = list(base_cmd)
        if token:
            cmd.append(token)
        if target_url:
            cmd.extend(["-t", target_url])
            if "-rh" not in clean_flags and "--headers" not in clean_flags and "-rc" not in clean_flags and token:
                clean_flags.extend(["-rh", f"Authorization: Bearer {token}"])
            if "-rt" not in clean_flags and "--rate" not in clean_flags:
                clean_flags.extend(["-rt", "5"])
        if "-np" not in clean_flags and "--noproxy" not in clean_flags:
            clean_flags.append("-np")

        cmd.extend(clean_flags)
        return cmd, env

    def to_stealth_args(self, args: list[str]) -> list[str]:
        out: list[str] = []
        skip_next = False
        for i, tok in enumerate(args):
            if skip_next:
                skip_next = False
                continue
            if tok in ("-rt", "--rate", "--rate-limit", "--rps"):
                skip_next = i + 1 < len(args)
                continue
            out.append(tok)
        out.extend(["-rt", "1"])
        return out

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
        clean_out = strip_ansi(stdout)
        clean_err = strip_ansi(stderr)
        # jwt_tool.py exits 1 even after a clean decode/audit output.
        if exit_code == 1 and not timed_out and ("Decoded Token Values:" in clean_out or "Original JWT:" in clean_out):
            err_kind = ""
        else:
            err_kind = self.classify_error(exit_code, clean_out, clean_err, timed_out=timed_out)

        # Locate the original input JWT from target/args if present.
        input_token = ""
        for cand in [target, *args]:
            m = JWT_TOKEN_RE.search(str(cand))
            if m:
                input_token = m.group(1)
                break

        # Collect all JWT tokens mentioned in output (original + modified test tokens).
        all_output_tokens = list(dict.fromkeys(JWT_TOKEN_RE.findall(clean_out)))
        if not input_token and all_output_tokens:
            input_token = all_output_tokens[0]
        modified_tokens = [tok for tok in all_output_tokens if tok != input_token][:20]

        header, payload, sig = decode_jwt_parts(input_token) if input_token else ({}, {}, "")
        candidate_findings: list[dict[str, Any]] = []
        audit_notes: list[str] = []

        if header or payload:
            static_findings, static_notes = _audit_decoded_jwt(header, payload)
            for f in static_findings:
                f.setdefault("affected_asset", target or _redact_token(input_token))
                candidate_findings.append(f)
            audit_notes.extend(static_notes)

        # Check for cracked weak signing secrets.
        for m in CRACKED_SECRET_RE.finditer(clean_out):
            matched_secret = (m.group(1) or m.group(2) or "").strip()
            candidate_findings.append(
                {
                    "verifier_type": "jwt_weak_secret",
                    "title": "JWT signed with weak/guessable HMAC secret",
                    "severity": "CRITICAL",
                    "cve_cwe": "CWE-798",
                    "affected_asset": target or _redact_token(input_token),
                    "secret_length": len(matched_secret),
                    "proof_summary": (
                        f"jwt_tool recovered the JWT HMAC signing secret (length={len(matched_secret)} chars, "
                        "value redacted from summary)."
                    ),
                }
            )

        # Check for live acceptance of tampered / alg:none / forged tokens.
        accepted_lines = [ln.strip() for ln in clean_out.splitlines() if ACCEPTED_TEST_RE.search(ln)]
        if accepted_lines:
            candidate_findings.append(
                {
                    "verifier_type": "jwt_auth_bypass",
                    "title": "Target accepted tampered or unverified JWT",
                    "severity": "HIGH",
                    "cve_cwe": "CWE-347",
                    "affected_asset": target or _redact_token(input_token),
                    "proof_summary": f"jwt_tool observed target acceptance during token manipulation: {accepted_lines[0][:220]}",
                }
            )

        signals: dict[str, Any] = {
            "jwt_detected": bool(input_token),
            "jwt_preview": _redact_token(input_token) if input_token else "",
            "jwt_header": header,
            "jwt_payload_keys": sorted(payload.keys()),
            "jwt_alg": str(header.get("alg", "")),
            "jwt_signed": bool(sig),
            "audit_notes": audit_notes,
            "modified_tokens_count": len(modified_tokens),
            "modified_tokens": modified_tokens,
            "accepted_probe_lines": accepted_lines[:10],
        }

        summary = (
            f"jwt_tool analyzed token (alg={header.get('alg', 'unknown')}, "
            f"findings={len(candidate_findings)}, modified_tokens={len(modified_tokens)}) "
            f"in {duration_s:.1f}s."
        )
        return StructuredToolResult(
            tool_name=self.name,
            target=target,
            args=args,
            exit_code=exit_code,
            duration_s=duration_s,
            raw_stdout=clean_out,
            raw_stderr=clean_err,
            candidate_findings=candidate_findings,
            signals=signals,
            error_kind=err_kind,
            summary_text=summary,
        )
