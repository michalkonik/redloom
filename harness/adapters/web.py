"""Web, API, Nuclei, SQLi, XSS, CMDi, and native HTTP diff probe adapters."""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path
from typing import Any

from harness.adapters.base import ToolAdapter
from harness.models import RiskLevel, StructuredToolResult


class NucleiAdapter(ToolAdapter):
    name = "nuclei"
    layer = "web_cve"
    default_risk = RiskLevel.LOW
    binary_name = "nuclei"

    TEXT_MATCH_RE = re.compile(r"^\[(?P<tid>[^\]]+)\]\s+\[(?P<proto>[^\]]+)\]\s+\[(?P<sev>[^\]]+)\]\s+(?P<matched>.+)$")

    def to_stealth_args(self, args: list[str]) -> list[str]:
        return ["-rl", "5", "-c", "2", *args]

    def build_command(
        self,
        target: str,
        args: list[str],
        *,
        tools_root: Path | None = None,
        env_overrides: dict[str, str] | None = None,
    ) -> tuple[list[str], dict[str, str]]:
        """Nuclei requires -u <target> (ignores bare positional URLs) and -jsonl (v3 removed -json).

        Also translates unsupported generic ``--stealth`` / ``-stealth`` flags into
        nuclei's native rate-limit / concurrency flags so nuclei never exits 2.
        """
        normalized_args: list[str] = []
        wants_stealth = False
        for a in args:
            if a in ("--stealth", "-stealth"):
                wants_stealth = True
                continue
            normalized_args.append("-jsonl" if a in ("-json", "--json") else a)
        if wants_stealth:
            if "-rl" not in normalized_args and "-rate-limit" not in normalized_args:
                normalized_args = ["-rl", "2", *normalized_args]
            if "-c" not in normalized_args and "-concurrency" not in normalized_args:
                normalized_args = ["-c", "2", *normalized_args]
        cmd = self.resolve_binary(tools_root) + normalized_args
        has_target_flag = any(a in ("-u", "-target", "-l", "-list") for a in normalized_args)
        if target and not has_target_flag:
            cmd.extend(["-u", target])
        env = dict(os.environ)
        if env_overrides:
            env.update(env_overrides)
        return cmd, env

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
        err_kind = self.classify_error(exit_code, stdout, stderr, timed_out=timed_out)
        candidates: list[dict[str, Any]] = []
        endpoints: list[str] = []

        for raw_line in stdout.splitlines():
            line = raw_line.strip()
            if not line:
                continue
            # Prefer JSONL output (-jsonl)
            if line.startswith("{"):
                try:
                    obj = json.loads(line)
                    info = obj.get("info") or {}
                    tid = str(obj.get("template-id", obj.get("templateID", "nuclei-match")))
                    sev = str(info.get("severity", "medium")).upper()
                    matched = str(obj.get("matched-at", target))
                    endpoints.append(matched)
                    cve_match = re.search(r"CVE-\d{4}-\d{4,7}", tid + " " + json.dumps(info), re.IGNORECASE)
                    candidates.append(
                        {
                            "verifier_type": "cve_kev_match",
                            "title": str(info.get("name", tid)),
                            "severity": sev if sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO") else "MEDIUM",
                            "cve_cwe": cve_match.group(0).upper() if cve_match else tid,
                            "affected_asset": matched,
                            "proof_summary": f"Nuclei template '{tid}' matched deterministically at {matched}.",
                            "template_id": tid,
                        }
                    )
                    continue
                except json.JSONDecodeError:
                    pass

            m = self.TEXT_MATCH_RE.match(line)
            if m:
                tid = m.group("tid")
                sev = m.group("sev").upper()
                matched = m.group("matched").strip()
                endpoints.append(matched)
                cve_match = re.search(r"CVE-\d{4}-\d{4,7}", tid, re.IGNORECASE)
                candidates.append(
                    {
                        "verifier_type": "cve_kev_match",
                        "title": f"Nuclei match: {tid}",
                        "severity": sev if sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO") else "MEDIUM",
                        "cve_cwe": cve_match.group(0).upper() if cve_match else tid,
                        "affected_asset": matched,
                        "proof_summary": f"Nuclei template '{tid}' matched at {matched}.",
                        "template_id": tid,
                    }
                )

        return StructuredToolResult(
            tool_name=self.name,
            target=target,
            args=args,
            exit_code=exit_code,
            duration_s=duration_s,
            raw_stdout=stdout,
            raw_stderr=stderr,
            discovered_endpoints=sorted(set(endpoints)),
            candidate_findings=candidates,
            signals={"matches": len(candidates)},
            error_kind=err_kind,
            summary_text=f"nuclei produced {len(candidates)} match(es) on {target} in {duration_s:.1f}s.",
        )


class ReconWebAdapter(ToolAdapter):
    name = "httpx"
    aliases = ()
    layer = "web_recon"
    default_risk = RiskLevel.LOW
    binary_name = "httpx"

    URL_RE = re.compile(r"https?://[^\s\]\"'<>]+")
    PARAM_RE = re.compile(r"[?&]([a-zA-Z0-9_\-]{1,40})=")

    def to_stealth_args(self, args: list[str]) -> list[str]:
        return ["-rl", "3", *args]

    def build_command(
        self,
        target: str,
        args: list[str],
        *,
        tools_root: Path | None = None,
        env_overrides: dict[str, str] | None = None,
    ) -> tuple[list[str], dict[str, str]]:
        # Rewrite common LLM-invented httpx flags (e.g. `-tls` -> `-tls-grab`)
        norm_args = ["-tls-grab" if a == "-tls" else a for a in args]
        cmd = self.resolve_binary(tools_root) + norm_args
        has_u = any(a in ("-u", "-l", "-d") for a in norm_args)
        if target and not has_u and target not in norm_args:
            cmd.extend(["-u", target])
        env = dict(os.environ)
        if env_overrides:
            env.update(env_overrides)
        return cmd, env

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
        err_kind = self.classify_error(exit_code, stdout, stderr, timed_out=timed_out)
        urls_set: set[str] = set()
        params_set: set[str] = set(self.PARAM_RE.findall(stdout))
        assets: list[dict[str, Any]] = []
        seen_asset_ids: set[str] = set()
        detected_tech: list[str] = []
        waf_vendor = ""
        status_codes: list[int] = []
        waf_keywords = (
            "datadome",
            "cloudflare",
            "akamai",
            "aws waf",
            "imperva",
            "incapsula",
            "sucuri",
            "perimeterx",
            "vercel",
            "ddos-guard",
            "wallarm",
            "modsecurity",
            "f5 big-ip",
            "barracuda",
            "fortiweb",
        )

        # Parse JSONL output from `httpx -json` so tech/WAF/IP/status_code are preserved
        for raw_line in stdout.splitlines():
            line = raw_line.strip()
            if not line.startswith("{"):
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(obj, dict):
                continue
            u = str(obj.get("url") or obj.get("input") or "").strip()
            if u.startswith(("http://", "https://")):
                urls_set.add(u)
            sc = obj.get("status_code")
            if isinstance(sc, int):
                status_codes.append(sc)
            raw_tech = obj.get("tech") or obj.get("technologies") or []
            tech_list = [str(t).strip() for t in raw_tech if str(t).strip()]
            for t in tech_list:
                if t not in detected_tech:
                    detected_tech.append(t)
                if not waf_vendor and any(wk in t.lower() for wk in waf_keywords):
                    waf_vendor = t
            ip_v4 = ""
            ip_v6 = ""
            a_recs = obj.get("a") or []
            aaaa_recs = obj.get("aaaa") or []
            if isinstance(a_recs, list) and a_recs:
                ip_v4 = str(a_recs[0])
            elif obj.get("host_ip") and ":" not in str(obj.get("host_ip")):
                ip_v4 = str(obj.get("host_ip"))
            if isinstance(aaaa_recs, list) and aaaa_recs:
                ip_v6 = str(aaaa_recs[0])
            ports_list: list[dict[str, Any]] = []
            if obj.get("port"):
                try:
                    ports_list.append({"port": int(obj["port"]), "service": str(obj.get("scheme") or "http")})
                except (TypeError, ValueError):
                    pass
            asset_id = u or target
            if asset_id and asset_id not in seen_asset_ids:
                seen_asset_ids.add(asset_id)
                assets.append(
                    {
                        "type": "web_endpoint",
                        "identifier": asset_id,
                        "ip_v4": ip_v4,
                        "ip_v6": ip_v6,
                        "ports": ports_list,
                        "tech_stack": tech_list,
                    }
                )

        # Fallback regex extraction for non-JSON lines
        for u in self.URL_RE.findall(stdout):
            urls_set.add(u)
        urls = sorted(urls_set)
        params = sorted(params_set)
        for u in urls[:50]:
            if u not in seen_asset_ids:
                seen_asset_ids.add(u)
                assets.append({"type": "web_endpoint", "identifier": u, "ports": [], "tech_stack": []})

        signals: dict[str, Any] = {"urls_found": len(urls), "params_found": len(params)}
        if detected_tech:
            signals["tech"] = detected_tech
        if waf_vendor:
            signals["waf"] = waf_vendor
        if status_codes:
            signals["status_codes"] = status_codes

        return StructuredToolResult(
            tool_name=self.name,
            target=target,
            args=args,
            exit_code=exit_code,
            duration_s=duration_s,
            raw_stdout=stdout,
            raw_stderr=stderr,
            discovered_assets=assets,
            discovered_endpoints=urls,
            discovered_params=params,
            signals=signals,
            error_kind=err_kind,
            summary_text=f"{self.name} discovered {len(urls)} endpoint(s) and {len(params)} parameter(s).",
        )


class SqlmapAdapter(ToolAdapter):
    name = "sqlmap"
    layer = "web_sqli"
    default_risk = RiskLevel.INTRUSIVE
    binary_name = "sqlmap"

    PARAM_VULN_RE = re.compile(r"Parameter:\s+([^\s]+)\s+\(([^)]+)\).*?(?:is vulnerable|Type:)", re.IGNORECASE | re.DOTALL)
    BANNER_RE = re.compile(r"(?:back-end DBMS|banner):\s*['\"]?([^\r\n'\"]+)", re.IGNORECASE)

    def to_stealth_args(self, args: list[str]) -> list[str]:
        return ["--delay=2", "--threads=1", *args]

    def build_command(
        self,
        target: str,
        args: list[str],
        *,
        tools_root: Path | None = None,
        env_overrides: dict[str, str] | None = None,
    ) -> tuple[list[str], dict[str, str]]:
        cmd = self.resolve_binary(tools_root) + list(args)
        if target and "-u" not in args and "--url" not in args:
            cmd.extend(["-u", target])
        if "--batch" not in cmd:
            cmd.append("--batch")
        env = dict(os.environ)
        if env_overrides:
            env.update(env_overrides)
        return cmd, env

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
        err_kind = self.classify_error(exit_code, stdout, stderr, timed_out=timed_out)
        candidates: list[dict[str, Any]] = []
        injectable = (
            "is vulnerable" in stdout.lower()
            or "sqlmap identified the following injection point" in stdout.lower()
        )
        banner_m = self.BANNER_RE.search(stdout)
        dbms_banner = banner_m.group(1).strip() if banner_m else ""
        param_m = self.PARAM_VULN_RE.search(stdout)
        param_name = param_m.group(1) if param_m else "unknown"

        if injectable:
            candidates.append(
                {
                    "verifier_type": "sqli_data_read",
                    "title": f"Confirmed SQL Injection on parameter '{param_name}'",
                    "severity": "CRITICAL",
                    "cve_cwe": "CWE-89",
                    "affected_asset": target,
                    "parameter": param_name,
                    "dbms_banner": dbms_banner,
                    "proof_summary": (
                        f"sqlmap deterministically confirmed SQLi on '{param_name}' at {target}"
                        + (f" (DBMS: {dbms_banner})" if dbms_banner else "")
                    ),
                }
            )
        return StructuredToolResult(
            tool_name=self.name,
            target=target,
            args=args,
            exit_code=exit_code,
            duration_s=duration_s,
            raw_stdout=stdout,
            raw_stderr=stderr,
            discovered_params=[param_name] if injectable else [],
            candidate_findings=candidates,
            signals={"injectable": injectable, "dbms_banner": dbms_banner},
            error_kind=err_kind,
            summary_text=f"sqlmap injectable={injectable} dbms='{dbms_banner}' on {target}.",
        )


class HttpProbeAdapter(ToolAdapter):
    """Built-in safe Python HTTP probe adapter (works natively without external binaries).

    Supports deterministic recon, auth-bypass diffing, IDOR verification, and safe read-only SQLi probes
    for local lab testing and fast HTTP verification.
    """

    name = "http_probe"
    aliases = ()
    layer = "web_probe"
    default_risk = RiskLevel.LOW
    binary_name = "python3"

    def binary_available(self, tools_root: Path | None = None) -> bool:
        return True  # runs on the harness interpreter itself; always available.

    def to_stealth_args(self, args: list[str]) -> list[str]:
        out = list(args)
        if "--stealth" not in out:
            out.append("--stealth")
        return out

    _VALUE_FLAGS = frozenset(
        {"--mode", "--depth", "--attempt", "--step", "--timeout", "--method", "--header", "-H", "--data", "--body", "-d", "--path", "--endpoints"}
    )
    _BOOL_FLAGS = frozenset({"--stealth"})
    _KNOWN_MODES = frozenset({"recon", "idor", "idor_check", "sqli", "sqli_check", "auth_diff", "auth-diff", "api_enum"})

    def _sanitize_args(self, target: str, args: list[str]) -> tuple[list[str], bool]:
        """Normalize LLM-generated http_probe flags and detect whether a target URL is already supplied."""
        clean: list[str] = []
        has_url = False
        i = 0
        while i < len(args):
            tok = str(args[i]).strip()
            if not tok:
                i += 1
                continue
            low = tok.lower()
            if low in ("--url", "--target", "-u"):
                if i + 1 < len(args) and str(args[i + 1]).startswith(("http://", "https://")):
                    clean.append(str(args[i + 1]))
                    has_url = True
                    i += 2
                else:
                    i += 1
                continue
            if low in ("-H", "--header") and i + 1 < len(args):
                clean.extend(["--header", str(args[i + 1])])
                i += 2
                continue
            if low in ("-d", "--data", "--body") and i + 1 < len(args):
                clean.extend(["--data", str(args[i + 1])])
                i += 2
                continue
            if low in self._VALUE_FLAGS and i + 1 < len(args):
                clean.extend([low, str(args[i + 1])])
                i += 2
                continue
            if any(low.startswith(f + "=") for f in self._VALUE_FLAGS):
                flag_k, _, val_v = tok.partition("=")
                norm_k = "--data" if flag_k.lower() == "--body" else flag_k.lower()
                clean.extend([norm_k, val_v])
                i += 1
                continue
            if low in self._BOOL_FLAGS:
                if low not in clean:
                    clean.append(low)
                i += 1
                continue
            if tok.startswith(("http://", "https://")):
                # Comma-separated URLs in one token -> split into --endpoints + primary
                parts = [p.strip() for p in tok.split(",") if p.strip().startswith(("http://", "https://"))]
                if parts:
                    clean.append(parts[0])
                    if len(parts) > 1:
                        clean.extend(["--endpoints", ",".join(parts[1:])])
                    has_url = True
                i += 1
                continue
            if low in self._KNOWN_MODES and "--mode" not in clean:
                clean.extend(["--mode", low])
                i += 1
                continue
            if tok.startswith("/"):
                clean.extend(["--path", tok])
                i += 1
                continue
            # Drop unknown LLM-invented flags (and their immediate non-flag value if any) cleanly
            if tok.startswith("-"):
                if i + 1 < len(args) and not str(args[i + 1]).startswith("-") and not str(args[i + 1]).startswith(("http://", "https://")):
                    i += 2
                else:
                    i += 1
                continue
            i += 1
        return clean, has_url

    def build_command(
        self,
        target: str,
        args: list[str],
        *,
        tools_root: Path | None = None,
        env_overrides: dict[str, str] | None = None,
    ) -> tuple[list[str], dict[str, str]]:
        clean_args, has_url = self._sanitize_args(target, args)
        cmd = [sys.executable, "-m", "harness.tools.http_probe", *clean_args]
        if target and not has_url:
            cmd.append(target)
        env = dict(os.environ)
        if env_overrides:
            env.update(env_overrides)
        return cmd, env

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
        err_kind = self.classify_error(exit_code, stdout, stderr, timed_out=timed_out)
        endpoints: list[str] = []
        params: list[str] = []
        assets: list[dict[str, Any]] = []
        candidates: list[dict[str, Any]] = []
        signals: dict[str, Any] = {}

        try:
            data = json.loads(stdout)
            if isinstance(data, dict):
                endpoints = list(data.get("endpoints") or [])
                params = list(data.get("params") or [])
                assets = list(data.get("assets") or [])
                candidates = list(data.get("candidate_findings") or [])
                signals = dict(data.get("signals") or {})
                if data.get("status_code") == 429:
                    err_kind = "RATE_LIMITED"
                elif data.get("status_code") in (401, 403) and not candidates:
                    # Distinguish WAF / Bot-Challenge 403s (e.g. Vercel Security Checkpoint,
                    # Cloudflare Turnstile/JS challenge, Akamai/AWS WAF) from real app auth walls.
                    sig_blob = " ".join(
                        str(signals.get(k) or "")
                        for k in ("title", "waf_vendor", "body_excerpt", "server", "content_type")
                    ).lower()
                    raw_blob = f"{sig_blob} {stdout[:2000].lower()}"
                    waf_markers = (
                        "vercel security checkpoint",
                        "x-vercel-mitigated",
                        "just a moment",
                        "attention required! | cloudflare",
                        "cf-mitigated",
                        "challenge-platform",
                        "bot protection",
                        "datadome",
                        "incapsula",
                        "imperva",
                        "akamai",
                        "aws waf",
                        "perimeterx",
                        "ddos-guard",
                        "security checkpoint",
                        "you have been blocked",  # Allegro anti-bot block page
                    )
                    if data.get("status_code") == 403 and any(m in raw_blob for m in waf_markers):
                        err_kind = "RATE_LIMITED"
                        signals["waf_challenge"] = True
                    else:
                        err_kind = "AUTH_REQUIRED"
        except json.JSONDecodeError:
            pass

        return StructuredToolResult(
            tool_name=self.name,
            target=target,
            args=args,
            exit_code=exit_code,
            duration_s=duration_s,
            raw_stdout=stdout,
            raw_stderr=stderr,
            discovered_assets=assets,
            discovered_endpoints=endpoints,
            discovered_params=params,
            candidate_findings=candidates,
            signals=signals,
            error_kind=err_kind,
            summary_text=f"http_probe on {target}: {len(endpoints)} endpoint(s), {len(candidates)} candidate finding(s).",
        )
