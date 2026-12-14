"""Playwright Stateful SPA Crawler & optional local-browser-agent ToolAdapter (TASK-11)."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from harness.adapters.base import ToolAdapter
from harness.models import RiskLevel, StructuredToolResult
from harness.tools.browser_crawler import (
    resolve_browser_executable,
    resolve_local_browser_agent_dir,
    resolve_playwright_python,
)


class BrowserCrawlerAdapter(ToolAdapter):
    """Drives modern SPAs through mitmproxy via Playwright (or optional local-browser-agent)."""

    name = "browser_crawler"
    aliases = ("playwright_crawler", "spa_crawler", "browser", "playwright")
    layer = "web_spa"
    default_risk = RiskLevel.LOW
    binary_name = "playwright"

    ALLOWED_VALUE_FLAGS: tuple[str, ...] = (
        "--mission-id",
        "--mission-dir",
        "--account",
        "--proxy-url",
        "--max-pages",
        "--max-clicks",
        "--rate-limit-ms",
        "--timeout-ms",
        "--mode",
        "--prompt",
    )
    ALLOWED_BOOL_FLAGS: tuple[str, ...] = (
        "--no-proxy",
        "--headed",
        "--no-api-graph",
    )

    def binary_available(self, tools_root: Path | None = None) -> bool:
        return resolve_playwright_python() is not None and resolve_browser_executable() is not None

    def to_stealth_args(self, args: list[str]) -> list[str]:
        out = [a for a in args]
        if "--rate-limit-ms" not in out:
            out.extend(["--rate-limit-ms", "750"])
        if "--max-clicks" not in out:
            out.extend(["--max-clicks", "6"])
        return out

    def build_command(
        self,
        target: str,
        args: list[str],
        *,
        tools_root: Path | None = None,
        env_overrides: dict[str, str] | None = None,
    ) -> tuple[list[str], dict[str, str]]:
        mode = "crawl"
        ai_prompt = ""
        crawl_target = target
        base_host = (urlparse(target).hostname or "").lower() if "://" in target else ""
        clean: list[str] = []
        i = 0
        while i < len(args):
            tok = str(args[i]).strip()
            low = tok.lower()
            if low == "--mode" and i + 1 < len(args):
                mode = str(args[i + 1]).strip().lower()
                i += 2
                continue
            if low.startswith("--mode="):
                mode = low.split("=", 1)[1].strip()
                i += 1
                continue
            if low == "--prompt" and i + 1 < len(args):
                ai_prompt = str(args[i + 1])
                i += 2
                continue
            if low in ("--url", "--target", "-u"):
                if i + 1 < len(args) and not str(args[i + 1]).startswith("-"):
                    cand_url = str(args[i + 1]).strip()
                    cand_host = (urlparse(cand_url).hostname or "").lower() if "://" in cand_url else ""
                    if cand_url.startswith(("http://", "https://")) and (not base_host or cand_host == base_host):
                        crawl_target = cand_url
                    i += 2
                else:
                    i += 1
                continue
            if low in self.ALLOWED_BOOL_FLAGS:
                if low not in clean:
                    clean.append(low)
                i += 1
                continue
            if low in self.ALLOWED_VALUE_FLAGS and i + 1 < len(args):
                clean.extend([low, str(args[i + 1])])
                i += 2
                continue
            if any(low.startswith(f + "=") for f in self.ALLOWED_VALUE_FLAGS):
                clean.append(tok)
                i += 1
                continue
            if tok.startswith("-"):
                i += 2 if (i + 1 < len(args) and not str(args[i + 1]).startswith("-")) else 1
                continue
            i += 1

        env = dict(os.environ)
        if env_overrides:
            env.update(env_overrides)

        # Optional AI-driven multi-step UI mode backed by michalkonik/local-browser-agent
        if mode == "ai_agent":
            lba_dir = resolve_local_browser_agent_dir()
            if lba_dir is not None:
                lba_py = lba_dir / ".venv" / "bin" / "python"
                task_text = ai_prompt or f"Explore {crawl_target} safely, map navigation routes and visible forms, and report discovered flows."
                cmd = [str(lba_py), "-m", "browser_agent", "run", "--url", crawl_target, "--human", "auto", task_text]
                env["PYTHONPATH"] = str(lba_dir) + (f":{env['PYTHONPATH']}" if env.get("PYTHONPATH") else "")
                return cmd, env

        cmd = [sys.executable, "-m", "harness.tools.browser_crawler", "crawl", crawl_target, *clean]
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
        err_cls = self.classify_error(exit_code, stdout, stderr, timed_out)
        parsed: dict[str, Any] = {}
        raw = (stdout or "").strip()
        if raw:
            # Handle JSON emitted on stdout (possibly after log lines)
            idx = raw.find("{")
            if idx >= 0:
                try:
                    obj = json.loads(raw[idx:])
                    if isinstance(obj, dict):
                        parsed = obj
                except ValueError:
                    parsed = {}

        if not parsed:
            summary = (stderr or stdout or "browser_crawler produced no structured output").strip()[:300]
            return StructuredToolResult(
                tool_name=self.name,
                target=target,
                args=args,
                exit_code=exit_code,
                duration_s=duration_s,
                raw_stdout=(stdout or "")[:2000],
                raw_stderr=(stderr or "")[:2000],
                error_kind=err_cls or ("TOOL_CRASH" if exit_code != 0 else ""),
                summary_text=summary,
                signals={"raw": raw[:2000]},
            )

        stats = parsed.get("stats") or {}
        visited = parsed.get("visited_urls") or []
        scripts = parsed.get("script_urls") or []
        xhrs = parsed.get("xhr_requests") or []
        skipped = parsed.get("skipped_destructive") or []
        api_graph = parsed.get("api_graph") or {}
        a11y = parsed.get("a11y_summaries") or []

        # Detect anti-bot / WAF challenge interstitials (Vercel Security Checkpoint, Cloudflare
        # Turnstile / Managed Challenge, Akamai Bot Manager, etc.) so the orchestrator stops
        # retrying headless Chromium and asks the operator for a real browser session handoff.
        waf_markers = (
            "/.well-known/vercel/security/",
            "request-challenge",
            "challenge.v2.min.js",
            "cdn-cgi/challenge-platform",
            "cf-turnstile",
            "vercel security checkpoint",
            "website owner? click here to fix",
            "checking your browser",
            "attention required! | cloudflare",
            "datadome",
            "captcha-delivery.com",
            "wdctx",
            "no-js-code",
            "you have been blocked",  # Allegro anti-bot block page
        )
        blob = json.dumps({"scripts": scripts, "xhrs": xhrs, "a11y": a11y}, default=str).lower()
        waf_challenge = any(m in blob for m in waf_markers) or any(
            isinstance(xr, dict) and int(xr.get("status") or 0) in (403, 429, 708) and "challenge" in str(xr.get("url") or "").lower()
            for xr in xhrs
        )

        discovered_endpoints: list[str] = []
        seen_ep: set[str] = set()
        if not waf_challenge:
            for xr in xhrs:
                if isinstance(xr, dict):
                    ep = f"{xr.get('method', 'GET')} {xr.get('url', '')}".strip()
                    if ep and ep not in seen_ep:
                        seen_ep.add(ep)
                        discovered_endpoints.append(ep)

        if waf_challenge and not err_cls:
            err_cls = "RATE_LIMITED"

        if waf_challenge:
            summary = (
                f"SPA crawl blocked by anti-bot/WAF challenge on {target} "
                f"(0 app routes reached; {len(xhrs)} challenge request(s) observed). "
                "Headless browser cannot pass this checkpoint — import an authenticated browser session "
                "via the Sessions UI or pivot to static JS bundle reverse-engineering (js_reverse)."
            )
        else:
            summary = (
                f"SPA crawl visited {stats.get('pages_visited', len(visited))} page(s), "
                f"captured {stats.get('xhr_captured', len(xhrs))} XHR/Fetch request(s), "
                f"{stats.get('scripts_discovered', len(scripts))} script URL(s), "
                f"clicked {stats.get('elements_clicked', 0)} safe element(s), "
                f"skipped {stats.get('destructive_skipped', len(skipped))} destructive button(s)."
            )
            if api_graph.get("endpoints_upserted"):
                summary += f" API graph: {api_graph['endpoints_upserted']} endpoint(s), {api_graph.get('identifiers_harvested', 0)} ID(s)."

        return StructuredToolResult(
            tool_name=self.name,
            target=target,
            args=args,
            exit_code=exit_code,
            duration_s=duration_s,
            raw_stdout=raw[:2000],
            raw_stderr=(stderr or "")[:2000],
            artifact_path=str(parsed.get("artifact_path") or ""),
            discovered_endpoints=discovered_endpoints[:100],
            error_kind=err_cls,
            summary_text=summary,
            signals={
                "stats": stats,
                "visited_urls": visited[:50],
                "script_urls": scripts[:100],
                "skipped_destructive": skipped[:50],
                "api_graph": api_graph,
                "errors": parsed.get("errors") or [],
                "waf_challenge": waf_challenge,
                "waf_challenge_detected": waf_challenge,
                "operator_action_needed": "import_browser_session" if waf_challenge else "",
            },
        )
