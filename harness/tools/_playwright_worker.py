"""Zero-external-dependency Playwright worker for RedLoom (TASK-11).

This script runs inside whichever Python virtualenv has `playwright` installed
(for example `~/.tools/venvs/theharvester/bin/python` or `redloom/.venv/bin/python`).
Therefore it uses ONLY Python standard-library modules plus `playwright`.

Subcommands:
- `crawl --config-file <path>`:
    Autonomous headless (or headed) SPA crawler routed through `mitmproxy`.
    Enforces ScopeGuard allowlist, inspects accessibility snapshots, clicks safe
    navigation tabs/menus/modals, submits safe read-only filters, skips destructive
    buttons, and emits structured JSON (visited URLs, script URLs, XHR/Fetch/GraphQL
    requests, skipped destructive actions) with zero raw secret values.
- `assisted-login --config-file <path>`:
    Launches a headed Chromium window routed through `mitmproxy` for operator-assisted
    manual login ("Login Once" — respecting CAPTCHAs, 2FA, and SSO). Waits for a
    `capture.cmd` or `stop.cmd` signal in its private control directory, then exports
    Playwright `storage_state` (cookies + localStorage + sessionStorage) plus observed
    `Authorization`/CSRF headers to a `0600` JSON bundle.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import signal
import sys
import time
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlparse

# Default destructive button/action patterns that autonomous crawling must NEVER click.
DEFAULT_DESTRUCTIVE_PATTERNS: tuple[str, ...] = (
    r"\bdelete\b",
    r"\bremove\b",
    r"\bclose\s+account\b",
    r"\bdeactivate\b",
    r"\bterminate\b",
    r"\bcancel\s+(?:my\s+)?(?:subscription|plan|account|membership)\b",
    r"\bpurchase\b",
    r"\bbuy\s+now\b",
    r"\bpay\s+now\b",
    r"\bplace\s+(?:your\s+)?order\b",
    r"\bcomplete\s+(?:the\s+)?(?:order|purchase)\b",
    r"\bcheckout\b",
    r"\btransfer\b",
    r"\bwithdraw\b",
    r"\blog\s*out\b",
    r"\blogout\b",
    r"\bsign\s*out\b",
    r"\bsignout\b",
    r"\brevoke\b",
    r"\bpurge\b",
    r"\bdestroy\b",
    r"\bwipe\b",
    r"\breset\s+password\b",
)

DESTRUCTIVE_HREF_TOKENS: tuple[str, ...] = (
    "/logout",
    "/log-out",
    "/signout",
    "/sign-out",
    "/delete",
    "/remove",
    "/close-account",
    "/deactivate",
    "/purchase",
    "/checkout",
    "/transfer",
    "/withdraw",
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

CANONICAL_HEADER_NAMES: dict[str, str] = {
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

STATIC_ASSET_EXTS: tuple[str, ...] = (
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".svg",
    ".ico",
    ".webp",
    ".woff",
    ".woff2",
    ".ttf",
    ".eot",
    ".css",
    ".mp4",
    ".webm",
    ".pdf",
    ".zip",
)


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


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


def _extract_host(url_or_host: str) -> str:
    raw = (url_or_host or "").strip()
    if not raw:
        return ""
    if "://" in raw:
        return (urlparse(raw).hostname or "").lower()
    return raw.split("/")[0].split(":")[0].strip().lower()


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
    if parsed.scheme not in ("http", "https"):
        return False
    host = (parsed.hostname or "").lower()
    path = parsed.path or "/"
    if not host:
        return False

    for ex_host in policy.get("excluded_hosts") or []:
        if _host_matches(host, str(ex_host)):
            return False

    for ex_path in policy.get("excluded_paths") or []:
        ep = str(ex_path or "").strip()
        if ep and path.startswith(ep):
            return False

    allowed = False
    allowed_hosts: list[str] = []
    for h in policy.get("hosts") or []:
        eh = _extract_host(str(h))
        if eh:
            allowed_hosts.append(eh)
            if _host_matches(host, eh):
                allowed = True

    for u in policy.get("urls") or []:
        eu = _extract_host(str(u))
        if eu:
            allowed_hosts.append(eu)
            if _host_matches(host, eu):
                allowed = True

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

    # Protected third-party domains unless explicitly listed
    for prot in policy.get("protected_domains") or []:
        if _host_matches(host, str(prot)):
            if not any(_host_matches(host, ah) for ah in allowed_hosts):
                return False

    return True


def compile_destructive_patterns(extra_patterns: list[str] | None = None) -> list[re.Pattern[str]]:
    raw = list(DEFAULT_DESTRUCTIVE_PATTERNS)
    if extra_patterns:
        raw.extend(str(p) for p in extra_patterns if str(p).strip())
    compiled: list[re.Pattern[str]] = []
    for pat in raw:
        try:
            compiled.append(re.compile(pat, re.IGNORECASE))
        except re.error:
            continue
    return compiled


def is_destructive_element(
    label: str,
    *,
    href: str = "",
    attrs: dict[str, Any] | None = None,
    patterns: list[re.Pattern[str]] | None = None,
) -> tuple[bool, str]:
    """Return (True, reason) if clicking/submitting an element could be destructive."""
    compiled = patterns if patterns is not None else compile_destructive_patterns()
    parts = [label or ""]
    if attrs:
        for k in ("aria-label", "title", "name", "id", "data-action", "data-testid", "value", "class"):
            val = attrs.get(k)
            if val:
                parts.append(str(val))
    combined = " ".join(p.strip() for p in parts if p and str(p).strip())

    for pat in compiled:
        m = pat.search(combined)
        if m:
            return True, f"matched_pattern:{m.group(0)}"

    href_low = (href or "").strip().lower()
    for tok in DESTRUCTIVE_HREF_TOKENS:
        if tok in href_low:
            return True, f"destructive_href:{tok}"

    return False, ""


def _normalize_url(base_url: str, raw_href: str) -> str:
    href = (raw_href or "").strip()
    if not href or href.startswith(("javascript:", "mailto:", "tel:", "data:")):
        return ""
    if href.startswith("#/"):
        # Hash-routed SPA navigation
        parsed_base = urlparse(base_url)
        return f"{parsed_base.scheme}://{parsed_base.netloc}{parsed_base.path or '/'}{href}"
    if href == "#":
        return ""
    joined = urljoin(base_url, href)
    parsed = urlparse(joined)
    if parsed.scheme not in ("http", "https"):
        return ""
    # Strip pure anchor fragments (keep hash routes like #/settings)
    if parsed.fragment and not parsed.fragment.startswith("/"):
        joined = parsed._replace(fragment="").geturl()
    return joined


def _summarize_a11y_tree(page: Any) -> dict[str, Any]:
    """Capture a compact accessibility-tree summary (compatible across Playwright versions)."""
    try:
        acc = getattr(page, "accessibility", None)
        if acc is not None:
            snap = acc.snapshot(interesting_only=True)
            if isinstance(snap, dict):
                roles: dict[str, int] = {}
                interactive: list[dict[str, str]] = []

                def _walk(node: dict[str, Any], depth: int = 0) -> None:
                    if depth > 12:
                        return
                    role = str(node.get("role") or "")
                    name = str(node.get("name") or "").strip()
                    if role:
                        roles[role] = roles.get(role, 0) + 1
                    if role in ("button", "link", "tab", "menuitem", "textbox", "searchbox", "combobox") and name:
                        if len(interactive) < 40:
                            interactive.append({"role": role, "name": name[:120]})
                    for child in node.get("children") or []:
                        if isinstance(child, dict):
                            _walk(child, depth + 1)

                _walk(snap)
                return {"source": "playwright_a11y", "role_counts": roles, "interactive_sample": interactive}
    except Exception:
        pass

    # Fallback: DOM ARIA/semantic summary when accessibility.snapshot is unavailable
    try:
        data = page.evaluate(
            """() => {
                const roles = {};
                const interactive = [];
                const els = document.querySelectorAll('a, button, [role], input, select, textarea, nav');
                for (const el of els) {
                    const role = (el.getAttribute('role') || el.tagName || '').toLowerCase();
                    roles[role] = (roles[role] || 0) + 1;
                    const name = (el.getAttribute('aria-label') || el.innerText || el.value || el.title || '').trim();
                    if (interactive.length < 40 && name && ['a','button','tab','menuitem','input','textbox','searchbox'].includes(role)) {
                        interactive.push({role, name: name.slice(0, 120)});
                    }
                }
                return {source: 'dom_aria_fallback', role_counts: roles, interactive_sample: interactive};
            }"""
        )
        if isinstance(data, dict):
            return data
    except Exception:
        pass
    return {"source": "unavailable", "role_counts": {}, "interactive_sample": []}


def _collect_page_links_and_scripts(page: Any, base_url: str, policy: dict[str, Any]) -> tuple[list[str], list[str]]:
    """Extract in-scope links and script src URLs from the current DOM."""
    links: list[str] = []
    scripts: list[str] = []
    try:
        dom_data = page.evaluate(
            """() => {
                const hrefs = [];
                for (const a of document.querySelectorAll('a[href], [data-href], [data-route]')) {
                    const h = a.getAttribute('href') || a.getAttribute('data-href') || a.getAttribute('data-route') || '';
                    if (h) hrefs.push(h);
                }
                const srcs = [];
                for (const s of document.querySelectorAll('script[src], link[rel="modulepreload"][href]')) {
                    const src = s.getAttribute('src') || s.getAttribute('href') || '';
                    if (src) srcs.push(src);
                }
                return {hrefs, srcs};
            }"""
        )
    except Exception:
        return [], []

    seen_links: set[str] = set()
    for raw in dom_data.get("hrefs") or []:
        norm = _normalize_url(base_url, str(raw))
        if not norm or norm in seen_links:
            continue
        parsed = urlparse(norm)
        if any(parsed.path.lower().endswith(ext) for ext in STATIC_ASSET_EXTS):
            continue
        if is_url_in_scope(norm, policy):
            seen_links.add(norm)
            links.append(norm)

    seen_scripts: set[str] = set()
    for raw in dom_data.get("srcs") or []:
        norm = _normalize_url(base_url, str(raw))
        if norm and norm not in seen_scripts and is_url_in_scope(norm, policy):
            seen_scripts.add(norm)
            scripts.append(norm)

    return links, scripts


def _extract_interactive_candidates(page: Any) -> list[dict[str, Any]]:
    """Return visible interactive navigation/tab/menu/modal/button elements with metadata."""
    try:
        items = page.evaluate(
            """() => {
                const selector = [
                    '[role="tab"]',
                    '[role="menuitem"]',
                    '[aria-haspopup]',
                    'nav button',
                    'nav a[href^="#"]',
                    'button',
                    'input[type="button"]',
                    'input[type="submit"]',
                    '[data-bs-toggle]',
                    '[data-toggle]',
                    '[data-modal]'
                ].join(', ');
                const nodes = Array.from(document.querySelectorAll(selector));
                const seen = new Set();
                const out = [];
                for (let idx = 0; idx < nodes.length; idx++) {
                    const el = nodes[idx];
                    if (seen.has(el)) continue;
                    seen.add(el);
                    const rect = el.getBoundingClientRect();
                    const style = window.getComputedStyle(el);
                    if (rect.width <= 0 || rect.height <= 0 || style.display === 'none' || style.visibility === 'hidden') {
                        continue;
                    }
                    if (el.disabled) continue;
                    const label = (
                        el.getAttribute('aria-label') ||
                        el.innerText ||
                        el.value ||
                        el.getAttribute('title') ||
                        ''
                    ).replace(/\\s+/g, ' ').trim();
                    const tag = el.tagName.toLowerCase();
                    const role = (el.getAttribute('role') || tag).toLowerCase();
                    const href = el.getAttribute('href') || '';
                    const attrs = {
                        'aria-label': el.getAttribute('aria-label') || '',
                        'title': el.getAttribute('title') || '',
                        'name': el.getAttribute('name') || '',
                        'id': el.getAttribute('id') || '',
                        'data-action': el.getAttribute('data-action') || '',
                        'data-testid': el.getAttribute('data-testid') || '',
                        'value': el.value || '',
                        'class': typeof el.className === 'string' ? el.className : '',
                        'type': el.getAttribute('type') || ''
                    };
                    // Stamp a stable temporary crawl index so Playwright can click safely
                    const crawlId = 'rl-crawl-' + out.length;
                    el.setAttribute('data-rl-crawl-id', crawlId);
                    out.push({
                        crawl_id: crawlId,
                        tag,
                        role,
                        label: label.slice(0, 160),
                        href,
                        attrs
                    });
                    if (out.length >= 40) break;
                }
                return out;
            }"""
        )
        return items if isinstance(items, list) else []
    except Exception:
        return []


def _submit_safe_readonly_filters(
    page: Any,
    *,
    destructive_patterns: list[re.Pattern[str]],
    wait_after_action_ms: int,
) -> list[dict[str, Any]]:
    """Submit safe read-only search/filter forms (never password/auth/payment/destructive forms)."""
    submitted: list[dict[str, Any]] = []
    try:
        candidates = page.evaluate(
            """() => {
                const out = [];
                const forms = Array.from(document.querySelectorAll('form'));
                for (let i = 0; i < forms.length; i++) {
                    const form = forms[i];
                    const method = (form.getAttribute('method') || 'get').toLowerCase();
                    const action = form.getAttribute('action') || '';
                    const hasPassword = !!form.querySelector('input[type="password"]');
                    const hasFile = !!form.querySelector('input[type="file"]');
                    const text = (form.innerText || '').replace(/\\s+/g, ' ').trim();
                    const searchInput = form.querySelector(
                        'input[type="search"], input[name*="search" i], input[name*="filter" i], input[name*="query" i], input[name="q"], input[placeholder*="search" i], input[placeholder*="filter" i]'
                    );
                    if (!searchInput || hasPassword || hasFile) continue;
                    const fid = 'rl-filter-' + i;
                    searchInput.setAttribute('data-rl-filter-id', fid);
                    out.push({
                        filter_id: fid,
                        method,
                        action,
                        text: text.slice(0, 120),
                        input_name: searchInput.getAttribute('name') || ''
                    });
                    if (out.length >= 3) break;
                }
                return out;
            }"""
        )
    except Exception:
        return submitted

    for cand in candidates or []:
        method = str(cand.get("method") or "get").lower()
        if method not in ("get", ""):
            continue
        is_dest, _ = is_destructive_element(
            str(cand.get("text") or ""),
            href=str(cand.get("action") or ""),
            patterns=destructive_patterns,
        )
        if is_dest:
            continue
        fid = str(cand.get("filter_id") or "")
        if not fid:
            continue
        try:
            loc = page.locator(f'[data-rl-filter-id="{fid}"]').first
            loc.fill("test", timeout=2000)
            loc.press("Enter", timeout=2000)
            page.wait_for_timeout(max(100, int(wait_after_action_ms)))
            submitted.append(
                {
                    "input_name": str(cand.get("input_name") or ""),
                    "action": str(cand.get("action") or ""),
                }
            )
        except Exception:
            continue
    return submitted


def _dismiss_blocking_overlays(page: Any, *, wait_after_ms: int = 200) -> int:
    """Click safe dismiss/close/accept buttons on modal or cookie overlays so background UI is clickable."""
    dismissed = 0
    selectors = (
        '[aria-label*="close welcome" i]',
        '[aria-label*="dismiss" i]',
        '.cdk-overlay-container button[aria-label*="close" i]',
        '[role="dialog"] button[aria-label*="close" i]',
        '.cc-dismiss',
        'button[aria-label*="cookie" i]',
    )
    for sel in selectors:
        if dismissed >= 2:
            break
        try:
            loc = page.locator(sel).first
            if loc.is_visible(timeout=250):
                loc.click(timeout=1000)
                dismissed += 1
                page.wait_for_timeout(min(wait_after_ms, 250))
        except Exception:
            continue
    return dismissed


def run_crawl(cfg: dict[str, Any]) -> dict[str, Any]:
    from playwright.sync_api import sync_playwright  # type: ignore[import-not-found]

    start_url = str(cfg["start_url"])
    proxy_url = str(cfg.get("proxy_url") or "").strip()
    policy = dict(cfg.get("scope_policy") or {})
    storage_state_path = str(cfg.get("storage_state_path") or "").strip()
    extra_headers = dict(cfg.get("extra_headers") or {})
    max_pages = max(1, int(cfg.get("max_pages") or 15))
    max_clicks_per_page = max(0, int(cfg.get("max_clicks_per_page") or 12))
    rate_limit_ms = max(0, int(cfg.get("rate_limit_ms") or 150))
    wait_after_action_ms = max(50, int(cfg.get("wait_after_action_ms") or 350))
    timeout_ms = max(2000, int(cfg.get("timeout_ms") or 15000))
    crawl_budget_s = max(10.0, float(cfg.get("crawl_budget_s") or 120.0))
    headless = bool(cfg.get("headless", True))
    executable_path = str(cfg.get("executable_path") or "").strip() or None
    destructive_patterns = compile_destructive_patterns(cfg.get("destructive_patterns"))

    visited_urls: list[str] = []
    visited_set: set[str] = set()
    discovered_links: set[str] = set()
    script_urls: set[str] = set()
    xhr_requests: list[dict[str, Any]] = []
    xhr_seen: set[tuple[str, str]] = set()
    clicked_elements: list[dict[str, Any]] = []
    skipped_destructive: list[dict[str, Any]] = []
    submitted_filters: list[dict[str, Any]] = []
    a11y_summaries: list[dict[str, Any]] = []
    observed_auth_header_names: set[str] = set()
    errors: list[str] = []

    started_at = utc_now_iso()
    t0 = time.monotonic()

    with sync_playwright() as p:
        launch_kwargs: dict[str, Any] = {
            "headless": headless,
            "args": [
                "--disable-blink-features=AutomationControlled",
                "--no-sandbox",
            ],
        }
        if executable_path:
            launch_kwargs["executable_path"] = executable_path
        if proxy_url:
            launch_kwargs["proxy"] = {"server": proxy_url}

        browser = p.chromium.launch(**launch_kwargs)
        try:
            context_kwargs: dict[str, Any] = {
                "ignore_https_errors": True,
                "viewport": {"width": 1366, "height": 900},
            }
            if storage_state_path and Path(storage_state_path).exists():
                context_kwargs["storage_state"] = storage_state_path
            if extra_headers:
                context_kwargs["extra_http_headers"] = {str(k): str(v) for k, v in extra_headers.items()}

            context = browser.new_context(**context_kwargs)

            # Enforce strict ScopeGuard on navigations and out-of-scope write calls
            def _route_guard(route: Any) -> None:
                req = route.request
                req_url = req.url
                if req.is_navigation_request() and not is_url_in_scope(req_url, policy):
                    route.abort("blockedbyclient")
                    return
                if not is_url_in_scope(req_url, policy) and req.method.upper() not in ("GET", "HEAD", "OPTIONS"):
                    route.abort("blockedbyclient")
                    return
                route.continue_()

            context.route("**/*", _route_guard)

            page = context.new_page()
            page.set_default_timeout(timeout_ms)

            # Restore sessionStorage if provided in storage_state sidecar
            session_storage_map = cfg.get("session_storage") or {}
            if isinstance(session_storage_map, dict) and session_storage_map:
                init_js = (
                    "const _rlMap = "
                    + json.dumps(session_storage_map)
                    + "; const _origin = window.location.origin;"
                    + "if (_rlMap[_origin]) { for (const [k, v] of Object.entries(_rlMap[_origin])) {"
                    + " try { window.sessionStorage.setItem(k, String(v)); } catch (e) {} } }"
                )
                page.add_init_script(init_js)

            def _on_request(req: Any) -> None:
                req_url = req.url
                if not is_url_in_scope(req_url, policy):
                    return
                rtype = (req.resource_type or "").lower()
                parsed = urlparse(req_url)
                if rtype == "script" or parsed.path.lower().endswith((".js", ".mjs")):
                    script_urls.add(req_url)
                for hk in (req.headers or {}).keys():
                    if hk.lower() in AUTH_HEADER_NAMES or hk.lower() in CSRF_HEADER_NAMES:
                        observed_auth_header_names.add(CANONICAL_HEADER_NAMES.get(hk.lower(), hk))
                if rtype in ("xhr", "fetch"):
                    key = (req.method.upper(), req_url)
                    if key not in xhr_seen:
                        xhr_seen.add(key)
                        is_gql = "graphql" in parsed.path.lower()
                        xhr_requests.append(
                            {
                                "method": req.method.upper(),
                                "url": req_url,
                                "resource_type": rtype,
                                "is_graphql": is_gql,
                                "status": 0,
                            }
                        )

            def _on_response(resp: Any) -> None:
                req = resp.request
                if not is_url_in_scope(req.url, policy):
                    return
                rtype = (req.resource_type or "").lower()
                if rtype in ("xhr", "fetch"):
                    for rec in reversed(xhr_requests):
                        if rec["method"] == req.method.upper() and rec["url"] == req.url and rec["status"] == 0:
                            rec["status"] = int(resp.status)
                            rec["content_type"] = str(resp.headers.get("content-type") or "")
                            break

            page.on("request", _on_request)
            page.on("response", _on_response)

            queue: deque[str] = deque()
            if is_url_in_scope(start_url, policy):
                queue.append(start_url)
            else:
                errors.append(f"start_url_out_of_scope: {start_url}")

            while queue and len(visited_urls) < max_pages:
                if (time.monotonic() - t0) >= crawl_budget_s:
                    break
                current_url = queue.popleft()
                if current_url in visited_set:
                    continue
                if not is_url_in_scope(current_url, policy):
                    continue

                if visited_urls and rate_limit_ms > 0:
                    page.wait_for_timeout(rate_limit_ms)

                try:
                    page.goto(current_url, wait_until="domcontentloaded", timeout=timeout_ms)
                    try:
                        page.wait_for_load_state("networkidle", timeout=min(1500, timeout_ms))
                    except Exception:
                        page.wait_for_timeout(250)
                except Exception as exc:
                    errors.append(f"goto_failed:{current_url}:{type(exc).__name__}:{exc}")
                    continue

                _dismiss_blocking_overlays(page, wait_after_ms=wait_after_action_ms)

                landed_url = page.url or current_url
                visited_set.add(current_url)
                visited_set.add(landed_url)
                visited_urls.append(landed_url)

                # Capture accessibility snapshot summary
                a11y = _summarize_a11y_tree(page)
                a11y["url"] = landed_url
                # Block/challenge pages (Allegro "You have been blocked.", Cloudflare,
                # anti-bot interstitials) live in page title/body text, which the role-count
                # a11y summary drops; capture a bounded text excerpt for WAF detection.
                try:
                    a11y["page_title"] = (page.title() or "")[:300]
                except Exception:
                    a11y["page_title"] = ""
                try:
                    a11y["body_excerpt"] = page.evaluate(
                        "() => (document.body && document.body.innerText ? document.body.innerText : '').slice(0, 1500)"
                    )
                except Exception:
                    a11y["body_excerpt"] = ""
                a11y_summaries.append(a11y)

                # Collect links and scripts
                links, dom_scripts = _collect_page_links_and_scripts(page, landed_url, policy)
                for s in dom_scripts:
                    script_urls.add(s)
                for lnk in links:
                    discovered_links.add(lnk)
                    if lnk not in visited_set and lnk not in queue and len(visited_urls) + len(queue) < max_pages * 3:
                        queue.append(lnk)

                # Inspect and click safe interactive tabs/menus/modals/buttons first
                candidates = _extract_interactive_candidates(page)
                clicks_on_page = 0
                attempts_on_page = 0
                consecutive_failures = 0
                max_attempts = max(max_clicks_per_page * 2, 10)
                for cand in candidates:
                    if clicks_on_page >= max_clicks_per_page or attempts_on_page >= max_attempts:
                        break
                    if (time.monotonic() - t0) >= crawl_budget_s or consecutive_failures >= 5:
                        break
                    label = str(cand.get("label") or "")
                    href = str(cand.get("href") or "")
                    attrs = cand.get("attrs") or {}
                    destructive, reason = is_destructive_element(
                        label,
                        href=href,
                        attrs=attrs,
                        patterns=destructive_patterns,
                    )
                    if destructive:
                        skipped_destructive.append(
                            {
                                "url": landed_url,
                                "role": str(cand.get("role") or ""),
                                "label": label,
                                "href": href,
                                "reason": reason,
                            }
                        )
                        continue

                    crawl_id = str(cand.get("crawl_id") or "")
                    if not crawl_id:
                        continue
                    attempts_on_page += 1
                    try:
                        loc = page.locator(f'[data-rl-crawl-id="{crawl_id}"]').first
                        if not loc.is_visible(timeout=400):
                            continue
                        loc.click(timeout=1200)
                        clicks_on_page += 1
                        consecutive_failures = 0
                        clicked_elements.append(
                            {
                                "url": landed_url,
                                "role": str(cand.get("role") or ""),
                                "label": label,
                            }
                        )
                        page.wait_for_timeout(wait_after_action_ms)
                        try:
                            page.wait_for_load_state("networkidle", timeout=600)
                        except Exception:
                            pass

                        # Harvest any newly revealed links/scripts/SPA routes after click
                        after_url = page.url or landed_url
                        if after_url not in visited_set and is_url_in_scope(after_url, policy):
                            discovered_links.add(after_url)
                            if after_url not in queue:
                                queue.append(after_url)
                        new_links, new_scripts = _collect_page_links_and_scripts(page, after_url, policy)
                        for s in new_scripts:
                            script_urls.add(s)
                        for lnk in new_links:
                            discovered_links.add(lnk)
                            if lnk not in visited_set and lnk not in queue and len(visited_urls) + len(queue) < max_pages * 3:
                                queue.append(lnk)

                        # If click navigated away from landed_url, return so remaining elements stay valid
                        if page.url != landed_url and is_url_in_scope(landed_url, policy):
                            try:
                                page.goto(landed_url, wait_until="domcontentloaded", timeout=timeout_ms)
                                _extract_interactive_candidates(page)
                            except Exception:
                                break
                    except Exception:
                        consecutive_failures += 1
                        continue

                # Submit safe read-only filter/search forms after tab/modal clicks
                if page.url != landed_url and is_url_in_scope(landed_url, policy):
                    try:
                        page.goto(landed_url, wait_until="domcontentloaded", timeout=timeout_ms)
                    except Exception:
                        pass
                page_filters = _submit_safe_readonly_filters(
                    page,
                    destructive_patterns=destructive_patterns,
                    wait_after_action_ms=wait_after_action_ms,
                )
                for pf in page_filters:
                    pf["url"] = landed_url
                    submitted_filters.append(pf)

            context.close()
        finally:
            browser.close()

    duration_s = round(time.monotonic() - t0, 3)
    return {
        "ok": True,
        "started_at": started_at,
        "completed_at": utc_now_iso(),
        "duration_s": duration_s,
        "start_url": start_url,
        "proxy_url": proxy_url,
        "visited_urls": visited_urls,
        "discovered_links": sorted(discovered_links),
        "script_urls": sorted(script_urls),
        "xhr_requests": xhr_requests,
        "clicked_elements": clicked_elements,
        "skipped_destructive": skipped_destructive,
        "submitted_filters": submitted_filters,
        "a11y_summaries": a11y_summaries,
        "observed_auth_header_names": sorted(observed_auth_header_names),
        "errors": errors,
        "stats": {
            "pages_visited": len(visited_urls),
            "links_discovered": len(discovered_links),
            "scripts_discovered": len(script_urls),
            "xhr_captured": len(xhr_requests),
            "elements_clicked": len(clicked_elements),
            "destructive_skipped": len(skipped_destructive),
            "filters_submitted": len(submitted_filters),
        },
    }


def _collect_session_storage(context: Any) -> dict[str, dict[str, str]]:
    """Collect sessionStorage key/value pairs across all open pages in the browser context."""
    out: dict[str, dict[str, str]] = {}
    for pg in context.pages:
        try:
            origin = pg.evaluate("() => window.location.origin")
            if not origin or origin == "null":
                continue
            items = pg.evaluate(
                """() => {
                    const data = {};
                    for (let i = 0; i < window.sessionStorage.length; i++) {
                        const k = window.sessionStorage.key(i);
                        if (k !== null) data[k] = window.sessionStorage.getItem(k) || '';
                    }
                    return data;
                }"""
            )
            if isinstance(items, dict) and items:
                out[str(origin)] = {str(k): str(v) for k, v in items.items()}
        except Exception:
            continue
    return out


def run_assisted_login(cfg: dict[str, Any]) -> int:
    """Launch headed Chromium for manual operator login; capture session on command."""
    from playwright.sync_api import sync_playwright  # type: ignore[import-not-found]

    target_url = str(cfg["target_url"])
    proxy_url = str(cfg.get("proxy_url") or "").strip()
    policy = dict(cfg.get("scope_policy") or {})
    control_dir = Path(cfg["control_dir"])
    control_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(control_dir, 0o700)

    headless = bool(cfg.get("headless", False))
    executable_path = str(cfg.get("executable_path") or "").strip() or None
    max_wait_s = max(30, int(cfg.get("max_wait_s") or 900))

    ready_file = control_dir / "ready.json"
    capture_cmd = control_dir / "capture.cmd"
    stop_cmd = control_dir / "stop.cmd"
    bundle_file = control_dir / "captured_bundle.json"
    done_file = control_dir / "captured.ok"
    err_file = control_dir / "error.txt"

    observed_headers: dict[str, str] = {}
    observed_csrf: dict[str, str] = {}
    stop_requested = False

    def _handle_sig(_signum: int, _frame: Any) -> None:
        nonlocal stop_requested
        stop_requested = True

    signal.signal(signal.SIGTERM, _handle_sig)
    signal.signal(signal.SIGINT, _handle_sig)

    try:
        with sync_playwright() as p:
            launch_kwargs: dict[str, Any] = {
                "headless": headless,
                "args": ["--no-sandbox"],
            }
            if executable_path:
                launch_kwargs["executable_path"] = executable_path
            if proxy_url:
                launch_kwargs["proxy"] = {"server": proxy_url}

            browser = p.chromium.launch(**launch_kwargs)
            try:
                context = browser.new_context(
                    ignore_https_errors=True,
                    viewport={"width": 1366, "height": 900},
                )
                page = context.new_page()

                def _on_req(req: Any) -> None:
                    if policy and not is_url_in_scope(req.url, policy):
                        return
                    for k, v in (req.headers or {}).items():
                        lk = k.strip().lower()
                        val = str(v).strip()
                        if not val:
                            continue
                        canon = CANONICAL_HEADER_NAMES.get(lk, k)
                        if lk in AUTH_HEADER_NAMES:
                            observed_headers[canon] = val
                        elif lk in CSRF_HEADER_NAMES:
                            observed_csrf[canon] = val

                def _on_resp(resp: Any) -> None:
                    if policy and not is_url_in_scope(resp.url, policy):
                        return
                    ctype = str(resp.headers.get("content-type") or "").lower()
                    if "json" not in ctype:
                        return
                    try:
                        body = resp.text()
                        if not body or not body.strip().startswith("{"):
                            return
                        payload = json.loads(body)
                        if not isinstance(payload, dict):
                            return
                        cands = [payload]
                        if isinstance(payload.get("data"), dict):
                            cands.append(payload["data"])
                        if isinstance(payload.get("authentication"), dict):
                            cands.append(payload["authentication"])
                        for cand in cands:
                            for tk in ("access_token", "token", "jwt", "id_token"):
                                tok = cand.get(tk)
                                if isinstance(tok, str) and len(tok.strip()) >= 16:
                                    tval = tok.strip()
                                    observed_headers["Authorization"] = (
                                        tval if tval.lower().startswith("bearer ") else f"Bearer {tval}"
                                    )
                                    return
                    except Exception:
                        pass

                page.on("request", _on_req)
                page.on("response", _on_resp)

                page.goto(target_url, wait_until="domcontentloaded", timeout=30000)
                _atomic_write_0600(
                    ready_file,
                    json.dumps(
                        {
                            "status": "browser_open",
                            "pid": os.getpid(),
                            "target_url": target_url,
                            "current_url": page.url,
                            "opened_at": utc_now_iso(),
                        },
                        indent=2,
                    )
                    + "\n",
                )

                deadline = time.monotonic() + max_wait_s
                while time.monotonic() < deadline and not stop_requested:
                    if stop_cmd.exists():
                        break
                    if capture_cmd.exists():
                        storage_state = context.storage_state()
                        session_storage = _collect_session_storage(context)
                        current_url = ""
                        try:
                            current_url = page.url or target_url
                        except Exception:
                            current_url = target_url
                        parsed = urlparse(current_url or target_url)
                        origin = f"{parsed.scheme}://{parsed.netloc}" if parsed.scheme and parsed.netloc else ""
                        bundle = {
                            "captured_at": utc_now_iso(),
                            "origin": origin,
                            "current_url": current_url,
                            "storage_state": storage_state,
                            "session_storage": session_storage,
                            "headers": observed_headers,
                            "csrf_tokens": observed_csrf,
                        }
                        _atomic_write_0600(bundle_file, json.dumps(bundle, indent=2) + "\n")
                        _atomic_write_0600(done_file, utc_now_iso() + "\n")
                        break
                    if not context.pages:
                        break
                    try:
                        page.wait_for_timeout(200)
                    except Exception:
                        break
            finally:
                try:
                    browser.close()
                except Exception:
                    pass
    except Exception as exc:
        _atomic_write_0600(err_file, f"{type(exc).__name__}: {exc}\n")
        return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="RedLoom Playwright worker")
    sub = parser.add_subparsers(dest="cmd", required=True)
    for name in ("crawl", "assisted-login"):
        p = sub.add_parser(name)
        p.add_argument("--config-file", required=True)

    args = parser.parse_args(argv)
    cfg = json.loads(Path(args.config_file).read_text(encoding="utf-8"))
    if args.cmd == "crawl":
        result = run_crawl(cfg)
        print(json.dumps(result, ensure_ascii=False))
        return 0
    if args.cmd == "assisted-login":
        return run_assisted_login(cfg)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
