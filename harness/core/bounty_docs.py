"""Bug Bounty Program Analyzer & Markdown Brief Generator (`/create-bounty-document`).

Fetches a bug bounty program URL (supporting Hack.cert.pl, Intigriti, YesWeHack,
HackenProof, HackerOne, Bugcrowd, and generic program pages, plus optional
operator-attached policy text), extracts scope, financial reward qualification
matrices, strict disqualification/legal guardrails, and recommended `redloom`
configuration, and persists `bounties/<slug>.md` inside the private vault repository
(`michalkonik/bounties-hunter-vault`).
"""

from __future__ import annotations

import asyncio
import html
import json
import re
import shutil
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx

from harness.core.profile_library import BOUNTY_ID_RE, PROFILE_ID_RE, ProfileLibrary, normalize_profile_target
from harness.llm.router import LlamaSwapRouter


def parse_account_details_from_text(text: str) -> dict[str, str]:
    """Extract structured test-account fields from key=value or natural-language operator input."""
    raw = (text or "").strip()
    out: dict[str, str] = {
        "email": "",
        "username": "",
        "password": "",
        "token": "",
        "role": "standard",
        "login_url": "",
        "target_asset": "",
        "notes": "",
    }
    kv_patterns = {
        "email": r"(?i)\b(?:email|e-mail|mail)\s*[:=]\s*([^\s,;]+)",
        "username": r"(?i)\b(?:user|username|login)\s*[:=]\s*([^\s,;]+)",
        "password": r"(?i)\b(?:pass|password|pwd)\s*[:=]\s*([^\s,;]+)",
        "token": r"(?i)\b(?:token|api[_-]?key|jwt|bearer|cookie|session)\s*[:=]\s*([^\s,;]+)",
        "role": r"(?i)\b(?:role|tier|plan|level)\s*[:=]\s*([^\s,;]+)",
        "login_url": r"(?i)\b(?:login[_-]?url|auth[_-]?url)\s*[:=]\s*(https?://[^\s,;]+)",
        "target_asset": r"(?i)\b(?:target|app|asset|url)\s*[:=]\s*(https?://[^\s,;]+|[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})",
    }
    for field, pat in kv_patterns.items():
        m = re.search(pat, raw)
        if m:
            out[field] = m.group(1).strip().strip("\"'")

    # Fallback: detect email address if not explicitly prefixed
    if not out["email"]:
        em = re.search(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b", raw)
        if em:
            out["email"] = em.group(0)
    if not out["username"] and out["email"]:
        out["username"] = out["email"]
    out["notes"] = raw[:500]
    return out


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def detect_platform(url: str) -> str:
    host = (urlparse(url).hostname or "").lower()
    if "hack.cert.pl" in host:
        return "Hack.cert.pl (CERT Polska)"
    if "intigriti.com" in host:
        return "Intigriti"
    if "yeswehack.com" in host:
        return "YesWeHack"
    if "hackenproof.com" in host:
        return "HackenProof"
    if "hackerone.com" in host:
        return "HackerOne"
    if "bugcrowd.com" in host:
        return "Bugcrowd"
    if "immunefi.com" in host:
        return "Immunefi"
    return host or "Unknown Platform"


def bounty_url_to_slug(url: str, program_name: str = "") -> str:
    """Create a deterministic, readable filename slug for a bounty program."""
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower().replace("www.", "").replace("app.", "")
    path = parsed.path.strip("/")
    raw = f"{host}-{path}" if path else (program_name or host or "bounty-program")
    slug = re.sub(r"[^a-zA-Z0-9]+", "-", raw).strip("-").lower()
    if len(slug) > 72:
        slug = slug[:72].rstrip("-")
    return slug or "bounty-program"


def _strip_html_to_text(raw_html: str) -> str:
    """Convert HTML to clean readable text while preserving line breaks and structure."""
    text = re.sub(r"(?is)<(script|style|noscript|svg|head).*?</\1>", " ", raw_html)
    text = re.sub(r"(?i)</(p|div|li|tr|h1|h2|h3|h4|h5|h6|br|section|article)>", "\n", text)
    text = re.sub(r"(?i)<(td|th)[^>]*>", " | ", text)
    text = re.sub(r"<[^>]+>", " ", text)
    text = html.unescape(text)
    lines = [re.sub(r"[ \t]+", " ", ln).strip() for ln in text.splitlines()]
    return "\n".join(ln for ln in lines if ln)


def _is_antibot_challenge(status_code: int, headers: dict[str, str], body: str) -> bool:
    """Detect Cloudflare/Turnstile/CAPTCHA anti-bot gates (never attempt to bypass)."""
    hdr_low = {k.lower(): v.lower() for k, v in headers.items()}
    if hdr_low.get("cf-mitigated") == "challenge":
        return True
    low = body[:4000].lower()
    markers = (
        "just a moment...",
        "cf-browser-verification",
        "challenges.cloudflare.com",
        "g-recaptcha",
        "hcaptcha",
        "verify you are human",
        "enable javascript and cookies to continue",
    )
    if status_code in (403, 429, 503) and any(m in low for m in markers):
        return True
    return False


def _platform_public_api_url(url: str) -> str | None:
    """Return documented public JSON API URL for supported bounty platforms if applicable."""
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    parts = [p for p in parsed.path.strip("/").split("/") if p]

    # YesWeHack: https://yeswehack.com/programs/<slug> -> https://api.yeswehack.com/programs/<slug>
    if "yeswehack.com" in host and len(parts) >= 2 and parts[0] == "programs":
        return f"https://api.yeswehack.com/programs/{parts[1]}"

    # Intigriti: https://app.intigriti.com/programs/<company>/<handle>/detail
    # Public JSON endpoint lives on app.intigriti.com/api/core/public/programs/...
    if "intigriti.com" in host and len(parts) >= 3 and parts[0] == "programs":
        return f"https://app.intigriti.com/api/core/public/programs/{parts[1]}/{parts[2]}"

    return None


async def _render_spa_dom(url: str, *, timeout_s: float = 20.0) -> tuple[str, str]:
    """Render a client-side JavaScript SPA (e.g. hack.cert.pl React/Vite) via headless Chrome/Chromium.

    Only called for public HTTP 200 pages whose static HTML shell contains no body text.
    Never attempts to bypass CAPTCHAs or anti-bot gates.
    Returns `(rendered_html, error_message)`.
    """
    browser = (
        shutil.which("google-chrome")
        or shutil.which("chromium")
        or shutil.which("chromium-browser")
    )
    if not browser:
        return "", "Page appears to be a JavaScript SPA and no local headless Chrome/Chromium binary was found."

    cmd = [
        browser,
        "--headless=new",
        "--disable-gpu",
        "--no-sandbox",
        "--disable-dev-shm-usage",
        "--virtual-time-budget=7000",
        "--dump-dom",
        url,
    ]
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            stdout_b, _stderr_b = await asyncio.wait_for(proc.communicate(), timeout=timeout_s)
        except asyncio.TimeoutError:
            try:
                proc.kill()
            except Exception:
                pass
            return "", f"Headless browser timed out after {int(timeout_s)}s while rendering SPA page."
        dom = stdout_b.decode("utf-8", errors="replace")[:350000]
        if not dom.strip():
            return "", "Headless browser returned empty DOM for SPA page."
        return dom, ""
    except Exception as exc:
        return "", f"Headless browser SPA render failed: {exc}"


async def fetch_bounty_page(url: str, *, timeout_s: float = 25.0) -> dict[str, Any]:
    """Fetch bounty program details via public API (if available) or HTML page.

    Strictly respects anti-bot/CAPTCHA gates — reports `blocked_by_antibot=True` without
    attempting any bypass.
    """
    headers = {
        "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0 Safari/537.36",
        "Accept": "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9,pl;q=0.8",
    }
    api_url = _platform_public_api_url(url)
    async with httpx.AsyncClient(follow_redirects=True, timeout=timeout_s, headers=headers) as client:
        # 1. Try documented public JSON API first when available
        if api_url:
            try:
                api_resp = await client.get(api_url, headers={"Accept": "application/json"})
                if api_resp.status_code == 200 and api_resp.text.strip().startswith("{"):
                    data = api_resp.json()
                    return {
                        "ok": True,
                        "source": "public_api",
                        "fetched_url": api_url,
                        "status_code": 200,
                        "blocked_by_antibot": False,
                        "json_data": data,
                        "text": json.dumps(data, indent=2, ensure_ascii=False)[:40000],
                        "title": str(data.get("title") or data.get("name") or ""),
                    }
            except Exception:
                pass

        # 2. Fetch the program web page directly
        try:
            resp = await client.get(url)
            body = resp.text[:250000]
            if _is_antibot_challenge(resp.status_code, dict(resp.headers), body):
                return {
                    "ok": False,
                    "source": "html",
                    "fetched_url": str(resp.url),
                    "status_code": resp.status_code,
                    "blocked_by_antibot": True,
                    "error": (
                        f"Page returned anti-bot/CAPTCHA challenge (HTTP {resp.status_code}). "
                        "RedLoom never bypasses CAPTCHAs — open the URL in your browser and "
                        "attach the saved program text via /create-bounty-document."
                    ),
                    "text": "",
                    "title": "",
                }
            title_m = re.search(r"(?is)<title[^>]*>(.*?)</title>", body)
            title = html.unescape(title_m.group(1)).strip() if title_m else ""

            # Extract Next.js __NEXT_DATA__ if present (rich structured JSON)
            next_data: dict[str, Any] | None = None
            next_m = re.search(r'(?is)<script[^>]+id="__NEXT_DATA__"[^>]*>(.*?)</script>', body)
            if next_m:
                try:
                    next_data = json.loads(next_m.group(1))
                except Exception:
                    next_data = None

            clean_text = _strip_html_to_text(body)
            if next_data:
                next_excerpt = json.dumps(next_data.get("props", {}).get("pageProps", next_data), ensure_ascii=False)[:25000]
                clean_text = f"{clean_text[:18000]}\n\n[EMBEDDED_PAGE_JSON]\n{next_excerpt}"

            source_kind = "html"
            spa_error = ""
            # Client-side JS SPAs (e.g. hack.cert.pl React/Vite) return HTTP 200 with an empty <div id="root"> shell.
            # Render the DOM via local headless Chrome/Chromium when static text is too short.
            if resp.status_code < 400 and len(clean_text) < 400:
                rendered_dom, spa_error = await _render_spa_dom(str(resp.url), timeout_s=min(timeout_s, 22.0))
                if rendered_dom:
                    if _is_antibot_challenge(200, {}, rendered_dom):
                        return {
                            "ok": False,
                            "source": "spa_headless",
                            "fetched_url": str(resp.url),
                            "status_code": resp.status_code,
                            "blocked_by_antibot": True,
                            "error": (
                                "Rendered page returned an anti-bot/CAPTCHA challenge. "
                                "RedLoom never bypasses CAPTCHAs — open the URL in your browser and "
                                "attach the saved program text via /create-bounty-document."
                            ),
                            "text": "",
                            "title": title,
                        }
                    rendered_text = _strip_html_to_text(rendered_dom)
                    if len(rendered_text) > len(clean_text):
                        clean_text = rendered_text
                        source_kind = "spa_headless"
                        r_title_m = re.search(r"(?is)<title[^>]*>(.*?)</title>", rendered_dom)
                        if r_title_m:
                            title = html.unescape(r_title_m.group(1)).strip() or title

            is_ok = resp.status_code < 400 and len(clean_text) > 80
            err_msg = ""
            if resp.status_code >= 400:
                err_msg = f"HTTP {resp.status_code}"
            elif not is_ok:
                err_msg = spa_error or "Static HTML returned minimal readable text (likely a client-side JS app or login-gated page)."

            return {
                "ok": is_ok,
                "source": source_kind,
                "fetched_url": str(resp.url),
                "status_code": resp.status_code,
                "blocked_by_antibot": False,
                "json_data": next_data,
                "text": clean_text[:45000],
                "title": title,
                "error": err_msg,
            }
        except Exception as exc:
            return {
                "ok": False,
                "source": "html",
                "fetched_url": url,
                "status_code": 0,
                "blocked_by_antibot": False,
                "error": str(exc),
                "text": "",
                "title": "",
            }


BOUNTY_EXTRACT_SCHEMA: dict[str, Any] = {
    "title": "BountyProgramSpec",
    "type": "object",
    "required": [
        "program_name",
        "organization",
        "reward_summary",
        "in_scope_targets",
        "qualifying_findings",
        "conditions_of_success",
        "must_not_do",
    ],
    "properties": {
        "program_name": {"type": "string"},
        "organization": {"type": "string"},
        "program_overview": {"type": "string"},
        "reward_currency": {"type": "string"},
        "reward_summary": {"type": "string"},
        "submission_url": {"type": "string"},
        "in_scope_targets": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "asset": {"type": "string"},
                    "asset_type": {"type": "string"},
                    "tier": {"type": "string"},
                    "notes": {"type": "string"},
                },
            },
        },
        "out_of_scope_assets": {"type": "array", "items": {"type": "string"}},
        "qualifying_findings": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "severity_or_category": {"type": "string"},
                    "reward_amount": {"type": "string"},
                    "qualifying_vulns": {"type": "string"},
                    "notes": {"type": "string"},
                },
            },
        },
        "conditions_of_success": {"type": "array", "items": {"type": "string"}},
        "must_not_do": {"type": "array", "items": {"type": "string"}},
        "out_of_scope_vulns": {"type": "array", "items": {"type": "string"}},
        "rate_limits_and_headers": {"type": "array", "items": {"type": "string"}},
        "submission_requirements": {"type": "array", "items": {"type": "string"}},
        "recommended_tools": {"type": "array", "items": {"type": "string"}},
        "recommended_harnesses": {"type": "array", "items": {"type": "string"}},
        "operator_objective": {"type": "string"},
        "recommended_offensive_mode": {"type": "string"},
        "detected_accounts": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "email": {"type": "string"},
                    "username": {"type": "string"},
                    "role": {"type": "string"},
                    "target_asset": {"type": "string"},
                    "notes": {"type": "string"},
                },
            },
        },
        "testing_notes": {"type": "array", "items": {"type": "string"}},
    },
}


BOUNTY_UPDATE_SCHEMA: dict[str, Any] = {
    "title": "BountyProgramUpdatePatch",
    "type": "object",
    "required": ["change_summary"],
    "properties": {
        "change_summary": {
            "type": "array",
            "items": {"type": "string"},
            "description": "1-6 concise bullet points explaining every concrete change applied to the bounty brief.",
        },
        "assistant_notes": {
            "type": "string",
            "description": "Optional practical observation or capability caveat for the operator (e.g., if a workflow mentions reading Gmail/OTP, note whether manual login or Sessions UI import is needed).",
        },
        "program_name": {"type": "string"},
        "organization": {"type": "string"},
        "program_overview": {"type": "string"},
        "reward_summary": {"type": "string"},
        "operator_objective": {"type": "string"},
        "operator_brief": {"type": "string"},
        "recommended_offensive_mode": {"type": "string"},
        "in_scope_targets": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "asset": {"type": "string"},
                    "asset_type": {"type": "string"},
                    "tier": {"type": "string"},
                    "notes": {"type": "string"},
                },
            },
        },
        "out_of_scope_assets": {"type": "array", "items": {"type": "string"}},
        "qualifying_findings": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "severity_or_category": {"type": "string"},
                    "reward_amount": {"type": "string"},
                    "qualifying_vulns": {"type": "string"},
                    "notes": {"type": "string"},
                },
            },
        },
        "conditions_of_success": {"type": "array", "items": {"type": "string"}},
        "must_not_do": {"type": "array", "items": {"type": "string"}},
        "out_of_scope_vulns": {"type": "array", "items": {"type": "string"}},
        "rate_limits_and_headers": {"type": "array", "items": {"type": "string"}},
        "submission_requirements": {"type": "array", "items": {"type": "string"}},
        "recommended_tools": {"type": "array", "items": {"type": "string"}},
        "recommended_harnesses": {"type": "array", "items": {"type": "string"}},
        "testing_notes": {
            "type": "array",
            "items": {"type": "string"},
            "description": "Complete updated list of operational, authentication, login/OTP, and testing guidance notes.",
        },
        "account_updates": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "email": {"type": "string"},
                    "username": {"type": "string"},
                    "role": {"type": "string"},
                    "target_asset": {"type": "string"},
                    "login_url": {"type": "string"},
                    "password": {"type": "string"},
                    "token": {"type": "string"},
                    "notes": {"type": "string"},
                },
            },
        },
    },
}


KNOWN_BOUNTY_PORTAL_HOSTS: tuple[str, ...] = (
    "hack.cert.pl",
    "intigriti.com",
    "yeswehack.com",
    "hackenproof.com",
    "hackerone.com",
    "bugcrowd.com",
    "immunefi.com",
)


def is_bounty_portal_url(url: str) -> bool:
    host = (urlparse(url).hostname or "").lower()
    return any(p in host for p in KNOWN_BOUNTY_PORTAL_HOSTS)


def _enrich_spec_from_operator_text(
    url: str,
    platform: str,
    operator_text: str,
    spec: dict[str, Any],
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Ensure every detail provided by the operator (direct app URL, tier/role switch goal,
    mentioned accounts, custom scope/tool rules) is captured cleanly into the bounty spec."""
    out = dict(spec)
    op = (operator_text or "").strip()
    detected_accounts: list[dict[str, Any]] = []

    # 1. If URL is a direct target application (not a bounty platform page), ensure it is In-Scope
    in_scope: list[dict[str, Any]] = list(out.get("in_scope_targets") or [])
    if url.startswith(("http://", "https://")) and not is_bounty_portal_url(url):
        norm_u = url.rstrip("/").lower()
        already = any(
            isinstance(x, dict) and str(x.get("asset", "")).rstrip("/").lower() == norm_u
            for x in in_scope
        )
        if not already:
            in_scope.insert(
                0,
                {
                    "asset": url.rstrip("/"),
                    "asset_type": "web_application",
                    "tier": "primary",
                    "notes": "Direct target application specified by operator",
                },
            )
    # Also capture any extra URLs mentioned in operator text
    for extra_u in re.findall(r"https?://[^\s<>\"'`)\]]+", op):
        clean_u = extra_u.rstrip(".,;:)")
        if clean_u.lower() == url.rstrip("/").lower() or is_bounty_portal_url(clean_u):
            continue
        if not any(isinstance(x, dict) and str(x.get("asset", "")).rstrip("/").lower() == clean_u.lower() for x in in_scope):
            in_scope.append(
                {
                    "asset": clean_u,
                    "asset_type": "web_application",
                    "tier": "secondary",
                    "notes": "Referenced in operator bounty brief",
                }
            )
    out["in_scope_targets"] = in_scope

    if not op:
        return out, detected_accounts

    out["operator_brief"] = op

    # 2. Extract specific objective (e.g., tier/plan/role switch, privilege escalation, custom goal)
    tier_m = re.search(
        r"(?i)(?:chang(?:e|ing)|upgrad(?:e|ing)|switch(?:ing)?|escalat(?:e|ing))\s+"
        r"(?:the\s+)?(?:tier|plan|role|subscription|access(?:\s+level)?)"
        r"(?:\s+of\s+(?:the\s+)?([^\s,;]+(?:\s+user)?))?\s+from\s+[\"'`]?([a-zA-Z0-9_-]+)[\"'`]?\s+to\s+[\"'`]?([a-zA-Z0-9_-]+)[\"'`]?",
        op,
    )
    email_m = re.search(r"\b([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})\b", op)
    mentioned_email = email_m.group(1) if email_m else ""

    from_tier = tier_m.group(2) if tier_m else ""
    to_tier = tier_m.group(3) if tier_m else ""

    objective_text = str(out.get("operator_objective") or "").strip()
    if not objective_text:
        if from_tier and to_tier:
            acct_part = f" for account `{mentioned_email}`" if mentioned_email else ""
            objective_text = (
                f"Upgrade / switch account tier{acct_part} from `{from_tier}` to `{to_tier}` "
                f"(or gain unauthorized access to `{to_tier}`-tier data/endpoints on `{url}`)."
            )
        else:
            # First 1-2 sentences of operator text as concise objective
            sentences = [s.strip() for s in re.split(r"(?<=[.!?])\s+", op) if s.strip()]
            objective_text = " ".join(sentences[:2])[:320]
    out["operator_objective"] = objective_text

    # 3. Ensure Qualifying Findings explicitly include the operator's bounty objective
    qualifying: list[dict[str, Any]] = list(out.get("qualifying_findings") or [])
    has_tier_entry = any(
        isinstance(q, dict)
        and (
            (to_tier and to_tier.lower() in json.dumps(q).lower())
            or "primary bounty objective" in str(q.get("severity_or_category", "")).lower()
            or "tier" in str(q.get("qualifying_vulns", "")).lower()
        )
        for q in qualifying
    )
    if not has_tier_entry:
        if from_tier and to_tier:
            qualifying.insert(
                0,
                {
                    "severity_or_category": "Critical / Primary Bounty Objective",
                    "reward_amount": "Full Program Bounty Award",
                    "qualifying_vulns": (
                        f"Privilege / Tier Escalation (`{from_tier}` -> `{to_tier}`), "
                        f"Broken Access Control / BOLA / IDOR, Subscription / Entitlement Bypass, "
                        f"Mass Assignment, or Unauthorized Access to `{to_tier}`-tier API endpoints"
                    ),
                    "notes": (
                        f"Target account: `{mentioned_email or 'operator account'}` (currently `{from_tier}` tier). "
                        f"Operator brief: {op[:240]}"
                    ),
                },
            )
        else:
            qualifying.insert(
                0,
                {
                    "severity_or_category": "Primary Bounty Objective (Operator-Defined)",
                    "reward_amount": "Program Bounty Award",
                    "qualifying_vulns": objective_text,
                    "notes": "Directly specified by operator in /create-bounty-document brief.",
                },
            )
    out["qualifying_findings"] = qualifying

    # 4. Prepend concrete operator Conditions of Success
    conditions: list[str] = list(out.get("conditions_of_success") or [])
    if from_tier and to_tier:
        primary_cond = (
            f"Demonstrate changing/upgrading `{mentioned_email or 'the target user'}` from `{from_tier}` tier to `{to_tier}` tier, "
            f"OR deterministically prove access to `{to_tier}`-only data/endpoints using the `{from_tier}` account."
        )
    else:
        primary_cond = f"Achieve and deterministically verify the operator-defined bounty objective: {objective_text}"
    if not any(primary_cond[:60].lower() in str(c).lower() for c in conditions):
        conditions.insert(0, primary_cond)
    out["conditions_of_success"] = conditions

    # 5. Update generic reward summary
    cur_rew = str(out.get("reward_summary") or "").strip()
    if not cur_rew or cur_rew.lower() in ("see qualifying findings table", "see reward table"):
        if from_tier and to_tier:
            out["reward_summary"] = f"Custom Bounty Award — Escalate `{from_tier}` -> `{to_tier}` tier access"
        else:
            out["reward_summary"] = "Custom Bounty Award — Operator-specified objective (see Section 0 & 2)"

    # 6. Auto-extract mentioned user account (e.g. michal.konik.praca@gmail.com, role=lite)
    if mentioned_email:
        detected_accounts.append(
            {
                "email": mentioned_email,
                "username": mentioned_email,
                "role": from_tier or "lite" if "lite" in op.lower() else "standard",
                "target_asset": url.rstrip("/"),
                "notes": (
                    f"Mentioned in bounty brief (current tier: `{from_tier or 'existing'}`, "
                    f"target tier: `{to_tier or 'elevated'}`). Add password/token via `/add-bounty-account` if needed."
                ),
            }
        )
    for llm_acc in out.get("detected_accounts") or []:
        if isinstance(llm_acc, dict) and (llm_acc.get("email") or llm_acc.get("username")):
            em = str(llm_acc.get("email") or llm_acc.get("username")).strip()
            if not any(a.get("username") == em for a in detected_accounts):
                detected_accounts.append(
                    {
                        "email": str(llm_acc.get("email") or em).strip(),
                        "username": str(llm_acc.get("username") or em).strip(),
                        "role": str(llm_acc.get("role") or from_tier or "standard").strip(),
                        "target_asset": str(llm_acc.get("target_asset") or url.rstrip("/")).strip(),
                        "notes": str(llm_acc.get("notes") or "Extracted from bounty brief").strip()[:300],
                    }
                )

    # 7. Respect operator-stated authorization ("no limitations / any tools and techniques")
    no_limits = bool(
        re.search(
            r"(?i)\b(?:no\s+limitations?|any\s+tools?|any\s+techni(?:cs|ques?)|unrestricted|no\s+restrictions?)\b",
            op,
        )
    )
    if no_limits:
        out["recommended_offensive_mode"] = "aggressive"
        rate_hdrs = list(out.get("rate_limits_and_headers") or [])
        auth_note = (
            "Operator explicitly recorded: bounty provider imposes NO tool/technique limitations on this authorized target "
            "(active probing, authenticated logic fuzzing, and all installed tools/sub-harnesses permitted within ScopeGuard allowlist)."
        )
        if not any("NO tool/technique limitations" in str(r) for r in rate_hdrs):
            rate_hdrs.insert(0, auth_note)
        out["rate_limits_and_headers"] = rate_hdrs
        # Replace generic boilerplate DoS/rate-limit rules with minimal scope & non-destructive safety baseline
        out["must_not_do"] = [
            "Do NOT test hosts/assets outside the explicitly authorized target scope (ScopeGuard allowlist).",
            "Do NOT perform irreversible host/data destruction (dropping production databases or impacting other real users).",
            "Do NOT publicly disclose findings prior to reporting to the bounty provider.",
        ]
    else:
        out.setdefault("recommended_offensive_mode", "posture")

    # 8. Prioritize authenticated logic & API tools when tier/role switch is the goal
    if from_tier or to_tier or mentioned_email or any(k in op.lower() for k in ("tier", "endpoint", "auth", "role", "subscription", "pro")):
        rec_tools = list(out.get("recommended_tools") or [])
        for priority_tool in ("auth_fuzz", "http_probe", "arjun", "ffuf", "httpx", "surface_intel", "nuclei", "sqlmap"):
            if priority_tool not in rec_tools:
                rec_tools.append(priority_tool)
        # Put auth_fuzz & http_probe first
        ordered = ["auth_fuzz", "http_probe", "arjun"] + [t for t in rec_tools if t not in ("auth_fuzz", "http_probe", "arjun")]
        out["recommended_tools"] = ordered[:10]
        rec_harnesses = list(out.get("recommended_harnesses") or [])
        for h in ("strixctl", "shannon"):
            if h not in rec_harnesses:
                rec_harnesses.append(h)
        out["recommended_harnesses"] = rec_harnesses

    return out, detected_accounts


def _extract_deterministic_from_json(url: str, platform: str, data: dict[str, Any], raw_text: str) -> dict[str, Any]:
    """Deterministic parser for YesWeHack / Intigriti public API JSON or generic HTML text."""
    program_name = str(data.get("title") or data.get("name") or "").strip()
    org = ""
    if isinstance(data.get("business_unit"), dict):
        org = str(data["business_unit"].get("name") or "")
    elif isinstance(data.get("companyHandle"), str):
        org = str(data.get("companyHandle") or "")
    elif isinstance(data.get("company"), dict):
        org = str(data["company"].get("name") or "")

    in_scope: list[dict[str, Any]] = []
    out_of_scope: list[str] = []
    qualifying: list[dict[str, Any]] = []
    must_not_do: list[str] = []
    out_vulns: list[str] = []

    # YesWeHack JSON shape
    for sc in data.get("scopes") or []:
        if isinstance(sc, dict):
            in_scope.append(
                {
                    "asset": str(sc.get("scope") or sc.get("endpoint") or ""),
                    "asset_type": str(sc.get("scope_type_name") or sc.get("scope_type") or "web"),
                    "tier": str(sc.get("asset_value") or sc.get("security_requirement") or "standard"),
                    "notes": "",
                }
            )
    for oos in (data.get("out_of_scope") or data.get("out_of_scopes") or []):
        if isinstance(oos, str) and oos.strip():
            out_of_scope.append(oos.strip())

    ywh_qual = [str(v).strip() for v in (data.get("qualifying_vulnerability") or []) if str(v).strip()]
    ywh_non_qual = [str(v).strip() for v in (data.get("non_qualifying_vulnerability") or []) if str(v).strip()]
    if ywh_non_qual:
        out_vulns.extend(ywh_non_qual)

    # YesWeHack reward grids (critical/high/medium/low/default)
    for grid_key, grid_label in (
        ("reward_grid_critical", "Critical Asset"),
        ("reward_grid_high", "High Asset"),
        ("reward_grid_medium", "Medium Asset"),
        ("reward_grid_low", "Low Asset"),
        ("reward_grid_default", "Default"),
    ):
        grid = data.get(grid_key)
        if not isinstance(grid, dict):
            continue
        populated = {k: grid.get(k) for k in ("bounty_low", "bounty_medium", "bounty_high", "bounty_critical") if grid.get(k) is not None}
        if populated:
            for sev_key, label in (
                ("bounty_critical", "Critical"),
                ("bounty_high", "High"),
                ("bounty_medium", "Medium"),
                ("bounty_low", "Low"),
            ):
                val = populated.get(sev_key)
                if val is not None:
                    qualifying.append(
                        {
                            "severity_or_category": f"{label} ({grid_label})",
                            "reward_amount": f"{val} EUR",
                            "qualifying_vulns": ", ".join(ywh_qual[:8]) if ywh_qual else f"Valid {label}-severity vulnerabilities on in-scope assets",
                            "notes": f"Per {grid_key}",
                        }
                    )
            break
    if not qualifying and ywh_qual:
        for qv in ywh_qual:
            qualifying.append(
                {
                    "severity_or_category": "Qualifying Vulnerability",
                    "reward_amount": f"{data.get('bounty_reward_min', '?')} - {data.get('bounty_reward_max', '?')} EUR",
                    "qualifying_vulns": qv,
                    "notes": "Explicitly listed as qualifying by program",
                }
            )

    # Intigriti JSON shape
    if isinstance(data.get("domains"), dict):
        for item in data["domains"].get("content") or []:
            if isinstance(item, dict):
                in_scope.append(
                    {
                        "asset": str(item.get("endpoint") or ""),
                        "asset_type": str((item.get("type") or {}).get("value") if isinstance(item.get("type"), dict) else item.get("type") or "web"),
                        "tier": str((item.get("tier") or {}).get("value") if isinstance(item.get("tier"), dict) else item.get("tier") or ""),
                        "notes": str(item.get("description") or "")[:180],
                    }
                )
    if isinstance(data.get("bounties"), list):
        for b in data["bounties"]:
            if isinstance(b, dict):
                qualifying.append(
                    {
                        "severity_or_category": str(b.get("severity") or b.get("tier") or "Eligible"),
                        "reward_amount": f"{b.get('min', '')} - {b.get('max', '')} {b.get('currency', 'EUR')}".strip(),
                        "qualifying_vulns": str(b.get("description") or "Eligible in-scope findings"),
                        "notes": "",
                    }
                )

    # Generic fallback extraction from raw_text (domains, wildcards, money amounts, rules)
    skip_hosts = {
        "hack.cert.pl",
        "cert.pl",
        "yeswehack.com",
        "intigriti.com",
        "hackenproof.com",
        "hackerone.com",
        "bugcrowd.com",
        "w3.org",
        "schema.org",
        "github.com",
        "datocms-assets.com",
        "datocms.com",
        "datocm",
        "cookieyes.com",
        "cdn-cookieyes.com",
        "googletagmanager.com",
        "google-analytics.com",
        "fonts.googleapis.com",
        "fonts.gstatic.com",
        "cloudflareinsights.com",
        "sentry.io",
        "intercom.io",
        "segment.com",
        "hotjar.com",
        "doubleclick.net",
        "facebook.net",
        "linkedin.com",
        "twitter.com",
        "x.com",
        "youtube.com",
    }

    def _is_junk_host(h: str) -> bool:
        hl = (h or "").lower().strip(".")
        if not hl or "." not in hl:
            return True
        if any(hl == sh or hl.endswith("." + sh) for sh in skip_hosts):
            return True
        # Reject truncated host fragments (e.g. "www.datocm" where TLD is > 10 chars or matches known truncated CDN)
        tld = hl.rsplit(".", 1)[-1]
        if len(tld) < 2 or hl.endswith(".datocm"):
            return True
        return False

    if not in_scope:
        found_urls = sorted(set(re.findall(r"https?://[a-zA-Z0-9._-]+(?:/[^\s\"'<>)]*)?", raw_text)))
        for u in found_urls:
            h = (urlparse(u).hostname or "").lower()
            if h and not _is_junk_host(h):
                in_scope.append({"asset": u.rstrip(".,;)"), "asset_type": "url", "tier": "standard", "notes": "Extracted from policy text"})
            if len(in_scope) >= 15:
                break
    # Also detect wildcard / bare domains in scope sections (e.g. hack.cert.pl "Zakres systemów\n*.komunikator.narodowy.gov.pl")
    if not in_scope:
        found_wildcards = sorted(set(re.findall(r"\*\.[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+", raw_text)))
        for wc in found_wildcards:
            dom = wc[2:].lower().rstrip(".")
            if dom and not any(dom == sh or dom.endswith("." + sh) for sh in skip_hosts):
                in_scope.append({"asset": wc.lower(), "asset_type": "wildcard_domain", "tier": "standard", "notes": "Extracted wildcard scope from policy text"})
            if len(in_scope) >= 15:
                break
    if not in_scope:
        # Look directly under a "Zakres systemów" / "In-scope" heading for bare domain names
        scope_sec_m = re.search(
            r"(?is)(?:zakres\s+system[oó]w|in[- ]scope\s+(?:assets|targets|domains)|target\s+domains?)\s*[:\n]+([^\n]{1,300}(?:\n[^\n]{1,200}){0,6})",
            raw_text,
        )
        if scope_sec_m:
            block = scope_sec_m.group(1)
            for dom in sorted(set(re.findall(r"(?:\*\.)?[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+", block))):
                clean_dom = dom.lower().lstrip("*.").rstrip(".")
                if clean_dom and not any(clean_dom == sh or clean_dom.endswith("." + sh) for sh in skip_hosts):
                    in_scope.append(
                        {
                            "asset": dom.lower(),
                            "asset_type": "wildcard_domain" if dom.startswith("*.") else "domain",
                            "tier": "standard",
                            "notes": "Extracted from scope section",
                        }
                    )

    if not qualifying:
        # Polish hack.cert.pl payout table: "| Poziom i nagroda | Niska | Średnia | Wysoka" + "| Nagroda | 300-4000 | 4500-9000 | 10000-20000"
        pl_row_m = re.search(
            r"(?im)\|\s*Nagroda\s*\|\s*([0-9][0-9\s\-–]+)\s*\|\s*([0-9][0-9\s\-–]+)\s*\|\s*([0-9][0-9\s\-–]+)",
            raw_text,
        )
        if pl_row_m:
            curr = "PLN" if "hack.cert.pl" in url.lower() or "pln" in raw_text.lower() or "zł" in raw_text.lower() else ""
            for sev_lbl, amt in (
                ("Low (Niska)", pl_row_m.group(1).strip()),
                ("Medium (Średnia)", pl_row_m.group(2).strip()),
                ("High (Wysoka)", pl_row_m.group(3).strip()),
            ):
                qualifying.append(
                    {
                        "severity_or_category": sev_lbl,
                        "reward_amount": f"{amt} {curr}".strip(),
                        "qualifying_vulns": "Qualifying vulnerabilities listed in program scope",
                        "notes": "Extracted from program payout table",
                    }
                )
    if not qualifying:
        money_lines = [
            ln.strip()
            for ln in raw_text.splitlines()
            if not ln.strip().startswith('"')
            and re.search(r"(\$\s*\d|€\s*\d|\d[\d\s,.]*\s*(?:PLN|EUR|USD|zł))", ln, re.IGNORECASE)
        ]
        for ml in money_lines[:10]:
            qualifying.append(
                {
                    "severity_or_category": "Reward Mention",
                    "reward_amount": ml[:120],
                    "qualifying_vulns": "See program payout rules",
                    "notes": "",
                }
            )

    if not must_not_do:
        must_not_do = [
            "Do NOT test any asset outside the explicitly listed In-Scope Targets.",
            "Do NOT perform Denial-of-Service (DoS/DDoS), volumetric flooding, or resource exhaustion against production availability.",
            "Do NOT perform social engineering, phishing, physical attacks, or target employees/third-party users.",
            "Do NOT exfiltrate, modify, or destroy real user/production data (use own test accounts and minimal read-only PoCs).",
            "Do NOT publicly disclose vulnerabilities prior to coordinated remediation and authorization.",
        ]

    # Reward summary
    min_b = data.get("bounty_reward_min") if data.get("bounty_reward_min") is not None else data.get("min_bounty")
    max_b = data.get("bounty_reward_max") if data.get("bounty_reward_max") is not None else data.get("max_bounty")
    if min_b is None and isinstance(data.get("minBounty"), dict):
        min_b = data["minBounty"].get("value")
    if max_b is None and isinstance(data.get("maxBounty"), dict):
        max_b = data["maxBounty"].get("value")
    if min_b is not None and max_b is not None:
        reward_summary = f"{min_b} - {max_b} EUR"
    elif len(qualifying) >= 2 and all(q.get("reward_amount") for q in qualifying):
        reward_summary = f"{qualifying[0]['reward_amount']} to {qualifying[-1]['reward_amount']}"
    elif qualifying:
        reward_summary = qualifying[0]["reward_amount"]
    else:
        reward_summary = "See Qualifying Findings table"
    rate_hdrs = [
        "Respect program rate limits (default harness max_rps <= 5.0; drop to 0.5 stealth if 429/WAF observed).",
        "Use dedicated test accounts you own; never access other users' real data.",
    ]
    if data.get("user_agent"):
        rate_hdrs.insert(0, f"Required User-Agent header: `{data['user_agent']}`")

    return {
        "program_name": program_name or bounty_url_to_slug(url),
        "organization": org or program_name or platform,
        "reward_currency": "EUR/PLN/USD",
        "reward_summary": str(reward_summary),
        "submission_url": url,
        "in_scope_targets": in_scope,
        "out_of_scope_assets": out_of_scope,
        "qualifying_findings": qualifying,
        "conditions_of_success": [
            "Demonstrate a reproducible, security-relevant vulnerability on an explicitly in-scope asset.",
            "Provide deterministic Tier-A PoC evidence (or qualifying Tier-B exposure) with clear impact and remediation steps.",
            "Be the first reporter of a non-duplicate finding that matches a qualifying financial reward category.",
            "Strictly comply with all program rules, rate limits, and coordinated disclosure policy.",
        ],
        "must_not_do": must_not_do,
        "out_of_scope_vulns": out_vulns or [
            "Missing security headers / SPF / DMARC without demonstrable security impact",
            "Self-XSS, clickjacking on non-sensitive pages, or theoretical issues without PoC",
            "Rate limiting / brute-force on non-critical endpoints unless explicitly eligible",
            "Known vulnerabilities in outdated software without proven exploitability",
        ],
        "rate_limits_and_headers": rate_hdrs,
        "submission_requirements": [
            "Clear title, affected URL/asset, and CWE/CVSS severity estimate.",
            "Step-by-step reproduction instructions with HTTP requests/responses or deterministic PoC.",
            "Concrete security impact statement and recommended fix.",
        ],
        "recommended_tools": ["http_probe", "surface_intel", "side_door_probe", "auth_fuzz", "nuclei", "httpx", "nmap"],
        "recommended_harnesses": ["strixctl"],
    }


def audit_bounty_understanding(meta: dict[str, Any], source_text: str = "") -> dict[str, Any]:
    """Audit a bounty program brief across 6 structured understanding heuristics.

    Adapted from `hansonkim/agent-skills` (`pr-understanding-question` + `requirements-interview`):
    explicitly separates verified source facts from `Unverified from provided context` gaps
    so the agent never hallucinates missing scope, auth, rate-limit, or payout rules, and
    surfaces impact-framed follow-up questions before testing begins.
    """
    low_src = (source_text or "").lower()
    in_scope = meta.get("in_scope_targets") or []
    oos_assets = meta.get("out_of_scope_assets") or []
    qualifying = meta.get("qualifying_findings") or []
    must_not = meta.get("must_not_do") or []
    accounts = meta.get("test_accounts") or []
    rate_hdrs = meta.get("rate_limits_and_headers") or []
    op_obj = str(meta.get("operator_objective") or "").strip()

    verified: list[str] = []
    unverified: list[dict[str, str]] = []
    followups: list[dict[str, Any]] = []

    # 1. Scope & Asset Boundaries
    if in_scope:
        verified.append(f"Scope & Assets: {len(in_scope)} in-scope target(s) identified.")
    else:
        unverified.append(
            {
                "category": "Scope & Asset Boundaries",
                "status": "Unverified from provided context",
                "detail": "Exact in-scope URLs/domains/APIs were not clearly enumerated in the fetched text.",
            }
        )
        followups.append(
            {
                "id": "BQ-SCOPE",
                "category": "Scope & Asset Boundaries",
                "question": "Which exact domains, URLs, or API endpoints are explicitly in-scope for this engagement?",
                "why": "Testing an out-of-scope host risks disqualification or legal issues.",
                "impact": ["scope", "rules & safety"],
            }
        )
    if not oos_assets and "out of scope" not in low_src and "wyłącz" not in low_src and "poza zakresem" not in low_src:
        unverified.append(
            {
                "category": "Scope & Asset Boundaries",
                "status": "Unverified from provided context",
                "detail": "No explicit out-of-scope assets/subdomains were listed in the fetched source.",
            }
        )

    # 2. Authentication, Accounts & Tier Boundaries
    has_creds = any(
        isinstance(a, dict) and (str(a.get("password") or "").strip() or str(a.get("token") or "").strip())
        for a in accounts
    )
    mentions_auth = any(
        k in f"{low_src}\n{op_obj.lower()}"
        for k in ("account", "konto", "login", "tier", "pro", "lite", "role", "idor", "bola", "authenticated")
    )
    if has_creds:
        verified.append(f"Auth & Accounts: {len(accounts)} test account(s) with credentials/tokens recorded.")
    elif accounts:
        unverified.append(
            {
                "category": "Authentication & Account Rules",
                "status": "Unverified from provided context",
                "detail": f"Test account(s) listed ({len(accounts)}), but password/cookie/JWT token is missing.",
            }
        )
        followups.append(
            {
                "id": "BQ-AUTH",
                "category": "Authentication & Account Rules",
                "question": "Can you share the password, session cookie, or JWT token for the listed test account so authenticated tier/IDOR checks can run?",
                "why": "Without valid session credentials, auth-boundary and tier-escalation probes can only inspect public/unauthenticated endpoints.",
                "impact": ["auth & credentials", "tooling & strategy"],
            }
        )
    elif mentions_auth:
        unverified.append(
            {
                "category": "Authentication & Account Rules",
                "status": "Unverified from provided context",
                "detail": "Self-registration / multi-account IDOR testing rules and test credentials were not verified from source.",
            }
        )

    # 3. Reward Qualification & Proof-of-Concept Bar
    if qualifying or op_obj:
        verified.append(
            f"Reward & PoC Bar: {len(qualifying)} qualifying reward tier/entry(ies)"
            + (" plus explicit operator objective." if op_obj else ".")
        )
    else:
        unverified.append(
            {
                "category": "Reward Qualification & PoC Bar",
                "status": "Unverified from provided context",
                "detail": "Exact financial payout tiers or qualifying vulnerability classes were not explicitly structured in the source.",
            }
        )
        followups.append(
            {
                "id": "BQ-REWARD",
                "category": "Reward Qualification & PoC Bar",
                "question": "Which vulnerability classes or concrete impact proofs qualify for payout in this program?",
                "why": "Knowing the exact payout bar lets the planner prioritize high-ROI exploit chains instead of low-value findings.",
                "impact": ["verification", "tooling & strategy"],
            }
        )

    # 4. Tooling, Automation & Rate-Limit Rules
    has_explicit_rate = any(
        k in low_src
        for k in ("rate limit", "requests per second", "rps", "automated scanner", "skaner", "user-agent", "header")
    )
    if has_explicit_rate or any("user-agent" in str(r).lower() for r in rate_hdrs):
        verified.append("Tooling & Rate Limits: explicit rate-limit, scanner, or custom header guidance detected.")
    else:
        unverified.append(
            {
                "category": "Tooling & Rate-Limit Rules",
                "status": "Unverified from provided context",
                "detail": "No explicit RPS ceiling, automated-scanner ban, or mandatory custom HTTP header was found in source (defaulting to safe moderate pacing).",
            }
        )

    # 5. Prohibitions & Disqualification Traps
    if must_not:
        verified.append(f"Prohibitions & Guardrails: {len(must_not)} guardrail(s) captured.")

    # 6. Submission & Operational Requirements
    has_deadline = any(k in low_src for k in ("okres trwania", "edition", "edycja", "deadline", "ends", "valid until"))
    if has_deadline:
        verified.append("Operational Window: edition / active program duration detected in source.")
    else:
        unverified.append(
            {
                "category": "Submission & Operational Window",
                "status": "Unverified from provided context",
                "detail": "Active program dates/edition window or required submission language were not explicitly stated.",
            }
        )

    return {
        "verified_facts": verified,
        "unverified_gaps": unverified,
        "operator_questions": followups[:4],
    }


class BountyProgramLibrary:
    """Stores and syncs bug bounty program `.md` briefs in `<vault_repo>/bounties/`."""

    def __init__(
        self,
        bounties_dir: Path | str,
        *,
        profile_library: ProfileLibrary | None = None,
        router: LlamaSwapRouter | None = None,
    ) -> None:
        self.profile_library = profile_library
        self.router = router
        if profile_library is not None and profile_library.repo_dir is not None:
            self.dir = profile_library.repo_dir / "bounties"
        else:
            self.dir = Path(bounties_dir).expanduser()
        self.dir.mkdir(parents=True, exist_ok=True)

    def _paths(self, file_stem: str) -> tuple[Path, Path]:
        safe = re.sub(r"[^a-zA-Z0-9._\-]", "-", file_stem).strip("-") or "bounty"
        return self.dir / f"{safe}.md", self.dir / f"{safe}.meta.json"

    def _file_stem_for(self, bounty_id: str, slug: str) -> str:
        bid = (bounty_id or "").strip().upper()
        if bid and not slug.upper().startswith(bid + "-"):
            return f"{bid}-{slug}"
        return slug

    def _next_bounty_id(self) -> str:
        max_n = 0
        for mp in self.dir.glob("*.meta.json"):
            try:
                m = json.loads(mp.read_text(encoding="utf-8"))
                bid = str(m.get("bounty_id") or "").upper()
            except Exception:
                continue
            match = re.match(r"^BP-(\d+)$", bid)
            if match:
                max_n = max(max_n, int(match.group(1)))
        return f"BP-{max_n + 1:04d}"

    def _find_meta_file(self, identifier: str) -> tuple[Path | None, dict[str, Any] | None]:
        """Resolve a bounty brief by BP-XXXX ID, BP-XXXX-APP-NN prefix, slug, file_stem, or URL."""
        key = (identifier or "").strip()
        if not key:
            return None, None
        # If given a linked profile ID like BP-0001-APP-01, extract BP-0001
        bp_m = BOUNTY_ID_RE.search(key)
        bp_key = bp_m.group(1).upper() if bp_m else ""
        key_low = key.lower()
        norm_key = normalize_profile_target(key)

        for mp in sorted(self.dir.glob("*.meta.json")):
            try:
                raw = json.loads(mp.read_text(encoding="utf-8"))
                if not isinstance(raw, dict):
                    continue
            except Exception:
                continue
            bid = str(raw.get("bounty_id") or "").upper()
            slug = str(raw.get("slug") or "").lower()
            stem = mp.stem.replace(".meta", "").lower()
            src = str(raw.get("source_url") or "")
            if (
                (bp_key and bid == bp_key)
                or slug == key_low
                or stem == key_low
                or (src and src.rstrip("/").lower() == key.rstrip("/").lower())
            ):
                return mp, raw
        # Fallback: match against an in-scope target URL/host
        for mp in sorted(self.dir.glob("*.meta.json")):
            try:
                raw = json.loads(mp.read_text(encoding="utf-8"))
                if not isinstance(raw, dict):
                    continue
            except Exception:
                continue
            for item in raw.get("in_scope_targets") or []:
                asset = str(item.get("asset", "") if isinstance(item, dict) else item).strip()
                if not asset:
                    continue
                if normalize_profile_target(asset) == norm_key or (norm_key in asset.lower()):
                    return mp, raw
        return None, None

    def find_bounty_for_target(self, target: str) -> dict[str, Any] | None:
        """Find the bounty program brief whose in-scope targets cover `target`."""
        mp, raw = self._find_meta_file(target)
        if mp is None or raw is None:
            return None
        return self.get_bounty(str(raw.get("bounty_id") or raw.get("slug") or ""))

    def find_bounty_in_text(self, text: str) -> dict[str, Any] | None:
        """Intelligently resolve a vault bounty brief mentioned anywhere in natural-language text.

        Matches (in priority order):
          1. Explicit Bounty ID (`BP-XXXX` or `BP-XXXX-slug` / `BP-XXXX-slug.md`)
          2. Exact `file_stem` or `slug` (e.g. `dashboard-itc`, `bug-bounty-cert-polska`)
          3. Program name, organization, or in-scope asset/hostname mentioned in text
        """
        raw_text = (text or "").strip()
        if not raw_text:
            return None

        # 1. Explicit BP-XXXX ID anywhere in the text
        bp_m = BOUNTY_ID_RE.search(raw_text)
        if bp_m:
            doc = self.get_bounty(bp_m.group(1))
            if doc is not None:
                return doc

        low = raw_text.lower()
        # Strip punctuation to match tokens cleanly
        norm_words = re.sub(r"[^a-z0-9._-]+", " ", low)

        best_score = 0
        best_id = ""
        for meta_path in sorted(self.dir.glob("*.meta.json")):
            try:
                meta = json.loads(meta_path.read_text(encoding="utf-8"))
                if not isinstance(meta, dict):
                    continue
            except Exception:
                continue
            bid = str(meta.get("bounty_id") or meta.get("slug") or "").strip()
            if not bid:
                continue
            score = 0
            file_stem = str(meta.get("file_stem") or meta_path.stem.replace(".meta", "")).lower()
            slug = str(meta.get("slug") or "").lower()
            prog = str(meta.get("program_name") or "").lower()
            org = str(meta.get("organization") or "").lower()
            source_url = str(meta.get("source_url") or "").lower()

            if file_stem and len(file_stem) >= 4 and file_stem in low:
                score = max(score, 100)
            if slug and len(slug) >= 4 and slug in low:
                score = max(score, 95)
            # Match slug without dashes or individual distinctive slug tokens (len >= 5)
            if prog and len(prog) >= 4 and prog in low:
                score = max(score, 90)
            if org and len(org) >= 4 and org in low:
                score = max(score, 80)

            # Check source_url & in_scope_targets hosts/domains
            assets_to_check: list[str] = [source_url] if source_url else []
            for item in meta.get("in_scope_targets") or []:
                if isinstance(item, dict) and item.get("asset"):
                    assets_to_check.append(str(item["asset"]).lower())
            for asset in assets_to_check:
                host = (urlparse(asset).hostname or asset).lower().lstrip("*.")
                if host and len(host) >= 5 and host in low:
                    score = max(score, 92)
                # Match main domain label (e.g. "intothecryptoverse" from "app.intothecryptoverse.com")
                parts = [p for p in host.split(".") if p and p not in ("www", "app", "api", "com", "net", "org", "io", "pl", "eu", "dev")]
                for part in parts:
                    if len(part) >= 5 and part in norm_words:
                        score = max(score, 75)

            if score > best_score:
                best_score = score
                best_id = bid

        if best_id and best_score >= 75:
            return self.get_bounty(best_id)
        return None

    def get_vault_bounty_index(self) -> list[dict[str, Any]]:
        """Compact index of all stored bounty briefs for LLM chat routing and operator Q&A."""
        items: list[dict[str, Any]] = []
        for meta_path in sorted(self.dir.glob("*.meta.json")):
            try:
                meta = json.loads(meta_path.read_text(encoding="utf-8"))
                if not isinstance(meta, dict):
                    continue
            except Exception:
                continue
            in_scope_assets = [
                str(x.get("asset", "")).strip()
                for x in (meta.get("in_scope_targets") or [])
                if isinstance(x, dict) and str(x.get("asset", "")).strip()
            ]
            items.append(
                {
                    "bounty_id": str(meta.get("bounty_id") or "").upper(),
                    "file_stem": str(meta.get("file_stem") or meta_path.stem.replace(".meta", "")),
                    "slug": str(meta.get("slug") or ""),
                    "program_name": str(meta.get("program_name") or ""),
                    "organization": str(meta.get("organization") or ""),
                    "primary_target": in_scope_assets[0] if in_scope_assets else str(meta.get("source_url") or ""),
                    "in_scope_targets": in_scope_assets[:5],
                    "operator_objective": str(meta.get("operator_objective") or "")[:240],
                    "reward_summary": str(meta.get("reward_summary") or "")[:120],
                    "recommended_offensive_mode": str(meta.get("recommended_offensive_mode") or ""),
                    "test_accounts_count": len(meta.get("test_accounts") or []),
                }
            )
        return items

    def list_bounties(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for meta_path in sorted(self.dir.glob("*.meta.json")):
            try:
                meta = json.loads(meta_path.read_text(encoding="utf-8"))
                if not isinstance(meta, dict):
                    continue
            except Exception:
                continue
            bid = str(meta.get("bounty_id") or "").upper()
            linked_profiles = (
                [p["profile_id"] for p in self.profile_library.get_profiles_for_bounty(bid) if p.get("profile_id")]
                if (self.profile_library is not None and bid)
                else []
            )
            out.append(
                {
                    "bounty_id": bid,
                    "slug": meta.get("slug", meta_path.stem.replace(".meta", "")),
                    "file_stem": meta.get("file_stem", meta_path.stem.replace(".meta", "")),
                    "program_name": meta.get("program_name", ""),
                    "organization": meta.get("organization", ""),
                    "platform": meta.get("platform", ""),
                    "source_url": meta.get("source_url", ""),
                    "reward_summary": meta.get("reward_summary", ""),
                    "in_scope_count": len(meta.get("in_scope_targets") or []),
                    "qualifying_count": len(meta.get("qualifying_findings") or []),
                    "must_not_do_count": len(meta.get("must_not_do") or []),
                    "accounts_count": len(meta.get("test_accounts") or []),
                    "linked_profile_ids": linked_profiles,
                    "last_updated": meta.get("last_updated", ""),
                    "md_path": str(meta.get("md_path") or self._paths(meta_path.stem.replace(".meta", ""))[0]),
                }
            )
        out.sort(key=lambda x: str(x.get("last_updated", "")), reverse=True)
        return out

    def get_bounty(self, identifier: str) -> dict[str, Any] | None:
        meta_path, meta = self._find_meta_file(identifier)
        if meta is None or meta_path is None:
            return None
        md_path = meta_path.with_name(meta_path.name.replace(".meta.json", ".md"))
        md_text = md_path.read_text(encoding="utf-8") if md_path.exists() else self.render_markdown(meta)
        return {**meta, "markdown": md_text}

    def add_account(
        self,
        identifier: str,
        *,
        email: str = "",
        username: str = "",
        password: str = "",
        token: str = "",
        role: str = "standard",
        login_url: str = "",
        target_asset: str = "",
        notes: str = "",
        sync_remote: bool = True,
    ) -> dict[str, Any]:
        """Add or update an operator-provided test account inside the bounty program `.md` brief."""
        meta_path, meta = self._find_meta_file(identifier)
        if meta is None or meta_path is None:
            return {"ok": False, "error": f"Bounty program '{identifier}' not found."}

        acct_user = (username or email).strip()
        if not acct_user and not token.strip():
            return {"ok": False, "error": "Provide at least an email/username or auth token for the account."}

        now = _utc_now()
        accounts: list[dict[str, Any]] = list(meta.get("test_accounts") or [])
        entry = {
            "role": (role or "standard").strip(),
            "target_asset": target_asset.strip() or (
                str((meta.get("in_scope_targets") or [{}])[0].get("asset", ""))
                if meta.get("in_scope_targets") and isinstance(meta["in_scope_targets"][0], dict)
                else ""
            ),
            "email": email.strip(),
            "username": acct_user,
            "password": password.strip(),
            "token": token.strip(),
            "login_url": login_url.strip(),
            "notes": notes.strip()[:400],
            "added_at": now,
        }
        # Update existing account if same username + role + target_asset
        replaced = False
        for idx, prev in enumerate(accounts):
            if (
                prev.get("username") == entry["username"]
                and prev.get("role") == entry["role"]
                and prev.get("target_asset") == entry["target_asset"]
            ):
                accounts[idx] = entry
                replaced = True
                break
        if not replaced:
            accounts.append(entry)

        meta["test_accounts"] = accounts
        meta["last_updated"] = now
        if not meta.get("bounty_id"):
            meta["bounty_id"] = self._next_bounty_id()
        bid = str(meta["bounty_id"]).upper()
        slug = str(meta.get("slug") or meta_path.stem.replace(".meta", ""))
        stem = self._file_stem_for(bid, slug)
        md_path, new_meta_path = self._paths(stem)
        meta["file_stem"] = stem
        meta["md_path"] = str(md_path)
        md_text = self.render_markdown(meta)
        md_path.write_text(md_text, encoding="utf-8")
        new_meta_path.write_text(json.dumps(meta, indent=2, ensure_ascii=False), encoding="utf-8")

        sync_info: dict[str, Any] = {"ok": False, "last_sync_status": "local_only"}
        if (
            sync_remote
            and self.profile_library is not None
            and self.profile_library.auto_sync
            and self.profile_library.repo_dir is not None
            and (self.profile_library.repo_dir / ".git").exists()
        ):
            sync_info = self.profile_library.sync_to_remote(bid, f"add test account ({entry['role']}) to {bid}")

        return {
            "ok": True,
            "bounty": {**meta, "markdown": md_text},
            "account": entry,
            "git_sync": sync_info,
        }

    async def update_bounty(
        self,
        identifier: str,
        update_instructions: str,
        *,
        attachments: list[dict[str, Any]] | None = None,
        sync_remote: bool = True,
    ) -> dict[str, Any]:
        """Intelligently update an existing bounty program brief (`BP-XXXX-*.md`) using AI merge + deterministic fallback.

        Preserves all unrelated existing fields, credentials, and scope rules while integrating
        the operator's new instructions (authentication flows, testing notes, scope/rule changes,
        account details, objective updates, etc.).
        """
        meta_path, existing_meta = self._find_meta_file(identifier)
        if existing_meta is None or meta_path is None:
            return {"ok": False, "error": f"Bounty program '{identifier}' not found."}

        extra_parts = [update_instructions.strip()] if (update_instructions or "").strip() else []
        for att in attachments or []:
            content = str(att.get("content") or "").strip()
            if content:
                extra_parts.append(f"[Attached: {att.get('filename', 'update.txt')}]\n{content[:15000]}")
        full_instructions = "\n\n".join(p for p in extra_parts if p).strip()
        if not full_instructions:
            return {"ok": False, "error": "No update instructions provided."}

        meta = json.loads(json.dumps(existing_meta))
        now = _utc_now()
        changes: list[str] = []
        assistant_notes = ""

        # Snapshot existing brief without huge redundant fields for the LLM prompt
        existing_snapshot = {
            k: v
            for k, v in meta.items()
            if k not in ("markdown", "understanding_audit", "md_path")
        }
        # Never expose raw secrets unnecessarily, but show presence so LLM preserves them
        redacted_accounts = []
        for acc in meta.get("test_accounts") or []:
            if isinstance(acc, dict):
                redacted_accounts.append(
                    {
                        "email": acc.get("email", ""),
                        "username": acc.get("username", ""),
                        "role": acc.get("role", ""),
                        "target_asset": acc.get("target_asset", ""),
                        "login_url": acc.get("login_url", ""),
                        "has_password": bool(acc.get("password")),
                        "has_token": bool(acc.get("token")),
                        "notes": acc.get("notes", ""),
                    }
                )
        existing_snapshot["test_accounts"] = redacted_accounts

        llm_patch: dict[str, Any] | None = None
        if self.router is not None:
            try:
                sys_prompt = (
                    "You are a senior bug bounty strategist maintaining a structured RedLoom bounty program brief.\n"
                    "The operator wants to UPDATE an existing bounty brief with new information or corrections.\n\n"
                    "RULES:\n"
                    "1. Merge the operator's update instructions cleanly into the right structured fields while "
                    "PRESERVING all unrelated existing information (scope, payouts, objectives, rules, accounts).\n"
                    "2. Put operational instructions, authentication/login workflows (e.g., email OTP / magic link / "
                    "tier-specific endpoint discovery notes), and special testing hints into `testing_notes` (return "
                    "the complete updated list of strings, preserving any existing `testing_notes`).\n"
                    "3. If the update mentions a test account (existing or new) — e.g., how to log in, what tier it "
                    "uses, login URL, or credentials — include an entry in `account_updates` with updated `notes` "
                    "(and leave `password`/`token` empty unless the operator explicitly provided a new secret).\n"
                    "4. Only include fields in your JSON patch that actually need to be added or updated. Never wipe "
                    "existing fields by passing empty lists unless the operator explicitly asked to remove them.\n"
                    "5. Always populate `change_summary` with 1-5 clear bullet points summarizing what changed.\n"
                    "6. Optionally set `assistant_notes` with a brief, honest operational note if relevant (for example, "
                    "if the update describes reading an email inbox for an OTP/temp code, note that RedLoom's autonomous "
                    "scanner does not automatically access external Gmail inboxes unless an email integration/session is "
                    "provided, so the operator can also import an authenticated session via the Sessions menu).\n"
                    "Return STRICT JSON matching the BountyProgramUpdatePatch schema."
                )
                user_prompt = (
                    f"EXISTING BOUNTY BRIEF ({meta.get('bounty_id', identifier)}):\n"
                    f"{json.dumps(existing_snapshot, indent=2, ensure_ascii=False)[:14000]}\n\n"
                    f"OPERATOR UPDATE INSTRUCTIONS:\n{full_instructions[:8000]}"
                )
                resp = await self.router.chat(
                    role="orchestrator",
                    messages=[
                        {"role": "system", "content": sys_prompt},
                        {"role": "user", "content": user_prompt},
                    ],
                    json_schema=BOUNTY_UPDATE_SCHEMA,
                    temperature=0.1,
                    max_tokens=2200,
                )
                parsed = resp.parsed_json
                if not isinstance(parsed, dict) and resp.content:
                    m = re.search(r"\{.*\}", resp.content, re.DOTALL)
                    if m:
                        try:
                            parsed = json.loads(m.group(0))
                        except Exception:
                            parsed = None
                if isinstance(parsed, dict):
                    llm_patch = parsed
            except Exception:
                llm_patch = None

        if isinstance(llm_patch, dict):
            scalar_fields = (
                "program_name",
                "organization",
                "program_overview",
                "reward_summary",
                "operator_objective",
                "operator_brief",
                "recommended_offensive_mode",
            )
            for key in scalar_fields:
                val = llm_patch.get(key)
                if isinstance(val, str) and val.strip():
                    meta[key] = val.strip()

            list_fields = (
                "in_scope_targets",
                "out_of_scope_assets",
                "qualifying_findings",
                "conditions_of_success",
                "must_not_do",
                "out_of_scope_vulns",
                "rate_limits_and_headers",
                "submission_requirements",
                "recommended_tools",
                "recommended_harnesses",
                "testing_notes",
            )
            for key in list_fields:
                val = llm_patch.get(key)
                if isinstance(val, list) and len(val) > 0:
                    if key == "in_scope_targets":
                        cleaned = self._filter_junk_targets(val)
                        if cleaned:
                            meta[key] = cleaned
                    else:
                        meta[key] = val

            # Merge account updates without wiping existing passwords/tokens
            acct_updates = llm_patch.get("account_updates")
            if isinstance(acct_updates, list) and acct_updates:
                accounts: list[dict[str, Any]] = list(meta.get("test_accounts") or [])
                default_asset = ""
                if meta.get("in_scope_targets") and isinstance(meta["in_scope_targets"][0], dict):
                    default_asset = str(meta["in_scope_targets"][0].get("asset") or "")
                for upd in acct_updates:
                    if not isinstance(upd, dict):
                        continue
                    email = str(upd.get("email") or "").strip()
                    uname = str(upd.get("username") or email).strip()
                    if not uname and not str(upd.get("token") or "").strip():
                        continue
                    matched_idx = -1
                    for idx, prev in enumerate(accounts):
                        if not isinstance(prev, dict):
                            continue
                        prev_u = str(prev.get("username") or prev.get("email") or "").strip().lower()
                        if prev_u and prev_u == uname.lower():
                            matched_idx = idx
                            break
                    if matched_idx >= 0:
                        prev = dict(accounts[matched_idx])
                        if email:
                            prev["email"] = email
                        if uname:
                            prev["username"] = uname
                        if str(upd.get("role") or "").strip():
                            prev["role"] = str(upd["role"]).strip()
                        if str(upd.get("target_asset") or "").strip():
                            prev["target_asset"] = str(upd["target_asset"]).strip()
                        if str(upd.get("login_url") or "").strip():
                            prev["login_url"] = str(upd["login_url"]).strip()
                        if str(upd.get("password") or "").strip():
                            prev["password"] = str(upd["password"]).strip()
                        if str(upd.get("token") or "").strip():
                            prev["token"] = str(upd["token"]).strip()
                        if str(upd.get("notes") or "").strip():
                            prev["notes"] = str(upd["notes"]).strip()[:800]
                        accounts[matched_idx] = prev
                    else:
                        accounts.append(
                            {
                                "role": str(upd.get("role") or "standard").strip(),
                                "target_asset": str(upd.get("target_asset") or default_asset).strip(),
                                "email": email or uname,
                                "username": uname,
                                "password": str(upd.get("password") or "").strip(),
                                "token": str(upd.get("token") or "").strip(),
                                "login_url": str(upd.get("login_url") or "").strip(),
                                "notes": str(upd.get("notes") or "").strip()[:800],
                                "added_at": now,
                            }
                        )
                meta["test_accounts"] = accounts

            raw_changes = llm_patch.get("change_summary") or []
            if isinstance(raw_changes, list):
                changes = [str(c).strip() for c in raw_changes if str(c).strip()][:8]
            assistant_notes = str(llm_patch.get("assistant_notes") or "").strip()

        # Deterministic safety net: ensure the operator's new instructions are always captured even offline
        # or if the LLM returned an empty/minimal patch.
        existing_notes: list[str] = [str(n).strip() for n in (meta.get("testing_notes") or []) if str(n).strip()]
        if llm_patch is None or not changes:
            if full_instructions not in existing_notes:
                existing_notes.append(full_instructions)
                meta["testing_notes"] = existing_notes
                changes.append("Recorded operator operational/authentication note in `testing_notes`.")
            # Enrich matching test account notes if an email from the update matches an account
            parsed_acc = parse_account_details_from_text(full_instructions)
            em = parsed_acc.get("email", "").strip().lower()
            if em:
                accounts = list(meta.get("test_accounts") or [])
                matched = False
                for idx, prev in enumerate(accounts):
                    if not isinstance(prev, dict):
                        continue
                    prev_em = str(prev.get("email") or prev.get("username") or "").strip().lower()
                    if prev_em == em:
                        prev_copy = dict(prev)
                        old_n = str(prev_copy.get("notes") or "").strip()
                        if full_instructions[:240] not in old_n:
                            prev_copy["notes"] = (f"{old_n} | {full_instructions[:500]}" if old_n else full_instructions[:500])[:800]
                        if parsed_acc.get("password"):
                            prev_copy["password"] = parsed_acc["password"]
                        if parsed_acc.get("token"):
                            prev_copy["token"] = parsed_acc["token"]
                        if parsed_acc.get("login_url"):
                            prev_copy["login_url"] = parsed_acc["login_url"]
                        accounts[idx] = prev_copy
                        matched = True
                        changes.append(f"Updated test account notes for `{em}`.")
                        break
                if not matched:
                    default_asset = ""
                    if meta.get("in_scope_targets") and isinstance(meta["in_scope_targets"][0], dict):
                        default_asset = str(meta["in_scope_targets"][0].get("asset") or "")
                    accounts.append(
                        {
                            "role": parsed_acc.get("role") or "standard",
                            "target_asset": parsed_acc.get("target_asset") or default_asset,
                            "email": em,
                            "username": em,
                            "password": parsed_acc.get("password", ""),
                            "token": parsed_acc.get("token", ""),
                            "login_url": parsed_acc.get("login_url", ""),
                            "notes": full_instructions[:600],
                            "added_at": now,
                        }
                    )
                    changes.append(f"Added mentioned test account `{em}` with authentication notes.")
                meta["test_accounts"] = accounts
            if not changes:
                changes.append("Updated bounty brief metadata with operator instructions.")

        # Persist updated meta + rendered markdown
        if not meta.get("bounty_id"):
            meta["bounty_id"] = self._next_bounty_id()
        bid = str(meta["bounty_id"]).upper()
        slug = str(meta.get("slug") or meta_path.stem.replace(".meta", ""))
        stem = self._file_stem_for(bid, slug)
        md_path, new_meta_path = self._paths(stem)
        meta["file_stem"] = stem
        meta["md_path"] = str(md_path)
        meta["last_updated"] = now
        audit_corpus = "\n".join(
            [
                str(meta.get("operator_brief") or ""),
                str(meta.get("program_overview") or ""),
                "\n".join(str(x) for x in (meta.get("testing_notes") or [])),
                full_instructions,
            ]
        )
        meta["understanding_audit"] = audit_bounty_understanding(meta, audit_corpus)
        md_text = self.render_markdown(meta)
        md_path.write_text(md_text, encoding="utf-8")
        new_meta_path.write_text(json.dumps(meta, indent=2, ensure_ascii=False), encoding="utf-8")

        sync_info: dict[str, Any] = {"ok": False, "last_sync_status": "local_only"}
        if (
            sync_remote
            and self.profile_library is not None
            and self.profile_library.auto_sync
            and self.profile_library.repo_dir is not None
            and (self.profile_library.repo_dir / ".git").exists()
        ):
            sync_info = self.profile_library.sync_to_remote(
                bid,
                f"update bounty program {meta.get('program_name', bid)}",
            )

        return {
            "ok": True,
            "bounty": {**meta, "markdown": md_text},
            "changes": changes,
            "assistant_notes": assistant_notes,
            "git_sync": sync_info,
        }

    def migrate_legacy_ids(self) -> list[str]:
        """Assign BP-XXXX IDs and prefixed filenames to any legacy bounty docs missing an ID."""
        migrated: list[str] = []
        for mp in sorted(self.dir.glob("*.meta.json")):
            try:
                meta = json.loads(mp.read_text(encoding="utf-8"))
                if not isinstance(meta, dict):
                    continue
            except Exception:
                continue
            if meta.get("bounty_id") and mp.name.startswith(str(meta["bounty_id"]) + "-"):
                continue
            bid = str(meta.get("bounty_id") or self._next_bounty_id()).upper()
            slug = str(meta.get("slug") or mp.stem.replace(".meta", ""))
            stem = self._file_stem_for(bid, slug)
            new_md, new_meta = self._paths(stem)
            old_md = mp.with_name(mp.name.replace(".meta.json", ".md"))
            meta["bounty_id"] = bid
            meta["slug"] = slug
            meta["file_stem"] = stem
            meta["md_path"] = str(new_md)
            meta["last_updated"] = _utc_now()
            new_md.write_text(self.render_markdown(meta), encoding="utf-8")
            new_meta.write_text(json.dumps(meta, indent=2, ensure_ascii=False), encoding="utf-8")
            if mp.resolve() != new_meta.resolve():
                mp.unlink(missing_ok=True)
            if old_md.exists() and old_md.resolve() != new_md.resolve():
                old_md.unlink(missing_ok=True)
            migrated.append(bid)
        return migrated

    async def create_from_url(
        self,
        url: str,
        *,
        pasted_text: str = "",
        attachments: list[dict[str, Any]] | None = None,
        sync_remote: bool = True,
    ) -> dict[str, Any]:
        """Fetch/analyze a bounty program URL (and optional attached text) and write `bounties/<slug>.md`."""
        platform = detect_platform(url)
        fetched: dict[str, Any] = {"ok": False, "source": "operator_input", "blocked_by_antibot": False, "text": "", "json_data": None, "title": ""}

        extra_text_parts: list[str] = []
        if pasted_text.strip():
            extra_text_parts.append(pasted_text.strip())
        for att in attachments or []:
            content = str(att.get("content") or "").strip()
            if content:
                extra_text_parts.append(f"[Attached: {att.get('filename', 'policy.txt')}]\n{content[:25000]}")
        operator_text = "\n\n".join(extra_text_parts)

        if url.startswith(("http://", "https://")):
            fetched = await fetch_bounty_page(url)

        # Place operator-provided instructions FIRST so they are never truncated by large fetched pages
        combined_parts: list[str] = []
        if operator_text:
            combined_parts.append(
                "=== OPERATOR-PROVIDED BOUNTY BRIEF & OBJECTIVES (HIGHEST PRIORITY) ===\n" + operator_text
            )
        if fetched.get("text"):
            combined_parts.append("=== FETCHED TARGET / PROGRAM PAGE ===\n" + str(fetched.get("text")))
        combined_text = "\n\n".join(combined_parts).strip()

        if fetched.get("blocked_by_antibot") and not operator_text:
            return {
                "ok": False,
                "blocked_by_antibot": True,
                "source_url": url,
                "platform": platform,
                "error": fetched.get("error") or "Anti-bot/CAPTCHA challenge encountered.",
            }

        if not combined_text:
            return {
                "ok": False,
                "blocked_by_antibot": False,
                "source_url": url,
                "platform": platform,
                "error": fetched.get("error") or f"Could not fetch readable policy content from {url}.",
            }

        # Build a clean, high-signal semantic digest for the AI strategist (prioritizing
        # operator instructions + structured API sections over raw HTML/JS noise).
        ai_source_text = self._prepare_source_for_ai(fetched, operator_text, combined_text)

        # Deterministic baseline extraction (used only as offline/no-LLM fallback or structure scaffold)
        base_spec = _extract_deterministic_from_json(
            url,
            platform,
            fetched.get("json_data") if isinstance(fetched.get("json_data"), dict) else {},
            combined_text,
        )
        if fetched.get("title") and base_spec["program_name"] == bounty_url_to_slug(url):
            base_spec["program_name"] = str(fetched["title"])
        base_spec, det_accounts = _enrich_spec_from_operator_text(url, platform, operator_text, base_spec)

        # AI-first extraction (local orchestrator LLM authors the full structured brief)
        spec = await self._llm_extract_spec(url, platform, ai_source_text, operator_text, base_spec)
        spec, final_accounts = _enrich_spec_from_operator_text(url, platform, operator_text, spec)
        slug = bounty_url_to_slug(url, spec.get("program_name", ""))
        existing_mp, existing_meta = self._find_meta_file(url)
        if existing_meta is None:
            existing_mp, existing_meta = self._find_meta_file(slug)
        bounty_id = str((existing_meta or {}).get("bounty_id") or self._next_bounty_id()).upper()
        existing_accounts = list((existing_meta or {}).get("test_accounts") or [])
        now = _utc_now()
        for acc in final_accounts or det_accounts:
            uname = str(acc.get("username") or acc.get("email") or "").strip()
            if uname and not any(str(prev.get("username") or prev.get("email") or "").strip().lower() == uname.lower() for prev in existing_accounts):
                existing_accounts.append(
                    {
                        "role": str(acc.get("role") or "standard"),
                        "target_asset": str(acc.get("target_asset") or url.rstrip("/")),
                        "email": str(acc.get("email") or uname),
                        "username": uname,
                        "password": "",
                        "token": "",
                        "login_url": "",
                        "notes": str(acc.get("notes") or "")[:400],
                        "added_at": now,
                    }
                )
        stem = self._file_stem_for(bounty_id, slug)
        md_path, meta_path = self._paths(stem)

        meta: dict[str, Any] = {
            **spec,
            "bounty_id": bounty_id,
            "slug": slug,
            "file_stem": stem,
            "platform": platform,
            "source_url": url,
            "fetch_source": fetched.get("source", "operator_input"),
            "test_accounts": existing_accounts,
            "last_updated": now,
            "md_path": str(md_path),
        }
        meta["understanding_audit"] = audit_bounty_understanding(meta, combined_text)
        md_text = self.render_markdown(meta)
        md_path.write_text(md_text, encoding="utf-8")
        meta_path.write_text(json.dumps(meta, indent=2, ensure_ascii=False), encoding="utf-8")

        if (
            sync_remote
            and self.profile_library is not None
            and self.profile_library.auto_sync
            and self.profile_library.repo_dir is not None
            and (self.profile_library.repo_dir / ".git").exists()
        ):
            threading.Thread(
                target=self.profile_library.sync_to_remote,
                args=(bounty_id, f"update bounty program {meta['program_name']}"),
                daemon=True,
            ).start()

        return {"ok": True, "bounty": {**meta, "markdown": md_text}}

    @staticmethod
    def _prepare_source_for_ai(
        fetched: dict[str, Any],
        operator_text: str,
        combined_text: str,
    ) -> str:
        """Build a clean, high-signal semantic digest for the AI extractor.

        For structured public API responses (e.g. Intigriti 95KB JSON, YesWeHack JSON),
        this extracts the meaningful program sections (name, org, description, scope,
        out-of-scope, bounty tables, rules of engagement, FAQs) and strips HTML/noise
        so key policy sections are never truncated away.
        """
        parts: list[str] = []
        if operator_text:
            parts.append(
                "=== OPERATOR-PROVIDED BOUNTY BRIEF & OBJECTIVES (HIGHEST PRIORITY) ===\n"
                + operator_text[:10000]
            )

        data = fetched.get("json_data")
        if isinstance(data, dict) and data:
            def _clean_val(val: Any, limit: int = 4500) -> str:
                if val is None:
                    return ""
                if isinstance(val, str):
                    txt = _strip_html_to_text(val) if "<" in val and ">" in val else val.strip()
                    return txt[:limit]
                txt = json.dumps(val, ensure_ascii=False, indent=1)
                if "<" in txt and ">" in txt:
                    txt = re.sub(r"<[^>]+>", " ", txt)
                    txt = re.sub(r"\s{2,}", " ", txt)
                return txt[:limit]

            sec_map = [
                ("PROGRAM IDENTITY", {k: data.get(k) for k in ("name", "title", "companyName", "companyHandle", "handle", "industry", "slug", "status", "averagePayout", "minBounty", "maxBounty", "min_bounty", "max_bounty") if data.get(k) is not None}, 1200),
                ("PROGRAM DESCRIPTION", data.get("description") or data.get("business_unit") or data.get("intro"), 4000),
                ("IN-SCOPE ASSETS", data.get("inScopes") or data.get("assetsCollection") or data.get("scopes") or data.get("domains"), 7500),
                ("OUT-OF-SCOPE ASSETS & EXCLUSIONS", data.get("outOfScopes") or data.get("out_of_scope") or data.get("outOfScope"), 4500),
                ("BOUNTY TABLES & REWARDS", data.get("bountyTables") or data.get("bounties") or data.get("reward_grid_default") or data.get("rewards"), 5500),
                ("RULES OF ENGAGEMENT & TESTING POLICY", data.get("rulesOfEngagements") or data.get("rules") or data.get("rules_html") or data.get("policy"), 6000),
                ("FAQS & SEVERITY ASSESSMENTS", data.get("faqs") or data.get("severityAssessments"), 3500),
            ]
            digest_chunks: list[str] = []
            for label, val, lim in sec_map:
                if val:
                    cleaned = _clean_val(val, limit=lim)
                    if cleaned:
                        digest_chunks.append(f"--- {label} ---\n{cleaned}")
            if digest_chunks:
                parts.append("=== STRUCTURED PROGRAM API DATA ===\n" + "\n\n".join(digest_chunks))
                return "\n\n".join(parts)[:30000]

        if combined_text:
            parts.append(combined_text[:28000])
        return "\n\n".join(parts)[:30000]

    @staticmethod
    def _filter_junk_targets(targets: list[Any]) -> list[Any]:
        """Remove third-party CDN/analytics/cookie-banner or truncated host artifacts from target lists."""
        junk_markers = (
            "datocms-assets.com",
            "datocms.com",
            "datocm",
            "cookieyes.com",
            "googletagmanager.com",
            "google-analytics.com",
            "fonts.googleapis.com",
            "fonts.gstatic.com",
            "cloudflareinsights.com",
            "sentry.io",
            "intercom.io",
            "segment.com",
            "hotjar.com",
            "doubleclick.net",
        )
        cleaned: list[Any] = []
        for item in targets:
            asset_str = str(item.get("asset", "") if isinstance(item, dict) else item).strip().lower()
            if not asset_str:
                continue
            if any(jm in asset_str for jm in junk_markers):
                continue
            cleaned.append(item)
        return cleaned

    async def _llm_extract_spec(
        self,
        url: str,
        platform: str,
        raw_text: str,
        operator_text: str,
        fallback: dict[str, Any],
    ) -> dict[str, Any]:
        if self.router is None:
            return fallback
        try:
            prompt = (
                f"You are analyzing the bug bounty program on {platform} ({url}).\n"
                "Read the ENTIRE source data carefully and author a complete, accurate, high-signal JSON brief "
                "for an autonomous penetration-testing harness.\n\n"
                "CRITICAL REQUIREMENTS:\n"
                "1. `program_overview`: Write a crisp, factual 2-4 sentence executive overview of the organization, "
                "what the product/platform does, its key attack surfaces (web, API, mobile, auth, payments, etc.), "
                "and any special testing prerequisites.\n"
                "2. `organization`: Extract the REAL company/organization running the program (e.g. 'Allegro sp. z o.o.'), "
                "NOT the bug bounty platform name ('Intigriti', 'YesWeHack', 'HackerOne') unless the platform itself is the target.\n"
                "3. `in_scope_targets`: Extract EVERY real in-scope domain, URL, wildcard, API, or mobile app from the scope data. "
                "NEVER include CDN, CMS, cookie-banner, analytics, font, or bounty-portal URLs (such as datocms, cookieyes, googleapis, intigriti.com). "
                "If no real in-scope targets exist in the source text, return an empty list [].\n"
                "4. `qualifying_findings` & `reward_summary`: Extract ALL severity tiers and exact payout ranges/currencies from the bounty tables.\n"
                "5. `must_not_do`, `out_of_scope_assets`, `out_of_scope_vulns`, `rate_limits_and_headers`: Capture ALL program-specific "
                "rules of engagement, required custom User-Agent/researcher headers, test-account requirements, and prohibited actions.\n"
                "6. HIGHEST PRIORITY FOR OPERATOR INPUT: If operator-provided instructions or custom bounty goals exist "
                "(e.g., tier/plan upgrade, specific endpoints, specific accounts), capture them into `operator_objective`, "
                "`qualifying_findings`, `conditions_of_success`, `detected_accounts`, and `must_not_do`.\n"
                "7. Never invent payouts, targets, or rules not supported by the source data.\n\n"
                f"SOURCE DATA:\n{raw_text[:28000]}"
            )
            resp = await self.router.chat(
                role="orchestrator",
                messages=[
                    {
                        "role": "system",
                        "content": (
                            "You are a senior bug bounty strategist and security architect. "
                            "You analyze raw bug bounty program policies and API payloads to produce accurate, "
                            "structured, machine-actionable JSON briefs — never blindly copying HTML/CDN junk."
                        ),
                    },
                    {"role": "user", "content": prompt},
                ],
                json_schema=BOUNTY_EXTRACT_SCHEMA,
                temperature=0.1,
                max_tokens=3200,
            )
            data = resp.parsed_json
            if not isinstance(data, dict) and resp.content:
                m = re.search(r"\{.*\}", resp.content, re.DOTALL)
                if m:
                    try:
                        data = json.loads(m.group(0))
                    except Exception:
                        data = None
            if isinstance(data, dict):
                merged = dict(fallback)
                for key in (
                    "program_name",
                    "organization",
                    "program_overview",
                    "reward_currency",
                    "reward_summary",
                    "submission_url",
                    "operator_objective",
                    "recommended_offensive_mode",
                ):
                    if data.get(key):
                        merged[key] = str(data[key]).strip()
                # Trust AI-curated lists directly (including explicit [] for in_scope_targets so
                # regex-scraped HTML/CDN garbage never overrides AI judgment).
                for list_key in (
                    "in_scope_targets",
                    "out_of_scope_assets",
                    "qualifying_findings",
                    "conditions_of_success",
                    "must_not_do",
                    "out_of_scope_vulns",
                    "rate_limits_and_headers",
                    "submission_requirements",
                    "recommended_tools",
                    "recommended_harnesses",
                    "detected_accounts",
                ):
                    if isinstance(data.get(list_key), list):
                        if list_key == "in_scope_targets":
                            merged[list_key] = self._filter_junk_targets(data[list_key])
                        elif data[list_key] or list_key in ("out_of_scope_assets", "qualifying_findings"):
                            merged[list_key] = data[list_key]
                return merged
        except Exception:
            pass
        # Even on fallback, strip any junk CDN/truncated host artifacts
        fallback = dict(fallback)
        if isinstance(fallback.get("in_scope_targets"), list):
            fallback["in_scope_targets"] = self._filter_junk_targets(fallback["in_scope_targets"])
        return fallback

    @staticmethod
    def render_markdown(meta: dict[str, Any]) -> str:
        """Render the optimized, reward-focused bug bounty Markdown brief."""
        in_scope = meta.get("in_scope_targets") or []
        qualifying = meta.get("qualifying_findings") or []
        conditions = meta.get("conditions_of_success") or []
        must_not = meta.get("must_not_do") or []
        oos_assets = meta.get("out_of_scope_assets") or []
        oos_vulns = meta.get("out_of_scope_vulns") or []
        rate_hdrs = meta.get("rate_limits_and_headers") or []
        sub_reqs = meta.get("submission_requirements") or []
        rec_tools = meta.get("recommended_tools") or []
        rec_harnesses = meta.get("recommended_harnesses") or []

        bid = str(meta.get("bounty_id") or "").upper()
        title_prefix = f"[{bid}] " if bid else ""
        accounts = meta.get("test_accounts") or []
        op_objective = str(meta.get("operator_objective") or "").strip()
        op_brief = str(meta.get("operator_brief") or "").strip()
        testing_notes = [str(n).strip() for n in (meta.get("testing_notes") or []) if str(n).strip()]
        overview = str(meta.get("program_overview") or "").strip()
        rec_off_mode = str(meta.get("recommended_offensive_mode") or "posture").strip()
        lines: list[str] = [
            f"# {title_prefix}Bug Bounty Program Brief — {meta.get('program_name') or meta.get('slug')}",
            "",
            f"- **Bounty Program ID:** `{bid or 'unassigned'}`",
            f"- **Last Updated:** `{meta.get('last_updated', '')}`",
            f"- **Organization:** `{meta.get('organization', '')}`",
            f"- **Platform:** `{meta.get('platform', '')}`",
            f"- **Program URL:** {meta.get('source_url', '')}",
            f"- **Reward Range / Summary:** `{meta.get('reward_summary', 'See reward table')}`",
            f"- **Submission Portal:** {meta.get('submission_url') or meta.get('source_url', '')}",
            "",
            "---",
            "",
        ]
        if overview:
            lines += [
                "## Program Overview",
                "",
                overview,
                "",
            ]
        if op_objective or op_brief or testing_notes:
            lines += [
                "## 0. Operator-Specified Bounty Objective & Custom Brief",
                "",
            ]
            if op_objective:
                lines.append(f"**Primary Reward Objective:** {op_objective}")
                lines.append("")
            if op_brief:
                lines.append("**Verbatim Operator Instructions:**")
                lines.append(f"> {op_brief}")
                lines.append("")
            if testing_notes:
                lines.append("### Operational, Authentication & Testing Notes")
                lines.append("")
                for note in testing_notes:
                    lines.append(f"- {note}")
                lines.append("")
        lines += [
            "## 1. Target & In-Scope Assets",
            "",
        ]
        if in_scope:
            lines.append("| Asset / Target | Type | Tier / Criticality | Notes |")
            lines.append("|---|---|---|---|")
            for item in in_scope:
                if isinstance(item, dict):
                    asset = str(item.get("asset", "")).replace("|", "\\|")
                    atype = str(item.get("asset_type", "")).replace("|", "\\|")
                    tier = str(item.get("tier", "")).replace("|", "\\|")
                    notes = str(item.get("notes", "")).replace("|", "\\|").replace("\n", " ")[:140]
                    lines.append(f"| `{asset}` | `{atype}` | `{tier}` | {notes} |")
                else:
                    lines.append(f"| `{str(item)}` | `asset` | `standard` | |")
        else:
            lines.append("_Review the program URL directly to confirm exact in-scope assets before running active probes._")
        lines.append("")

        # Section 2: Financial Reward Qualification Matrix (PRIMARY GOAL)
        lines += [
            "## 2. Financial Reward Qualification Matrix (Qualifying Findings)",
            "",
            "_Every vulnerability class and severity tier below qualifies for financial payout under this program:_",
            "",
        ]
        if qualifying:
            lines.append("| Severity / Category | Financial Reward | Qualifying Vulnerability Classes | Notes |")
            lines.append("|---|---|---|---|")
            for q in qualifying:
                if isinstance(q, dict):
                    sev = str(q.get("severity_or_category", "")).replace("|", "\\|")
                    rew = str(q.get("reward_amount", "")).replace("|", "\\|")
                    vulns = str(q.get("qualifying_vulns", "")).replace("|", "\\|").replace("\n", " ")
                    notes = str(q.get("notes", "")).replace("|", "\\|").replace("\n", " ")
                    lines.append(f"| **{sev}** | `{rew}` | {vulns} | {notes} |")
        else:
            lines.append("_Exact payout tiers were not published in structured text — verify reward table on the portal._")
        lines.append("")

        # Section 3: Conditions of Success
        lines += ["## 3. Conditions of Success (How to Earn the Bounty)", ""]
        for c in conditions:
            lines.append(f"- {c}")
        lines.append("")

        # Section 4: Strict Disqualification & Legal Guardrails
        lines += [
            "## 4. What the Pen-Test MUST NOT Do (Disqualification & Legal Guardrails)",
            "",
            "> Violating any rule below risks immediate disqualification from financial rewards and/or legal liability.",
            "",
        ]
        for rule in must_not:
            lines.append(f"- **PROHIBITED:** {rule}")
        lines.append("")

        if oos_assets:
            lines += ["### Explicitly Out-of-Scope Assets", ""]
            for a in oos_assets:
                lines.append(f"- `{a}`")
            lines.append("")

        if oos_vulns:
            lines += ["### Non-Qualifying / Out-of-Scope Vulnerability Classes", ""]
            for v in oos_vulns:
                lines.append(f"- {v}")
            lines.append("")

        if rate_hdrs:
            lines += ["### Rate Limits, Test Accounts & Required Headers", ""]
            for rh in rate_hdrs:
                lines.append(f"- {rh}")
            lines.append("")

        # Section 5: Recommended RedLoom Configuration
        lines += [
            "## 5. Recommended `redloom` Assessment Configuration",
            "",
            "- **Recommended Autonomy Mode:** `autonomous` (after Socratic pre-mission clarification of any unverified gaps)",
            f"- **Recommended Tools:** {', '.join(f'`{t}`' for t in rec_tools) or '`http_probe`, `surface_intel`, `auth_fuzz`, `nuclei`'}",
            f"- **Recommended Secondary Harnesses:** {', '.join(f'`{h}`' for h in rec_harnesses) or '`strixctl`'}",
            "",
        ]

        # Section 6: Operator-Provided Test Accounts
        lines += ["## 6. Test Accounts (Operator-Provided)", ""]
        if accounts:
            lines.append("| Role / Tier | Target Asset | Username / Email | Login URL | Credential / Token | Added |")
            lines.append("|---|---|---|---|---|---|")
            for acc in accounts:
                role = str(acc.get("role", "standard")).replace("|", "\\|")
                asset = str(acc.get("target_asset", "")).replace("|", "\\|")
                user = str(acc.get("username") or acc.get("email") or "").replace("|", "\\|")
                lurl = str(acc.get("login_url", "")).replace("|", "\\|")
                cred_bits = []
                if acc.get("password"):
                    cred_bits.append(f"password: `{acc['password']}`")
                if acc.get("token"):
                    cred_bits.append(f"token: `{acc['token']}`")
                cred_str = " / ".join(cred_bits) or "_see notes_"
                added = str(acc.get("added_at", ""))
                lines.append(f"| `{role}` | `{asset}` | `{user}` | {lurl or '—'} | {cred_str} | `{added}` |")
            lines.append("")
            noted_accts = [a for a in accounts if isinstance(a, dict) and str(a.get("notes") or "").strip()]
            if noted_accts:
                lines.append("### Account Notes & Login Details")
                lines.append("")
                for acc in noted_accts:
                    user = str(acc.get("username") or acc.get("email") or "account")
                    role = str(acc.get("role") or "standard")
                    note_txt = str(acc.get("notes") or "").strip().replace("\n", " ")
                    lines.append(f"- **`{user}`** (`{role}`): {note_txt}")
                lines.append("")
        else:
            lines.append("_No test accounts recorded yet. Use `/add-bounty-account " + (bid or "<BP-ID>") + " email=... password=... role=...` to add one._")
            lines.append("")

        # Section 7: Submission & PoC Checklist
        if sub_reqs:
            lines += ["## 7. Submission & PoC Checklist", ""]
            for req in sub_reqs:
                lines.append(f"- [ ] {req}")
            lines.append("")

        # Section 8: Program Understanding Audit (Verified vs Unverified from provided context)
        audit = meta.get("understanding_audit")
        if isinstance(audit, dict):
            lines += ["## 8. Program Understanding Audit & Open Questions", ""]
            v_facts = audit.get("verified_facts") or []
            u_gaps = audit.get("unverified_gaps") or []
            f_qs = audit.get("operator_questions") or []
            if v_facts:
                lines.append("### Verified from Source")
                for vf in v_facts:
                    lines.append(f"- {vf}")
                lines.append("")
            if u_gaps:
                lines.append("### Unverified from Provided Context")
                for ug in u_gaps:
                    if isinstance(ug, dict):
                        lines.append(
                            f"- **[{ug.get('category', 'Policy')}]** `{ug.get('status', 'Unverified from provided context')}` — {ug.get('detail', '')}"
                        )
                lines.append("")
            if f_qs:
                lines.append("### High-Impact Questions Before Testing")
                for fq in f_qs:
                    if isinstance(fq, dict):
                        imp = ", ".join(fq.get("impact") or [])
                        lines.append(
                            f"- **`{fq.get('id', 'BQ')}` ({fq.get('category', '')}):** {fq.get('question', '')} "
                            f"_(Why: {fq.get('why', '')}" + (f" | Impact: {imp}" if imp else "") + ")_"
                        )
                lines.append("")

        return "\n".join(lines)
