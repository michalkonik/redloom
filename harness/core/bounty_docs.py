"""Bug Bounty Program Analyzer & Markdown Brief Generator (`/create-bounty-document`).

Fetches a bug bounty program URL (supporting Hack.cert.pl, Intigriti, YesWeHack,
HackenProof, HackerOne, Bugcrowd, and generic program pages, plus optional
operator-attached policy text), extracts scope, financial reward qualification
matrices, strict disqualification/legal guardrails, and recommended `bounties-hunter`
configuration, and persists `bounties/<slug>.md` inside the private vault repository
(`michalkonik/bounties-hunter-vault`).
"""

from __future__ import annotations

import html
import json
import re
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx

from harness.core.profile_library import ProfileLibrary
from harness.llm.router import LlamaSwapRouter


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
    if "intigriti.com" in host and len(parts) >= 3 and parts[0] == "programs":
        return f"https://api.intigriti.com/core/public/programs/{parts[1]}/{parts[2]}"

    return None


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
                        "Bounties Hunter never bypasses CAPTCHAs — open the URL in your browser and "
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

            return {
                "ok": resp.status_code < 400 and len(clean_text) > 80,
                "source": "html",
                "fetched_url": str(resp.url),
                "status_code": resp.status_code,
                "blocked_by_antibot": False,
                "json_data": next_data,
                "text": clean_text[:45000],
                "title": title,
                "error": "" if resp.status_code < 400 else f"HTTP {resp.status_code}",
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
    },
}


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

    # Generic fallback extraction from raw_text (domains, money amounts, rules)
    if not in_scope:
        found_urls = sorted(set(re.findall(r"https?://[a-zA-Z0-9._-]+(?:/[^\s\"'<>)]*)?", raw_text)))
        skip_hosts = {"hack.cert.pl", "yeswehack.com", "intigriti.com", "hackenproof.com", "w3.org", "schema.org", "github.com"}
        for u in found_urls:
            h = (urlparse(u).hostname or "").lower()
            if h and not any(sh in h for sh in skip_hosts):
                in_scope.append({"asset": u.rstrip(".,;)"), "asset_type": "url", "tier": "standard", "notes": "Extracted from policy text"})
            if len(in_scope) >= 15:
                break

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
    reward_summary = f"{min_b} - {max_b} EUR" if (min_b is not None and max_b is not None) else (
        qualifying[0]["reward_amount"] if qualifying else "See Qualifying Findings table"
    )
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

    def _paths(self, slug: str) -> tuple[Path, Path]:
        safe = re.sub(r"[^a-zA-Z0-9._\-]", "-", slug).strip("-") or "bounty"
        return self.dir / f"{safe}.md", self.dir / f"{safe}.meta.json"

    def list_bounties(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for meta_path in sorted(self.dir.glob("*.meta.json")):
            try:
                meta = json.loads(meta_path.read_text(encoding="utf-8"))
                if not isinstance(meta, dict):
                    continue
            except Exception:
                continue
            out.append(
                {
                    "slug": meta.get("slug", meta_path.stem.replace(".meta", "")),
                    "program_name": meta.get("program_name", ""),
                    "organization": meta.get("organization", ""),
                    "platform": meta.get("platform", ""),
                    "source_url": meta.get("source_url", ""),
                    "reward_summary": meta.get("reward_summary", ""),
                    "in_scope_count": len(meta.get("in_scope_targets") or []),
                    "qualifying_count": len(meta.get("qualifying_findings") or []),
                    "must_not_do_count": len(meta.get("must_not_do") or []),
                    "last_updated": meta.get("last_updated", ""),
                    "md_path": str(self._paths(str(meta.get("slug", "")))[0]),
                }
            )
        out.sort(key=lambda x: str(x.get("last_updated", "")), reverse=True)
        return out

    def get_bounty(self, slug: str) -> dict[str, Any] | None:
        md_path, meta_path = self._paths(slug)
        if not meta_path.exists():
            return None
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
        except Exception:
            return None
        md_text = md_path.read_text(encoding="utf-8") if md_path.exists() else self.render_markdown(meta)
        return {**meta, "markdown": md_text}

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

        combined_text = "\n\n".join(part for part in (fetched.get("text", ""), operator_text) if part).strip()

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

        # Deterministic baseline extraction first
        base_spec = _extract_deterministic_from_json(
            url,
            platform,
            fetched.get("json_data") if isinstance(fetched.get("json_data"), dict) else {},
            combined_text,
        )
        if fetched.get("title") and base_spec["program_name"] == bounty_url_to_slug(url):
            base_spec["program_name"] = str(fetched["title"])

        # Enrich with local LLM (orchestrator role) if router is available
        spec = await self._llm_extract_spec(url, platform, combined_text, base_spec)
        slug = bounty_url_to_slug(url, spec.get("program_name", ""))
        now = _utc_now()
        md_path, meta_path = self._paths(slug)

        meta: dict[str, Any] = {
            **spec,
            "slug": slug,
            "platform": platform,
            "source_url": url,
            "fetch_source": fetched.get("source", "operator_input"),
            "last_updated": now,
            "md_path": str(md_path),
        }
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
                args=(f"bounty-{slug}", f"update bounty program {meta['program_name']}"),
                daemon=True,
            ).start()

        return {"ok": True, "bounty": {**meta, "markdown": md_text}}

    async def _llm_extract_spec(
        self,
        url: str,
        platform: str,
        raw_text: str,
        fallback: dict[str, Any],
    ) -> dict[str, Any]:
        if self.router is None:
            return fallback
        try:
            prompt = (
                f"Analyze this bug bounty program page from {platform} ({url}) and extract EVERY detail into JSON.\n"
                "CRITICAL REQUIREMENTS:\n"
                "1. Include ALL in-scope targets (domains, URLs, APIs, apps, tiers).\n"
                "2. Include ALL vulnerability classes and severity tiers that qualify for FINANCIAL REWARD with exact payout amounts/ranges.\n"
                "3. List concrete conditions_of_success to win a financial bounty.\n"
                "4. List EVERY rule in must_not_do (forbidden tests, out-of-scope rules, legal/disqualification guardrails, rate limits, data handling).\n"
                "5. Do not invent payouts or targets not present in the source text.\n\n"
                f"SOURCE TEXT:\n{raw_text[:18000]}"
            )
            data = await self.router.chat_json(
                role="orchestrator",
                messages=[
                    {
                        "role": "system",
                        "content": (
                            "You are a senior bug bounty strategist extracting program scope, "
                            "financial reward tables, and disqualification rules into strict JSON."
                        ),
                    },
                    {"role": "user", "content": prompt},
                ],
                json_schema=BOUNTY_EXTRACT_SCHEMA,
                temperature=0.1,
                max_tokens=1600,
            )
            if isinstance(data, dict) and data.get("program_name"):
                merged = dict(fallback)
                for key in (
                    "program_name",
                    "organization",
                    "reward_currency",
                    "reward_summary",
                    "submission_url",
                ):
                    if data.get(key):
                        merged[key] = str(data[key]).strip()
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
                ):
                    if isinstance(data.get(list_key), list) and data[list_key]:
                        merged[list_key] = data[list_key]
                return merged
        except Exception:
            pass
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

        lines: list[str] = [
            f"# Bug Bounty Program Brief — {meta.get('program_name') or meta.get('slug')}",
            "",
            f"- **Last Updated:** `{meta.get('last_updated', '')}`",
            f"- **Organization:** `{meta.get('organization', '')}`",
            f"- **Platform:** `{meta.get('platform', '')}`",
            f"- **Program URL:** {meta.get('source_url', '')}",
            f"- **Reward Range / Summary:** `{meta.get('reward_summary', 'See reward table')}`",
            f"- **Submission Portal:** {meta.get('submission_url') or meta.get('source_url', '')}",
            "",
            "---",
            "",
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

        # Section 5: Recommended Bounties Hunter Configuration
        lines += [
            "## 5. Recommended `bounties-hunter` Assessment Configuration",
            "",
            f"- **Recommended Autonomy Mode:** `semi-autonomous` (switch to `interactive` for sensitive flows)",
            f"- **Recommended Offensive Mode:** `posture` (or `aggressive` ONLY for explicitly in-scope assets with non-destructive rules)",
            f"- **Recommended Tools:** {', '.join(f'`{t}`' for t in rec_tools) or '`http_probe`, `surface_intel`, `auth_fuzz`, `nuclei`'}",
            f"- **Recommended Secondary Harnesses:** {', '.join(f'`{h}`' for h in rec_harnesses) or '`strixctl`'}",
            "",
        ]

        # Section 6: Submission & PoC Checklist
        if sub_reqs:
            lines += ["## 6. Submission & PoC Checklist", ""]
            for req in sub_reqs:
                lines.append(f"- [ ] {req}")
            lines.append("")

        return "\n".join(lines)
