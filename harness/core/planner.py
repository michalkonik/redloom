"""Hypothesis Planner: mission template seeding, lesson-aware ranking, and strict JSON action planning.

Deep iterative loop additions:
- TECHNIQUE_TIERS: escalating tool/config genealogy per layer so every re-queued
  area is tested with mechanically different, more sophisticated variations.
- Coverage seeding & re-queue: one hypothesis per applicable area (tier 1), then
  tier+1 re-queues for the shallowest areas while the iteration floor is not met.
- Cross-seeding: discoveries in one layer seed hypotheses in adjacent layers.
- Novelty gate: an action duplicating any prior mission command falls back to the
  next deterministic variation instead of wasting an iteration.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from harness.adapters.registry import AdapterRegistry
from harness.core.coverage import CoverageMatrix
from harness.core.markdown_brain import MarkdownBrain, format_tool_catalog_for_prompt
from harness.core.memory import MissionStore, PlaybookMemoryStore
from harness.core.runner import compute_command_hash
from harness.llm.router import LlamaSwapRouter
from harness.models import PlannedAction, RiskLevel


PLAN_ACTION_SCHEMA: dict[str, Any] = {
    "title": "PlannedAction",
    "type": "object",
    "required": ["hypothesis_id", "component", "tool", "target", "args", "expected_signal", "risk_level"],
    "properties": {
        "hypothesis_id": {"type": "integer"},
        "component": {"type": "string"},
        "tool": {"type": "string"},
        "target": {"type": "string"},
        "args": {"type": "array", "items": {"type": "string"}},
        "expected_signal": {"type": "string"},
        "risk_level": {"type": "string", "enum": ["PASSIVE", "LOW", "INTRUSIVE"]},
        "rationale": {"type": "string"},
    },
}

HYPOTHESIS_BATCH_SCHEMA: dict[str, Any] = {
    "title": "HypothesisBatch",
    "type": "object",
    "required": ["hypotheses"],
    "properties": {
        "hypotheses": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["title", "layer", "component", "priority", "rationale"],
                "properties": {
                    "title": {"type": "string"},
                    "layer": {"type": "string"},
                    "component": {"type": "string"},
                    "priority": {"type": "number"},
                    "rationale": {"type": "string"},
                },
            },
        },
    },
}


def detect_command_type(prompt: str) -> str:
    low = prompt.strip().lower()
    if low.startswith("/pen-test-wifi-network") or "wifi" in low or "ssid" in low:
        return "pen-test-wifi-network"
    if low.startswith("/pen-test-network-and-router") or "router" in low or "vlan" in low:
        return "pen-test-network-and-router"
    if low.startswith("/pen-test-device") or "nas" in low or "smb" in low or "laptop" in low:
        return "pen-test-device"
    if low.startswith("/pen-test-social-media-account") or "facebook" in low or "social media" in low or "account takeover" in low:
        return "pen-test-social-media-account"
    if low.startswith("/pen-test-app") or "http://" in low or "https://" in low or "api" in low or "app" in low:
        return "pen-test-app"
    return "freeform"


# Escalating technique genealogy per layer: a flat ordered list of genuinely
# different tool/config variations. Tier 1 uses the head, higher tiers advance
# through deeper/more sophisticated entries (see `_tiered_variation`).
# (tool, args, risk, variation_hint)
TECHNIQUE_TIERS: dict[str, list[tuple[str, list[str], RiskLevel, str]]] = {
    "network": [
        ("nmap", ["-sV", "-Pn", "--top-ports", "100"], RiskLevel.LOW, "baseline top-100 service sweep"),
        ("nmap", ["-sV", "-Pn", "--top-ports", "1000"], RiskLevel.LOW, "wide top-1000 sweep"),
        ("nmap", ["-p-", "-Pn", "-sV"], RiskLevel.LOW, "full 65k TCP port sweep"),
        ("nmap", ["-sV", "-sC", "-Pn", "-O"], RiskLevel.LOW, "default NSE scripts + OS fingerprint"),
        ("nmap", ["-sV", "-Pn", "--script", "vuln"], RiskLevel.INTRUSIVE, "vuln script category"),
        ("nmap", ["-6", "-sV", "-Pn", "--top-ports", "1000"], RiskLevel.LOW, "IPv6 exposure re-scan"),
        ("nmap", ["-sU", "-sV", "-Pn", "--top-ports", "100"], RiskLevel.LOW, "UDP top-100 services"),
        ("nmap", ["-sV", "-Pn", "-T2", "--script", "discovery,dos,broadcast"], RiskLevel.INTRUSIVE, "slow broad NSE discovery"),
    ],
    "tls": [
        ("testssl", ["--fast", "--protocols"], RiskLevel.PASSIVE, "protocol baseline"),
        ("testssl", ["--all", "--protocols", "--standard"], RiskLevel.PASSIVE, "full cipher matrix"),
        ("testssl", ["--heartbleed", "--renegotiation"], RiskLevel.LOW, "TLS attack classes"),
        ("testssl", ["--ellipticcurves", "--compression", "--http2"], RiskLevel.PASSIVE, "curves/compression/ALPN depth"),
    ],
    "web_recon": [
        ("httpx", ["-json", "-tech-detect", "-status-code", "-silent", "--timeout", "10", "-retries", "1"],
         RiskLevel.LOW, "live HTTPX endpoint/status/tech/WAF fingerprint (one request chain)"),
        ("katana", ["-u", "{target}", "-d", "2", "-jsonl", "-silent", "--timeout", "15"],
         RiskLevel.LOW, "stateful katana crawl to depth 2 (JS + link extraction)"),
        ("ffuf", ["-u", "{target}/FUZZ", "-w", "{wordlist}", "-mc", "200,204,301,302,307,401,403,429",
                  "-t", "10", "-timeout", "10", "-silent"], RiskLevel.LOW,
         "bounded content discovery with a small common wordlist"),
        ("arjun", ["-u", "{target}", "--stable", "--rate-limit", "5", "-T", "15"],
         RiskLevel.LOW, "parameter mining on the root URL (method-aware, no large wordlist)"),
        ("subfinder", ["-d", "{host}", "-silent", "-timeout", "20"],
         RiskLevel.PASSIVE, "passive subdomain enumeration for wildcard targets"),
        ("wafw00f", ["-a", "-f", "json"], RiskLevel.PASSIVE, "WAF fingerprint + vendor detection"),
        ("whatweb", ["-a", "1"], RiskLevel.PASSIVE, "technology fingerprint including headers/libs"),
        ("http_probe", ["--mode", "recon", "--depth", "1"], RiskLevel.LOW, "shallow built-in route map"),
        ("hexstrike_ai", ["invoke", "analyze_target"], RiskLevel.LOW, "HexStrike AI target profiling & tech/route analysis"),
        ("js_reverse", ["--max-bundles", "25"], RiskLevel.LOW, "static JS bundle & sourcemap route/API extraction"),
        ("http_probe", ["--mode", "recon", "--depth", "2"], RiskLevel.LOW,
         "second built-in route map at depth 2 for link/script extraction"),
    ],
    "web_spa": [
        ("js_reverse", ["--max-bundles", "30"], RiskLevel.LOW, "static JS bundle & sourcemap reverse-engineering (WAF-safe)"),
        ("browser_crawler", ["--max-pages", "6", "--max-clicks", "8"], RiskLevel.LOW, "Playwright stateful SPA crawl + XHR capture"),
        ("hexstrike_ai", ["invoke", "analyze_target"], RiskLevel.LOW, "HexStrike AI SPA/frontend attack-surface workflow"),
        ("js_reverse", ["--max-bundles", "40", "--rate-limit-ms", "250"], RiskLevel.LOW, "stealth JS bundle & API endpoint extraction"),
    ],
    "web_cve": [
        ("nuclei", ["-tags", "kev,misconfiguration", "-jsonl"], RiskLevel.LOW, "KEV + misconfig templates"),
        ("nuclei", ["-tags", "exposure,default-login", "-jsonl"], RiskLevel.LOW, "exposure + default creds"),
        ("nuclei", ["-tags", "router,iot,cve", "-jsonl"], RiskLevel.LOW, "router/IoT CVE set"),
        ("nuclei", ["-tags", "technology,cve", "-jsonl", "-severity", "critical,high"], RiskLevel.LOW, "stack-tagged critical CVEs"),
        ("nuclei", ["-tags", "cve", "-jsonl", "-H", "X-Forwarded-For: 127.0.0.1", "-H", "X-Original-URL: /admin"], RiskLevel.INTRUSIVE, "WAF-bypass header injection"),
        ("nuclei", ["-tags", "websocket,sse,debug"], RiskLevel.LOW, "non-HTTP protocol templates"),
    ],
    "web_probe": [
        ("autorize", [], RiskLevel.LOW, "automated multi-account authorization differential oracle"),
        ("jwt_tool", [], RiskLevel.LOW, "JWT alg:none / kid / weak-secret audit"),
        ("auth_fuzz", ["--mode", "bola"], RiskLevel.LOW,
         "two-identity BOLA/IDOR differential oracle with GET read-back proof"),
        ("hexstrike_ai", ["invoke", "jwt_analyzer"], RiskLevel.LOW, "HexStrike AI JWT & session posture audit"),
        ("hexstrike_ai", ["invoke", "business_logic_workflow"], RiskLevel.LOW,
         "HexStrike AI structured business-logic & auth workflow"),
        ("http_probe", ["--mode", "headers"], RiskLevel.PASSIVE,
         "plain GET capture to inspect auth headers/cookies for the chaining LLM"),
        ("auth_fuzz", ["--mode", "bootstrap", "--allow-write"], RiskLevel.INTRUSIVE,
         "identity bootstrap from env creds/openapi/JS discovery/register/login"),
    ],
    "web_sqli": [
        ("sqlmap", [], RiskLevel.INTRUSIVE,
         "sqlmap deterministic boolean/error/time injection probe on the target URL and its parameters"),
        ("sqlmap", ["--level", "2", "--risk", "1", "--forms", "--batch"], RiskLevel.INTRUSIVE,
         "widened parameter/form coverage at level 2, risk 1"),
        ("sqlmap", ["--level", "2", "--risk", "2", "--threads", "2", "--batch"], RiskLevel.INTRUSIVE,
         "risk-2 payload set for filtered/double-quoted sinks"),
        ("sqlmap", ["--level", "1", "--risk", "2", "--crawl", "2", "--batch"], RiskLevel.INTRUSIVE,
         "bounded crawl (depth 2) to find injectable links/forms before probing"),
        ("sqlmap", ["--level", "2", "--risk", "2", "--technique", "B", "--batch"], RiskLevel.INTRUSIVE,
         "Boolean-based blind technique sweep (stable differential oracle)"),
        ("sqlmap", ["--level", "1", "--risk", "3", "--batch"], RiskLevel.INTRUSIVE,
         "risk-3 payload sweep for heavily filtered sinks"),
    ],
    "api_surface": [
        ("httpx", ["-json", "-tech-detect", "-status-code", "-silent", "--timeout", "10"],
         RiskLevel.LOW, "HTTPX API root + status/tech fingerprint"),
        ("hexstrike_ai", ["invoke", "api_schema_analyzer"], RiskLevel.LOW, "HexStrike AI OpenAPI/Swagger/REST schema analysis"),
        ("hexstrike_ai", ["invoke", "graphql_scanner"], RiskLevel.LOW, "HexStrike AI GraphQL introspection & schema audit"),
        ("schemathesis", [], RiskLevel.LOW, "property-based OpenAPI/GraphQL fuzzing with strict RPS cap"),
        ("js_reverse", ["--max-bundles", "25"], RiskLevel.LOW, "extract hidden REST/GraphQL endpoints from JS bundles"),
        ("katana", ["-u", "{target}", "-d", "3", "-jsonl", "-silent", "--timeout", "20"],
         RiskLevel.LOW, "depth-3 route/API discovery for REST/GraphQL endpoints"),
        ("ffuf", ["-u", "{target}/api/FUZZ", "-w", "{wordlist}", "-mc", "200,201,204,301,302,401,403",
                  "-t", "10", "-timeout", "10", "-silent"], RiskLevel.LOW,
         "bounded API path discovery under /api/FUZZ"),
        ("arjun", ["-u", "{target}", "--stable", "--rate-limit", "5", "-T", "15"],
         RiskLevel.LOW, "API parameter mining on discovered routes"),
        ("http_probe", ["--mode", "api_enum", "--depth", "1"], RiskLevel.LOW,
         "plain GET API-root enumeration helper (mode inert; js_reverse/schemathesis prove schema findings)"),
    ],
    "web_xss": [
        ("dalfox", ["url", "{target}", "--skip-headless", "--skip-bav", "--format", "json", "--worker", "1", "--timeout", "10"],
         RiskLevel.INTRUSIVE, "dalfox reflected-XSS scan with JSON evidence (headless/BAV disabled for WAF-safe bounded requests)"),
        ("dalfox", ["url", "{target}", "--skip-headless", "--skip-bav", "--format", "json", "--worker", "1", "--timeout", "10"],
         RiskLevel.INTRUSIVE, "fast single-worker reflected-XSS sweep"),
        ("dalfox", ["url", "{target}", "--skip-headless", "--skip-bav", "--format", "jsonl", "--worker", "1", "--timeout", "10"],
         RiskLevel.INTRUSIVE, "JSONL reflected-XSS verification pass (second payload set)"),
        ("hexstrike_ai", ["invoke", "vuln_hunting_workflow"], RiskLevel.LOW,
         "HexStrike AI XSS/injection workflow for discovered parameters"),
    ],
    "web_injection": [
        ("commix", ["-u", "{target}", "--batch", "--crawl=2", "--level", "1"],
         RiskLevel.INTRUSIVE, "commix crawler-assisted command-injection probe on discovered target parameters"),
        ("commix", ["-u", "{target}", "--batch", "--crawl=2", "--level", "2", "--random-agent"],
         RiskLevel.INTRUSIVE, "level-2 commix crawler probe with randomized UA"),
        ("commix", ["-u", "{target}", "--batch", "--crawl=2", "--level", "3", "--delay", "1"],
         RiskLevel.INTRUSIVE, "slow level-3 commix crawler sweep"),
    ],
    "web_fuzz": [
        ("ffuf", ["-u", "{target}/FUZZ", "-w", "{wordlist}", "-mc", "200,204,301,302,307,401,403",
                  "-t", "10", "-timeout", "10", "-silent"], RiskLevel.LOW,
         "bounded wordlist content discovery"),
        ("arjun", ["-u", "{target}", "--stable", "--rate-limit", "5", "-T", "15"],
         RiskLevel.LOW, "parameter mining"),
        ("katana", ["-u", "{target}", "-d", "2", "-jsonl", "-silent", "--timeout", "15"],
         RiskLevel.LOW, "link/JS crawl to find fuzzable routes"),
    ],
    "web_auth": [
        ("jwt_tool", [], RiskLevel.LOW, "JWT alg:none/kid/secret audit"),
        ("auth_fuzz", ["--mode", "bola"], RiskLevel.LOW, "two-identity authorization differential"),
        ("autorize", [], RiskLevel.LOW, "automated authorization differential oracle"),
        ("auth_fuzz", ["--mode", "bootstrap", "--allow-write"], RiskLevel.INTRUSIVE, "identity bootstrap"),
        ("hexstrike_ai", ["invoke", "jwt_analyzer"], RiskLevel.LOW, "HexStrike AI JWT posture"),
    ],
    "api_schema": [
        ("schemathesis", [], RiskLevel.LOW, "property-based OpenAPI/GraphQL schema fuzzing"),
        ("hexstrike_ai", ["invoke", "api_schema_analyzer"], RiskLevel.LOW, "OpenAPI/Swagger schema analysis"),
        ("hexstrike_ai", ["invoke", "graphql_scanner"], RiskLevel.LOW, "GraphQL introspection/schema audit"),
        ("js_reverse", ["--max-bundles", "25"], RiskLevel.LOW, "extract API schemas/endpoints from JS"),
        ("httpx", ["-json", "-tech-detect", "-status-code", "-silent", "--timeout", "10"],
         RiskLevel.LOW, "schema endpoint discovery"),
    ],
    "business_logic": [
        ("auth_fuzz", ["--mode", "logic_abuse", "--allow-write"], RiskLevel.INTRUSIVE,
         "coupon replay/checkout tampering read-back oracle"),
        ("auth_fuzz", ["--mode", "mass_assign", "--allow-write"], RiskLevel.INTRUSIVE,
         "mass assignment + read-back/restore oracle"),
        ("autorize", [], RiskLevel.LOW, "authorization differential oracle"),
        ("hexstrike_ai", ["invoke", "business_logic_workflow"], RiskLevel.LOW, "business-logic workflow"),
        ("http_replay", [], RiskLevel.INTRUSIVE, "targeted replay of state-changing requests"),
    ],
    "waf": [
        ("wafw00f", ["-a", "-f", "json"], RiskLevel.PASSIVE, "WAF fingerprint + vendor detection"),
        ("httpx", ["-json", "-tech-detect", "-status-code", "-silent", "--timeout", "10"],
         RiskLevel.LOW, "edge/CDN/WAF header fingerprint"),
        ("nuclei", ["-tags", "waf", "-jsonl"], RiskLevel.LOW, "WAF/edge detection templates"),
    ],
    "database": [
        ("db_client", ["--check-banner"], RiskLevel.INTRUSIVE,
        "wrapper has no --check-banner: expect a usage error unless real client argv (host/port/user/query) is passed"),
        ("db_client", ["--check-banner", "--attempt", "2"], RiskLevel.INTRUSIVE,
        "same wrapper gap - pass the client's own flags to get a banner or an auth-required signal"),
        ("db_client", ["--check-banner", "--attempt", "3"], RiskLevel.INTRUSIVE,
        "same wrapper gap - a real query is what yields a certifiable candidate"),
    ],
    "host_cve": [
        ("trivy", ["fs", "--format", "json"], RiskLevel.PASSIVE, "filesystem package CVE scan"),
        ("trivy", ["fs", "--format", "json", "--severity", "CRITICAL,HIGH"], RiskLevel.PASSIVE, "critical-only triage"),
    ],
    "lan_shares": [
        ("netexec", ["smb", "--shares"], RiskLevel.INTRUSIVE, "SMB share enumeration"),
        ("netexec", ["smb", "--signing"], RiskLevel.INTRUSIVE,
        "netexec smb has no --signing flag (usage error); --shares is the row that runs and can prove access"),
        ("netexec", ["smb", "--shares", "--attempt", "2"], RiskLevel.INTRUSIVE, "anonymous/NULL session share read"),
    ],
    "wifi": [
        ("wifite2", ["--passive-audit", "--attempt", "1"], RiskLevel.INTRUSIVE,
        "wifite takes no --passive-audit flag: expect a usage error unless real wifite args are supplied"),
        ("wifite2", ["--passive-audit", "--attempt", "2"], RiskLevel.INTRUSIVE,
        "same flag gap - posture candidates only appear once the adapter launches wifite successfully"),
        ("wifite2", ["--passive-audit", "--attempt", "3"], RiskLevel.INTRUSIVE,
        "same flag gap - a capture/lease result is what Tier-A wifi_lease_connectivity needs"),
    ],
    "account_takeover": [
        ("dns_email_audit", ["--check", "recovery-dns"], RiskLevel.PASSIVE,
        "no implementation module behind this adapter yet: it exits with a usage error, so a run yields no evidence"),
        ("local_browser_audit", ["--check", "endpoint-browser"], RiskLevel.PASSIVE,
        "alias of the module-less dns_email_audit adapter - expect exit 2, not a hygiene report"),
        ("dns_email_audit", ["--check", "recovery-dns", "--attempt", "2"], RiskLevel.PASSIVE,
        "still no implementation module - spend this attempt on surface_intel or oast_daemon instead"),
    ],
    # --- Tier-1 2026 AI-agent attack angles (built-in probes, no external binaries) ---
    "surface_exposure": [
        ("surface_intel", ["--mode", "ct_logs"], RiskLevel.PASSIVE, "CT-log subdomain mining (BOSSAI first move)"),
        ("surface_intel", ["--mode", "origin_exposure"], RiskLevel.LOW, "CDN-bypass / unshielded origin IP probe"),
        ("surface_intel", ["--mode", "baas_mining"], RiskLevel.LOW, "BaaS key mining + Supabase/Firebase/GraphQL data-plane proof"),
        ("surface_intel", ["--mode", "baas_mining", "--attempt", "2"], RiskLevel.LOW, "second-pass bundle mining with learned origins"),
        ("surface_intel", ["--mode", "origin_exposure", "--attempt", "2"], RiskLevel.LOW, "origin re-check on alternate scheme/port"),
        ("surface_intel", ["--mode", "ct_logs", "--attempt", "2"], RiskLevel.PASSIVE, "CT-log delta re-check for freshly issued certs"),
    ],
    "side_door": [
        ("side_door_probe", ["--mode", "subdomain_sweep"], RiskLevel.LOW, "aux hostname resolve+probe sweep"),
        ("side_door_probe", ["--mode", "side_door"], RiskLevel.LOW, "off-the-shelf panel + open-registration fingerprint"),
        ("side_door_probe", ["--mode", "side_door", "--attempt", "2"], RiskLevel.LOW, "secondary panel paths + default-credential posture"),
        ("side_door_probe", ["--mode", "subdomain_sweep", "--attempt", "2"], RiskLevel.LOW, "re-sweep seeded with CT-log discoveries"),
        ("side_door_probe", ["--mode", "side_door", "--stealth"], RiskLevel.LOW, "low-and-slow panel sweep under WAF"),
    ],
    "api_exhaustion": [
        ("api_exhaustion", ["--mode", "exhaustion"], RiskLevel.LOW, "bounded burst vs expensive endpoints; quota posture"),
        ("api_exhaustion", ["--mode", "exhaustion", "--attempt", "2"], RiskLevel.LOW, "burst second discovered expensive endpoint"),
        ("api_exhaustion", ["--mode", "exhaustion", "--stealth"], RiskLevel.LOW, "slow quota probe (WAF-safe) with header observation"),
    ],
    # --- Tier-2 2026 authenticated logic abuse (Angle 2.1; built-in, no external binaries) ---
    "auth_fuzz": [
        ("auth_fuzz", ["--mode", "bootstrap", "--allow-write"], RiskLevel.INTRUSIVE, "identity bootstrap: env creds -> openapi/JS auth discovery -> register/login (incl. Firebase shapes)"),
        ("auth_fuzz", ["--mode", "bola"], RiskLevel.LOW, "two-identity BOLA differential oracle (GET-only, anonymous-protected gated)"),
        ("auth_fuzz", ["--mode", "bola", "--attempt", "2"], RiskLevel.LOW, "BOLA oracle re-run on second object class / discovered --endpoints"),
        ("auth_fuzz", ["--mode", "mass_assign", "--allow-write"], RiskLevel.INTRUSIVE, "mass assignment on own profile/me endpoints + GET read-back + restore"),
        ("auth_fuzz", ["--mode", "logic_abuse", "--allow-write"], RiskLevel.INTRUSIVE, "coupon replay / checkout tampering with read-back proof"),
        ("auth_fuzz", ["--mode", "bola", "--stealth"], RiskLevel.LOW, "low-and-slow BOLA oracle under WAF observation"),
    ],
    # --- Tier-2 2026 HTTP/2 single-packet race / double-spend (TASK-16; built-in, no external binaries) ---
    "race": [
        ("race_engine", ["--allow-write"], RiskLevel.INTRUSIVE, "auto-negotiated single-packet race burst over discovered state-changing endpoints; before/after read-back state-diff oracle"),
        ("race_engine", ["--protocol", "h2", "--allow-write"], RiskLevel.INTRUSIVE, "HTTP/2 single-packet burst: HEADERS+DATA-minus-last-byte on N streams, one TCP segment flush"),
        ("race_engine", ["--protocol", "h1", "--allow-write"], RiskLevel.INTRUSIVE, "HTTP/1.1 parallel last-byte burst fallback (h2c prior-knowledge when a CDN downgrades ALPN)"),
        ("race_engine", ["--idempotency-key", "--allow-write"], RiskLevel.INTRUSIVE, "double-spend despite a fresh Idempotency-Key per stream"),
        ("race_engine", ["--probe-idempotency", "--allow-write"], RiskLevel.INTRUSIVE, "probe Idempotency-Key support + double-redeem / balance state-diff proof"),
        ("race_engine", ["--n", "50", "--allow-write", "--stealth"], RiskLevel.INTRUSIVE, "higher stream count (N=50) under WAF-safe pacing"),
        ("race_engine", ["--n", "20", "--protocol", "h2", "--allow-write", "--stealth"], RiskLevel.INTRUSIVE, "smaller HTTP/2 wave re-run on a second discovered endpoint"),
    ],
    # --- TASK-18 out-of-band proof channel for blind injections (interactsh-backed) ---
    "blind_injection": [
        ("oast_daemon", ["--mode", "canary", "--payload-type", "blind_ssrf"], RiskLevel.PASSIVE, "mint a mission-tagged canary + ready-to-inject SSRF URL (unique label per hypothesis/parameter)"),
        ("oast_daemon", ["--mode", "canary", "--payload-type", "xxe"], RiskLevel.PASSIVE, "mint an XXE external-entity payload bound to a fresh canary"),
        ("oast_daemon", ["--mode", "canary", "--payload-type", "ssti"], RiskLevel.PASSIVE, "mint an SSTI/JNDI lookup payload bound to a fresh canary"),
        ("oast_daemon", ["--mode", "canary", "--payload-type", "cmdi"], RiskLevel.PASSIVE, "mint a blind command-injection payload bound to a fresh canary"),
        ("oast_daemon", ["--mode", "daemon", "--budget-s", "120", "--stop-when-done"], RiskLevel.LOW, "hold the interaction session open and correlate arriving callbacks to issued canaries"),
        ("oast_daemon", ["--mode", "poll", "--poll-window-s", "45"], RiskLevel.LOW, "collect this window's callbacks (blind SSRF/XXE/SSTI/cmdi/SQLi-DNS proof of execution)"),
        ("oast_daemon", ["--mode", "events"], RiskLevel.PASSIVE, "re-read persisted OOB evidence as TIER_A candidates (no traffic)"),
        ("oast_daemon", ["--mode", "stop"], RiskLevel.PASSIVE, "close the interaction session and release the platform domain"),
    ],
    # --- Deep exploitation via detached Strix/Shannon agent teams & HexStrike specialist workflows ---
    "deep_exploit": [
        ("strixctl", ["start"], RiskLevel.INTRUSIVE, "spawn detached Strix quick scan (docker sandbox, local router model, wall-clock capped)"),
        ("hexstrike_ai", ["invoke", "business_logic_workflow"], RiskLevel.LOW, "HexStrike AI business-logic & auth-bypass workflow"),
        ("hexstrike_ai", ["invoke", "vuln_hunting_workflow"], RiskLevel.LOW, "HexStrike AI multi-tool vulnerability hunting workflow"),
        ("strixctl", ["status"], RiskLevel.LOW, "poll the running Strix scan (liveness + wall-clock enforcement, no network)"),
        ("strixctl", ["collect"], RiskLevel.LOW, "ingest finished Strix run: PoC-backed findings -> TIER_A candidates"),
        ("shannonctl", ["start"], RiskLevel.INTRUSIVE, "spawn detached Shannon white-box/gray-box exploit verification when source/sourcemaps are available"),
        ("strixctl", ["start", "--scan-mode", "standard", "--max-turns", "120", "--skills", "idor,mass_assignment"], RiskLevel.INTRUSIVE, "deeper Strix engagement after a lead was found (skills preloaded, more turns)"),
    ],
}

CONFIGS_PER_TIER = 2


def _expand_placeholders(args: list[str], target: str) -> list[str]:
    """Materialize target/host/wordlist placeholders for generic CLI adapters.

    Generic CLI tools such as katana/ffuf/arjun/dalfox need their target embedded next to a
    flag (or after a subcommand); substituting it here keeps the command hash deterministic
    and avoids the generic adapter appending a stray positional argument after the URL value.
    """
    parsed = urlparse(target if "://" in target else f"//{target}")
    host = str(parsed.hostname or target)
    wordlist = str(Path("~/.tools/wordlists/SecLists/Discovery/Web-Content/common.txt").expanduser())
    out: list[str] = []
    for arg in args:
        a = str(arg)
        a = a.replace("{target}", target).replace("{host}", host).replace("{wordlist}", wordlist)
        a = a.replace("{data}", "")
        out.append(a)
    return [a for a in out if a != ""]


def _tiered_variation(layer: str, tier: int, attempt_idx: int) -> tuple[str, list[str], RiskLevel, str] | None:
    """Deterministic escalating variation picker: higher tier => deeper genealogy entry."""
    table = TECHNIQUE_TIERS.get(layer)
    if not table:
        return None
    idx = (max(1, tier) - 1) * CONFIGS_PER_TIER + (attempt_idx % CONFIGS_PER_TIER)
    return table[min(idx, len(table) - 1)]


class HypothesisPlanner:
    """Seeds, ranks, and synthesizes security assessment hypotheses using learned lessons & priors."""

    #: Mission facts the orchestrator measured (precondition code -> bool). They are rendered
    #: into every catalog so the plan is built against the same facts the runner fast-skips on.
    #: Empty dict = nothing measured = contracts stay advisory prose.
    runtime_facts: dict[str, Any] = {}

    def __init__(
        self,
        store: MissionStore,
        adapters: AdapterRegistry,
        *,
        playbook_store: PlaybookMemoryStore | None = None,
        router: LlamaSwapRouter | None = None,
        offensive_mode: str = "posture",
        breadth_first_tries: int = 3,
        check_tool_availability: bool = True,
        brain: MarkdownBrain | None = None,
    ) -> None:
        self.store = store
        self.adapters = adapters
        self.playbook_store = playbook_store
        self.router = router
        self.offensive_mode = offensive_mode
        self.breadth_first_tries = max(1, breadth_first_tries)
        # Gate planning on real binary presence only when tools actually execute as host
        # subprocesses; a custom/lab executor emulates installs and must keep old planning.
        self.check_tool_availability = check_tool_availability
        self.brain = brain or MarkdownBrain()

    def seed_initial_hypotheses(
        self,
        mission_id: str,
        *,
        command_type: str,
        target: str,
        max_attempts: int = 3,
    ) -> list[int]:
        templates: dict[str, list[tuple[str, str, str, float, str]]] = {
            "pen-test-wifi-network": [
                ("Audit WPA2/WPA3-SAE/PMF and WPS posture", "wifi-ap", "wifi", 95.0, "Verify encryption strength and WPS exposure."),
                ("Check Guest/IoT WiFi to LAN isolation", "wifi-vlan", "network", 85.0, "Verify whether wireless clients can reach internal LAN hosts."),
            ],
            "pen-test-network-and-router": [
                ("Map IPv4/IPv6 open ports and service versions", "router-network", "network", 95.0, "Discover exposed admin, DB, and legacy services."),
                ("Scan router/IoT endpoints for known KEV/CVEs", "router-http", "web_cve", 90.0, "Match firmware and web admin CPEs against CVEs."),
                ("Audit TLS ciphers and certificate posture", "router-tls", "tls", 75.0, "Verify protocol versions and cipher hygiene."),
            ],
            "pen-test-app": [
                ("Discover application endpoints, routes, and parameters", "web-recon", "web_recon", 95.0, "Map reachable HTTP routes and inputs."),
                ("Mine CT logs, origin IPs, and BaaS keys for unauthenticated exposure", "subdomain-exposure", "surface_exposure", 93.0, "2026 Tier-1 angle 1.1: shadow subdomains, CDN bypass, exposed Supabase/Firebase/GraphQL data planes."),
                ("Sweep side-door portals (helpdesk/wiki/admin panels) and open registration", "side-door-portals", "side_door", 91.0, "2026 Tier-1 angle 1.2: agents breach auxiliary tools, not the hardened core app."),
                ("Probe expensive API endpoints for unbounded consumption posture", "api-exhaustion", "api_exhaustion", 78.0, "2026 Tier-1 angle 1.3: quota/token exhaustion defense present or absent."),
                ("Exercise authenticated logic abuse: BOLA oracle, mass assignment, checkout tampering", "auth-logic-abuse", "auth_fuzz", 94.0, "2026 Tier-2 angle 2.1: agents register accounts and traverse the authenticated state machine at low cost; verify object-level authorization, privileged-field acceptance, and coupon/checkout integrity."),
                ("Hunt HTTP/2 single-packet race / double-spend on state-changing endpoints", "web-race-conditions", "race", 91.0, "2026 Tier-2 angle 2.2: race the TOCTOU window on coupon/credit/one-shot-token endpoints with an HTTP/2 single-packet burst (H1.1 parallel last-byte fallback); prove double-redeem via a before/after read-back state diff."),
                ("Deep-exploit promising leads with a detached Strix agent team (injection/XSS/SSRF/race chains)", "deep-exploitation", "deep_exploit", 77.0, "Orchestrated external Strix scan: spend it only where cheap built-in probes found a lead or an area stalls; start -> status -> collect lifecycle, PoC-backed findings verify as TIER_A."),
                ("Scan web/API surface for known CVEs and misconfigurations", "web-cve", "web_cve", 88.0, "Check templates and service headers."),
                ("Verify authentication, authorization, and access controls", "web-auth", "web_probe", 85.0, "Detect unauthenticated access or IDOR response diffs."),
                ("Verify database query handling and backend exposure", "web-db", "web_sqli", 80.0, "Verify parameterized query safety and direct DB exposure."),
            ],
            "pen-test-device": [
                ("Discover IPv4/IPv6 exposed services and versions", "device-network", "network", 95.0, "Enumerate reachable host ports and banners."),
                ("Audit file share and remote admin posture (SMB/SSH/RDP)", "device-shares", "lan_shares", 85.0, "Check SMB signing, shares, and authentication controls."),
                ("Audit installed OS packages and container CVEs", "device-host", "host_cve", 80.0, "Match installed packages against High/Critical CVEs."),
            ],
            "pen-test-social-media-account": [
                ("Audit local endpoint browser extensions and session hygiene", "endpoint-browser", "account_takeover", 95.0, "Detect suspicious extensions or exposed session stores locally."),
                ("Audit recovery email domain SPF/DKIM/DMARC controls", "recovery-dns", "account_takeover", 90.0, "Check email spoofing and recovery-chain resilience."),
                ("Check public username and breach exposure posture", "osint-posture", "account_takeover", 80.0, "Identify exposed handles and credential reuse risks without probing third-party servers."),
            ],
        }
        chosen = templates.get(command_type) or templates["pen-test-app"]
        ids: list[int] = []
        for title, component, layer, prio, rationale in chosen:
            hid = self.store.add_hypothesis(
                mission_id,
                title=f"{title} ({target})",
                component=component,
                layer=layer,
                priority=prio,
                max_attempts=max_attempts,
                rationale=rationale,
            )
            ids.append(hid)
        return ids

    def select_next_hypothesis(
        self,
        mission_id: str,
        *,
        skip_blocked: bool = True,
    ) -> dict[str, Any] | None:
        """Rank open hypotheses using priority + playbook priors - repeat/block penalties."""
        hyps = self.store.list_hypotheses(mission_id)
        candidates = [
            h
            for h in hyps
            if h["status"] in ("PENDING", "ACTIVE")
            or (not skip_blocked and h["status"] == "BLOCKED_APPROVAL")
        ]
        if not candidates:
            return None

        stats = self.store.get_tool_efficiency_stats(mission_id)
        priors = self.playbook_store.query_priors(limit=20) if self.playbook_store else []
        prior_by_layer: dict[str, float] = {}
        for p in priors:
            layer = str(p["layer"])
            prior_by_layer[layer] = max(prior_by_layer.get(layer, 0.0), float(p["avg_info_gain"]) * 5.0)
        dead_layers = {
            str(c.get("pattern") or "")
            for c in self.store.list_constraints(mission_id)
            if str(c.get("constraint_type")) == "DEAD_VECTOR"
        }
        # Breadth-first discipline: every applicable area gets min_tries before any
        # single layer is drilled deep (areas one by one, not recon loops).
        layer_tries: dict[str, int] = {}
        for row in CoverageMatrix(self.store).rows(mission_id):
            layer = str(row.get("layer") or "")
            layer_tries[layer] = layer_tries.get(layer, 0) + int(row.get("tries") or 0)
        if self.playbook_store is not None:
            for h in candidates:
                layer = str(h["layer"])
                tool_guess = (TECHNIQUE_TIERS.get(layer) or [(None,)])[0][0]
                boost = self.playbook_store.best_prior_score(layer=layer, tool_name=str(tool_guess or "")) * 6.0
                prior_by_layer[layer] = max(prior_by_layer.get(layer, 0.0), boost)

        def score(h: dict[str, Any]) -> float:
            base = float(h["priority"])
            prior_boost = prior_by_layer.get(str(h["layer"]), 0.0)
            dead_penalty = 60.0 if str(h["layer"]) in dead_layers else 0.0
            excess = max(0, layer_tries.get(str(h["layer"]), 0) - self.breadth_first_tries)
            breadth_penalty = excess * 25.0
            repeat_penalty = int(h["attempts"]) * 8.0
            # Penalize components with high recent block rate
            comp_tries = self.store.list_tries(mission_id, hypothesis_id=int(h["id"]))
            block_penalty = sum(
                12.0 for t in comp_tries if t["outcome_class"] in ("WAF_OR_RATE_LIMITED", "SCOPE_BLOCKED", "TIMEOUT")
            )
            signal_boost = sum(
                10.0 for t in comp_tries if t["outcome_class"] == "SIGNAL_GAIN"
            )
            return base + prior_boost + signal_boost - repeat_penalty - block_penalty - dead_penalty - breadth_penalty + (0.0 if not stats else 0.0)

        candidates.sort(key=score, reverse=True)
        return candidates[0]

    def seed_from_coverage(self, mission_id: str, *, target: str, max_attempts: int = 11) -> list[int]:
        """Seed one tier-1 hypothesis per APPLICABLE coverage area (area-by-area queue)."""
        matrix = CoverageMatrix(self.store)
        existing = {str(h["component"]) for h in self.store.list_hypotheses(mission_id)}
        ids: list[int] = []
        for row in matrix.rows(mission_id):
            if row["status"] not in ("APPLICABLE", "IN_PROGRESS"):
                continue
            component = f"area-{row['area_key']}"
            if component in existing:
                continue
            hid = self.store.add_hypothesis(
                mission_id,
                title=f"{row['title']} ({target})",
                component=component,
                layer=str(row["layer"]),
                priority=float(row["priority"]),
                max_attempts=max_attempts,
                tier=1,
                rationale=f"Coverage area {row['area_key']}: every plausibly vulnerable area is tested one by one.",
            )
            ids.append(hid)
        return ids

    def requeue_for_deepening(
        self,
        mission_id: str,
        *,
        target: str,
        min_tries_per_area: int,
        max_tier: int,
    ) -> list[int]:
        """While the iteration floor is unmet, re-queue the shallowest area at tier+1.

        Each re-queue escalates the technique genealogy tier, so the next variation
        is mechanically different (deeper scan, different tool config/attack class).
        """
        matrix = CoverageMatrix(self.store)
        area = matrix.next_shallow_area(
            mission_id, min_tries_per_area=min_tries_per_area, max_tier=max_tier
        )
        if area is None:
            return []
        component = f"area-{area['area_key']}"
        open_same = [
            h
            for h in self.store.list_hypotheses(mission_id)
            if str(h["component"]) == component and h["status"] in ("PENDING", "ACTIVE")
        ]
        if open_same:
            return [int(open_same[0]["id"])]
        new_tier = min(int(area["tier_tested"]) + 1, max_tier)
        if new_tier == int(area["tier_tested"]):
            # Already at the tier ceiling: a same-tier re-queue would re-run an identical
            # command (duplicate-guard bait). Hand control to wave follow-up synthesis.
            return []
        hid = self.store.add_hypothesis(
            mission_id,
            title=f"Deepen {area['title']} — tier {new_tier} ({target})",
            component=component,
            layer=str(area["layer"]),
            priority=float(area["priority"]) + 4.0 * new_tier,
            tier=new_tier,
            rationale=(
                f"Iteration floor not met: area {area['area_key']} has {area['tries']} try(ies) at tier "
                f"{area['tier_tested']}; escalating to tier {new_tier} with a different technique genealogy entry."
            ),
        )
        return [hid]

    def synthesize_followup_hypotheses(self, mission_id: str, round_num: int) -> list[int]:
        """Create follow-up hypotheses from accumulated assets when the queue drains.

        Cross-seeding v2: findings in one layer seed deeper hypotheses in adjacent
        layers (HTTP port -> auth/injection/API depth; DB port -> database layer;
        discovered endpoint/parameter assets -> authz and injection verification).
        """
        assets = self.store.list_assets(mission_id)
        existing_titles = {h["title"] for h in self.store.list_hypotheses(mission_id)}
        created: list[int] = []
        for asset in assets:
            ident = str(asset["identifier"])
            ports = json.loads(asset.get("ports_json") or "[]")
            for p in ports:
                port_num = int(p.get("port", 0)) if isinstance(p, dict) else 0
                if port_num in (80, 443, 8080, 8443):
                    title = f"Follow-up web/CVE verification on {ident}:{port_num} (round {round_num})"
                    if title not in existing_titles:
                        created.append(
                            self.store.add_hypothesis(
                                mission_id,
                                title=title,
                                component=f"web-{port_num}",
                                layer="web_cve",
                                priority=82.0,
                                rationale="Synthesized from discovered HTTP service.",
                            )
                        )
                elif port_num in (5432, 3306, 6379):
                    title = f"Verify database authentication posture on {ident}:{port_num} (round {round_num})"
                    if title not in existing_titles:
                        created.append(
                            self.store.add_hypothesis(
                                mission_id,
                                title=title,
                                component=f"db-{port_num}",
                                layer="database",
                                priority=92.0,
                                rationale="Synthesized from discovered database port.",
                            )
                        )
        # Cross-seed from discovered endpoint/parameter assets into depth layers.
        endpoints = [a for a in assets if str(a["type"]) == "endpoint"][:6]
        params = [a for a in assets if str(a["type"]) == "parameter"][:6]
        if endpoints:
            title = f"Auth/authz depth on {len(endpoints)} discovered endpoint(s) (round {round_num})"
            if title not in existing_titles:
                created.append(
                    self.store.add_hypothesis(
                        mission_id,
                        title=title,
                        component="area-web-auth",
                        layer="web_probe",
                        priority=90.0,
                        tier=2,
                        rationale="Cross-seeded from endpoint assets: unauth access, IDOR, session checks.",
                    )
                )
        if params:
            title = f"Injection depth on {len(params)} discovered parameter(s) (round {round_num})"
            if title not in existing_titles:
                created.append(
                    self.store.add_hypothesis(
                        mission_id,
                        title=title,
                        component="area-web-injection",
                        layer="web_sqli",
                        priority=87.0,
                        tier=2,
                        rationale="Cross-seeded from parameter assets: injection-class verification.",
                    )
                )
        return created

    def synthesize_retest_wave(self, mission_id: str, *, target: str, wave: int) -> list[int]:
        """Deterministic wave fallback: queue one re-test per previously-tested layer.

        Used when deepening and asset cross-seeding are exhausted but the iteration
        floor is still unmet. Commands may repeat; the runner allows one replay per
        command per wave (the wave brings new knowledge, making it a new experiment).
        Layers already blacklisted as DEAD_VECTOR are skipped.
        """
        dead = {
            str(c.get("pattern") or "")
            for c in self.store.list_constraints(mission_id)
            if str(c.get("constraint_type")) == "DEAD_VECTOR"
        }
        created: list[int] = []
        seen_layers: set[str] = set()
        for row in CoverageMatrix(self.store).rows(mission_id):
            layer = str(row["layer"])
            if layer in seen_layers or layer in dead or int(row["tries"]) < 1:
                continue
            seen_layers.add(layer)
            hid = self.store.add_hypothesis(
                mission_id,
                title=f"Wave {wave} re-test {layer} with updated knowledge ({target})",
                component=f"area-{row['area_key']}",
                layer=layer,
                priority=float(row["priority"]) + 1.0 * wave,
                tier=max(1, int(row["tier_tested"])),
                rationale=(
                    f"Wave {wave}: deepening and follow-ups exhausted below the iteration floor; "
                    f"re-test {layer} — replayed with the current profile, assets, and constraints this time."
                ),
            )
            created.append(hid)
        if not created:
            for h in self.store.list_hypotheses(mission_id):
                layer = str(h.get("layer") or "")
                if not layer or layer in seen_layers or layer in dead:
                    continue
                seen_layers.add(layer)
                hid = self.store.add_hypothesis(
                    mission_id,
                    title=f"Wave {wave} escalated re-test {layer} ({target})",
                    component=str(h.get("component") or f"wave-{layer}"),
                    layer=layer,
                    priority=float(h.get("priority") or 70.0) + 1.0 * wave,
                    tier=min(4, max(1, int(h.get("tier") or 1)) + 1),
                    rationale=f"Wave {wave}: escalating {layer} to deeper techniques until bounty is earned.",
                )
                created.append(hid)
        return created

    async def synthesize_chaining_followups(
        self,
        mission_id: str,
        *,
        target: str,
        source_tool: str,
        discoveries: list[str],
        bounty_goal_summary: str = "",
        target_kind: str = "url",
    ) -> list[int]:
        """Immediately synthesize chaining follow-up hypotheses from fresh KEEP discoveries.

        Uses the LLM + `playbooks/finding-chaining.md` + live Tool Catalog to turn intermediate
        discoveries (endpoints, subdomains, BaaS keys, auth portals, exposures) into follow-up
        verification hypotheses that move closer to a financial bounty award.
        """
        if not discoveries:
            return []
        existing_titles = {h["title"] for h in self.store.list_hypotheses(mission_id)}
        created: list[int] = []

        if self.router is not None:
            try:
                chain_md = self.brain.compose_strategy_prompt(
                    playbooks=("bounty-strategy", "finding-chaining", "tool-selection"),
                    max_chars=3600,
                )
                catalog = format_tool_catalog_for_prompt(
                    self.adapters,
                    target_kind=target_kind,
                    check_availability=self.check_tool_availability,
                    max_tools=35,
                    runtime_facts=self.runtime_facts,
                )
                resp = await self.router.chat(
                    role="orchestrator",
                    messages=[
                        {
                            "role": "system",
                            "content": (
                                "You are a bug bounty finding-chaining strategist. "
                                "Turn the fresh discoveries below into up to 2 concrete follow-up hypotheses that "
                                "chain onto them to uncover a reward-qualifying vulnerability. "
                                "Output ONLY JSON: {\"hypotheses\": [{\"title\": str, \"layer\": str, "
                                "\"component\": str, \"priority\": number, \"rationale\": str}]}. "
                                f"Allowed layers: {sorted(TECHNIQUE_TIERS.keys())}."
                            ),
                        },
                        {
                            "role": "user",
                            "content": (
                                f"{chain_md}\n\n"
                                f"{catalog}\n\n"
                                f"BOUNTY REWARD GOAL:\n{bounty_goal_summary or 'Discover high-severity verifiable vulnerabilities.'}\n\n"
                                f"TARGET: {target}\n"
                                f"SOURCE TOOL: {source_tool}\n"
                                f"FRESH DISCOVERIES TO CHAIN FROM:\n{json.dumps(discoveries[:12])}"
                            ),
                        },
                    ],
                    json_schema=HYPOTHESIS_BATCH_SCHEMA,
                    temperature=0.25,
                    max_tokens=1200,
                )
                data = resp.parsed_json or {}
                for item in (data.get("hypotheses") or [])[:2]:
                    title = str(item.get("title") or "").strip()
                    layer = str(item.get("layer") or "").strip()
                    if not title or layer not in TECHNIQUE_TIERS:
                        continue
                    full_title = f"Chain from {source_tool}: {title}"
                    if full_title in existing_titles:
                        continue
                    created.append(
                        self.store.add_hypothesis(
                            mission_id,
                            title=full_title,
                            component=str(item.get("component") or f"chain-{source_tool}"),
                            layer=layer,
                            priority=min(98.0, max(78.0, float(item.get("priority") or 93.0))),
                            tier=2,
                            rationale=f"Chained from {source_tool} discovery: {str(item.get('rationale') or '')[:220]}",
                        )
                    )
                    existing_titles.add(full_title)
            except Exception:
                pass
        return created

    async def synthesize_wave(
        self,
        mission_id: str,
        *,
        target: str,
        wave: int,
        profile_summary: str = "",
        ledger_tail: list[dict[str, Any]] | None = None,
        undercovered_layers: list[str] | None = None,
        bounty_goal_summary: str = "",
        prior_findings: list[dict[str, Any]] | None = None,
        target_kind: str = "url",
        min_tries_per_area: int = 3,
        max_tier: int = 4,
    ) -> list[int]:
        """Wave synthesis (adaptive deep loop): derive the next batch of hypotheses from
        what the campaign has LEARNED so far — bounty reward criteria, target profile,
        prior findings & top kept discoveries, live Tool Catalog, typed negative
        constraints, and under-covered layers.

        LLM-synthesized chaining hypotheses run first when a router is available;
        deterministic coverage deepening ensures the wave never comes back empty.
        """
        created: list[int] = []
        if self.router is not None:
            try:
                constraints = self.store.list_constraints(mission_id)
                strategy_md = self.brain.compose_strategy_prompt(
                    playbooks=("bounty-strategy", "finding-chaining", "tool-selection"),
                    max_chars=3800,
                )
                catalog = format_tool_catalog_for_prompt(
                    self.adapters,
                    target_kind=target_kind,
                    check_availability=self.check_tool_availability,
                    max_tools=40,
                    runtime_facts=self.runtime_facts,
                )
                resp = await self.router.chat(
                    role="orchestrator",
                    messages=[
                        {
                            "role": "system",
                            "content": (
                                "You are the autonomous bug bounty wave synthesizer. "
                                "Your end goal is earning legitimate financial bounty rewards by chaining previous "
                                "discoveries and findings into reward-qualifying proofs while obeying every negative constraint. "
                                "Propose up to 4 NEW, high-ROI hypotheses strictly smarter than wave "
                                f"{wave - 1}, explicitly chaining from prior discoveries/findings and matching our READY tools. "
                                "Output ONLY JSON: {\"hypotheses\": [{\"title\": str, \"layer\": str, "
                                "\"component\": str, \"priority\": number, \"rationale\": str}]}. "
                                f"Allowed layers: {sorted(TECHNIQUE_TIERS.keys())}."
                            ),
                        },
                        {
                            "role": "user",
                            "content": (
                                f"{strategy_md}\n\n"
                                f"{catalog}\n\n"
                                f"BOUNTY REWARD GOAL & POLICY:\n{bounty_goal_summary or 'Maximize high-impact verifiable findings.'}\n\n"
                                f"TARGET PROFILE:\n{profile_summary[:1500]}\n\n"
                                f"PRIOR FINDINGS & LEADS TO CHAIN FROM:\n{json.dumps((prior_findings or [])[-8:])[:1200]}\n\n"
                                f"TOP KEPT EXPERIMENTS:\n{json.dumps((ledger_tail or [])[-8:])[:1200]}\n\n"
                                f"ACTIVE NEGATIVE CONSTRAINTS (forbidden patterns):\n{json.dumps(constraints)[:900]}\n\n"
                                f"UNDER-COVERED LAYERS:\n{json.dumps(undercovered_layers or [])}\n\n"
                                "Synthesize wave " + str(wave) + "."
                            ),
                        },
                    ],
                    json_schema=HYPOTHESIS_BATCH_SCHEMA,
                    temperature=0.3,
                    max_tokens=1400,
                )
                data = resp.parsed_json or {}
                existing_titles = {h["title"] for h in self.store.list_hypotheses(mission_id)}
                for item in (data.get("hypotheses") or [])[:4]:
                    try:
                        title = str(item["title"]).strip()
                        layer = str(item.get("layer") or "web_recon")
                        if not title or layer not in TECHNIQUE_TIERS or title in existing_titles:
                            continue
                        created.append(
                            self.store.add_hypothesis(
                                mission_id,
                                title=f"Wave {wave}: {title}",
                                component=str(item.get("component") or f"wave{wave}-{len(created)}"),
                                layer=layer,
                                priority=min(98.0, max(60.0, float(item.get("priority") or 88.0))),
                                tier=min(4, 1 + wave // 2),
                                rationale=f"LLM wave chaining: {str(item.get('rationale') or '')[:220]}",
                            )
                        )
                        existing_titles.add(title)
                    except (KeyError, TypeError, ValueError):
                        continue
            except Exception:
                pass

        # Deterministic coverage safety net: deepen shallow areas / cross-seed assets if needed.
        det_ids = (
            self.requeue_for_deepening(
                mission_id,
                target=target,
                min_tries_per_area=min_tries_per_area,
                max_tier=max_tier,
            )
            or self.synthesize_followup_hypotheses(mission_id, wave)
            or self.synthesize_retest_wave(mission_id, target=target, wave=wave)
        )
        created.extend(det_ids)
        return created

    def _tool_available(self, tool: str) -> bool:
        """Adapter-level install check so no iteration is spent on a missing binary."""
        if not self.check_tool_availability:
            return True
        try:
            return bool(self.adapters.get(tool).binary_available())
        except Exception:
            return False

    def _installed_tool_names(self) -> list[str]:
        if not self.check_tool_availability:
            return self.adapters.list_tools()
        seen: dict[str, None] = {}
        for name in self.adapters.list_tools():
            if self._tool_available(name):
                seen.setdefault(name, None)
        return list(seen)

    def _blocked_tools(self, mission_id: str, component: str = "") -> set[str]:
        """Return canonical + alias tool names blocked by TOOL_AVOID constraints."""
        blocked: set[str] = set()
        constraints = list(self.store.list_constraints(mission_id, scope_key="*"))
        if component:
            constraints += list(self.store.list_constraints(mission_id, scope_key=component))
        for c in constraints:
            if str(c.get("constraint_type") or "").upper() != "TOOL_AVOID":
                continue
            raw = str(c.get("pattern") or "").strip().lower()
            if not raw:
                continue
            blocked.add(raw)
            if self.adapters is not None:
                try:
                    adapter = self.adapters.get(raw)
                    if adapter is not None:
                        blocked.add(adapter.name.lower())
                        for al in getattr(adapter, "aliases", ()) or ():
                            blocked.add(str(al).lower())
                except Exception:
                    pass
        return blocked

    def _is_tool_blocked(self, tool_name: str, blocked: set[str]) -> bool:
        if not blocked:
            return False
        low = (tool_name or "").strip().lower()
        if low in blocked:
            return True
        if self.adapters is not None:
            try:
                adapter = self.adapters.get(low)
                if adapter is not None and adapter.name.lower() in blocked:
                    return True
            except Exception:
                pass
        return False

    def _apply_stealth(self, tool_name: str, args: list[str]) -> list[str]:
        """Apply adapter-native stealth flags instead of blindly appending --stealth."""
        if self.adapters is not None:
            try:
                adapter = self.adapters.get(tool_name)
                if adapter is not None and hasattr(adapter, "to_stealth_args"):
                    return list(adapter.to_stealth_args(list(args)))
            except Exception:
                pass
        # Only append --stealth to built-in Python probes known to accept it.
        builtin_stealth = {
            "http_probe", "auth_fuzz", "side_door_probe", "surface_intel", "api_exhaustion",
        }
        if tool_name in builtin_stealth and "--stealth" not in args:
            return [*args, "--stealth"]
        return list(args)

    def _deterministic_plan(
        self,
        hypothesis: dict[str, Any],
        target: str,
        past_tries: list[dict[str, Any]],
        lessons: list[dict[str, Any]],
        blocked_tools: set[str] | None = None,
    ) -> PlannedAction:
        layer = str(hypothesis["layer"])
        component = str(hypothesis["component"])
        attempt_idx = len(past_tries)
        tier = int(hypothesis.get("tier") or 1)
        blocked = blocked_tools or set()
        variation = _tiered_variation(layer, tier, attempt_idx)
        if variation is not None and (not self._tool_available(variation[0]) or self._is_tool_blocked(variation[0], blocked)):
            variation = None
        if variation is not None:
            tool, args, risk, hint = variation
            args = _expand_placeholders(list(args), target)
            has_waf_lesson = any(
                "waf" in str(l["lesson_text"]).lower() or "rate" in str(l["lesson_text"]).lower() for l in lessons
            )
            if has_waf_lesson and layer in ("web_recon", "web_cve", "web_probe", "web_sqli", "api_surface"):
                args = self._apply_stealth(tool, args)
                risk = RiskLevel.LOW
            return PlannedAction(
                hypothesis_id=int(hypothesis["id"]),
                component=component,
                tool=tool,
                target=target,
                args=args,
                expected_signal=f"Verify hypothesis (tier {tier}): {hypothesis['title']} — {hint}",
                risk_level=risk,
                rationale=f"{str(hypothesis.get('rationale', ''))} Escalated variation: {hint}.".strip(),
            )
        # Fallback: best-effort with the always-available built-in probe. Commands must stay
        # unique per component — otherwise the novelty gate collides areas on identical
        # fallbacks and starves whole layers to EXHAUSTED with zero tries.
        fallback_mode = {
            "web_cve": "headers",
            "tls": "headers",
            "api_surface": "api",
            "web_probe": "api",
            "web_sqli": "diff",
        }.get(layer, "recon")
        comp_tag = int(hashlib.sha256(f"{component}#{hypothesis['id']}".encode("utf-8")).hexdigest(), 16) % 1_000_003
        return PlannedAction(
            hypothesis_id=int(hypothesis["id"]),
            component=component,
            tool="http_probe",
            target=target,
            args=["--mode", fallback_mode, "--attempt", str(comp_tag), "--step", str(attempt_idx + 1)],
            expected_signal=f"Verify hypothesis: {hypothesis['title']}",
            risk_level=RiskLevel.LOW,
            rationale=str(hypothesis.get("rationale", "")),
        )

    def _variation_candidates(
        self,
        *,
        hypothesis: dict[str, Any],
        target: str,
        past_tries: list[dict[str, Any]],
        lessons: list[dict[str, Any]],
        mission_id: str,
        limit: int = 8,
    ) -> list[PlannedAction]:
        """Novelty gate: deterministic variations whose command hash was never tried in this mission.

        Typed negative constraints are enforced here: BAD_FLAG entries strip the
        rejected flag from every candidate; WAF_LIMIT forces --stealth on web layers.
        """
        layer = str(hypothesis["layer"])
        table = TECHNIQUE_TIERS.get(layer) or []
        tier = int(hypothesis.get("tier") or 1)
        start = (max(1, tier) - 1) * CONFIGS_PER_TIER + (len(past_tries) % CONFIGS_PER_TIER)

        bad_flags: set[tuple[str, str]] = set()
        waf_limited = False
        blocked_tools = self._blocked_tools(mission_id, str(hypothesis["component"]))
        for c in self.store.list_constraints(mission_id, scope_key=str(hypothesis["component"])) + self.store.list_constraints(mission_id, scope_key="*"):
            ctype = str(c.get("constraint_type"))
            pat = str(c.get("pattern") or "")
            if ctype == "BAD_FLAG" and " flag=" in pat:
                tool_part, _, flag_part = pat.partition(" flag=")
                bad_flags.add((tool_part.replace("tool=", "").strip(), flag_part.strip()))
            elif ctype == "WAF_LIMIT":
                waf_limited = True

        candidates: list[PlannedAction] = []
        seen_hashes: set[str] = set()
        for offset in range(len(table) + 1):
            idx = (start + offset) % max(1, len(table))
            if not table:
                break
            tool, args, risk, hint = table[idx]
            if not self._tool_available(tool) or self._is_tool_blocked(tool, blocked_tools):
                continue
            # Strip rejected BAD_FLAG entries safely (never strip core -u/--mode, and drop paired values cleanly)
            protected_flags = {"-u", "--url", "--target", "--mode"}
            cleaned_args: list[str] = []
            ai = 0
            while ai < len(args):
                tok = args[ai]
                if (tool, tok) in bad_flags and tok not in protected_flags:
                    if ai + 1 < len(args) and not str(args[ai + 1]).startswith("-"):
                        ai += 2
                    else:
                        ai += 1
                    continue
                cleaned_args.append(tok)
                ai += 1
            args = cleaned_args
            args = _expand_placeholders(args, target)
            if waf_limited and layer in ("web_recon", "web_cve", "web_probe", "web_sqli", "api_surface"):
                args = self._apply_stealth(tool, args)
                risk = RiskLevel.LOW
            action = PlannedAction(
                hypothesis_id=int(hypothesis["id"]),
                component=str(hypothesis["component"]),
                tool=tool,
                target=target,
                args=args,
                expected_signal=f"Verify hypothesis (tier {tier}): {hint}",
                risk_level=risk,
                rationale=f"Novel deterministic variation: {hint}.",
            )
            h = compute_command_hash(action.tool, action.target, action.args)
            if h in seen_hashes or self.store.find_try_by_hash(mission_id, h) is not None:
                continue
            seen_hashes.add(h)
            candidates.append(action)
            if len(candidates) >= limit:
                break
        return candidates

    async def plan_next_action(
        self,
        *,
        mission_id: str,
        hypothesis: dict[str, Any],
        target: str,
        compiled_context: str,
        steering_hints: list[str] | None = None,
        bounty_goal_summary: str = "",
        chainable_discoveries: list[str] | None = None,
        workflow: str = "",
        target_kind: str = "url",
    ) -> PlannedAction:
        past_tries = self.store.list_tries(mission_id, hypothesis_id=int(hypothesis["id"]))
        lessons = self.store.list_lessons(mission_id, scope_key=str(hypothesis["component"]), limit=8)
        constraints = (
            self.store.list_constraints(mission_id, scope_key=str(hypothesis["component"]))
            + self.store.list_constraints(mission_id, scope_key="*")
        )
        blocked_tools = self._blocked_tools(mission_id, str(hypothesis["component"]))
        novel = self._variation_candidates(
            hypothesis=hypothesis,
            target=target,
            past_tries=past_tries,
            lessons=lessons,
            mission_id=mission_id,
        )

        # Deterministic-first execution: every curated layer entry is a genuinely different
        # READY tool/config, so returning the first novel candidate guarantees installed
        # tools/harnesses (katana, ffuf, arjun, sqlmap, dalfox, commix, subfinder, schemathesis,
        # hexstrike, strix, shannon) are exercised. The LLM plans only once the deterministic
        # genealogy is exhausted/blocked, when it can target discovered endpoints and parameters.
        if novel:
            return novel[0]

        if self.router is not None:
            try:
                hint_block = "\n".join(f"- {h}" for h in (steering_hints or []))
                playbooks_md = self.brain.compose_strategy_prompt(
                    workflow=workflow,
                    playbooks=("bounty-strategy", "tool-selection", "finding-chaining"),
                    max_chars=4200,
                )
                catalog_md = format_tool_catalog_for_prompt(
                    self.adapters,
                    target_kind=target_kind,
                    check_availability=self.check_tool_availability,
                    max_tools=45,
                    runtime_facts=self.runtime_facts,
                )
                discoveries_block = (
                    "\n".join(f"- {d}" for d in (chainable_discoveries or [])[:15])
                    or "None yet — build initial signal first."
                )
                resp = await self.router.chat(
                    role="orchestrator",
                    messages=[
                        {
                            "role": "system",
                            "content": (
                                "You are an autonomous security assessment agent operating under a living Markdown brain. "
                                f"Offensive mode: {self.offensive_mode}. ScopeGuard enforces authorization boundaries. "
                                "Your end goal is earning legitimate financial bug bounty rewards by selecting the optimal "
                                "READY tool, script, or secondary harness from your Live Tool Catalog and chaining previous "
                                "discoveries into deterministically verifiable qualifying findings. "
                                "For complex multi-step testing (API/GraphQL/JWT/SPA/business-logic/deep exploitation), "
                                "strongly prefer READY sub-harnesses (`hexstrike_ai`, `strixctl`, `shannonctl`, `js_reverse`, "
                                "`schemathesis`, `autorize`) over repeating isolated `curl` or `http_probe` requests.\n\n"
                                f"{playbooks_md}\n\n"
                                "Output ONLY valid JSON matching the PlannedAction schema. Never repeat a prior command "
                                "or violate any typed negative constraint."
                            ),
                        },
                        {
                            "role": "user",
                            "content": (
                                f"MANDATORY OPERATOR CORRECTIONS (HIGHEST PRIORITY — OBEY IMMEDIATELY):\n{hint_block or 'None'}\n\n"
                                f"{compiled_context}\n\n"
                                f"{catalog_md}\n\n"
                                f"BOUNTY REWARD NORTH STAR:\n{bounty_goal_summary or 'Discover and verify high-impact vulnerabilities.'}\n\n"
                                f"PREVIOUS DISCOVERIES & FINDINGS TO CHAIN FROM:\n{discoveries_block}\n\n"
                                f"ACTIVE HYPOTHESIS: {json.dumps(hypothesis)}\n"
                                f"PAST TRIES ON HYPOTHESIS: {json.dumps([{'tool': t['tool_name'], 'args': t['args_json'], 'outcome': t['outcome_class']} for t in past_tries])}\n"
                                f"TYPED NEGATIVE CONSTRAINTS (strictly obey): {json.dumps([{'type': c['constraint_type'], 'pattern': c['pattern'], 'remediation': c['remediation']} for c in constraints])[:900]}\n"
                                f"TARGET: {target}\n"
                                "Reason over your READY tools and prior discoveries, obey any MANDATORY OPERATOR CORRECTIONS above, and return strict JSON for the single best next action."
                            ),
                        },
                    ],
                    json_schema=PLAN_ACTION_SCHEMA,
                    temperature=0.2,
                    max_tokens=500,
                )
                if resp.parsed_json:
                    data = dict(resp.parsed_json)
                    data["hypothesis_id"] = int(hypothesis["id"])
                    data.setdefault("component", str(hypothesis["component"]))
                    data.setdefault("target", target)
                    raw_rl = str(data.get("risk_level") or "LOW").strip().upper()
                    rl_map = {
                        "PASSIVE": "PASSIVE",
                        "INFO": "PASSIVE",
                        "NONE": "PASSIVE",
                        "LOW": "LOW",
                        "MEDIUM": "LOW",
                        "MODERATE": "LOW",
                        "INTRUSIVE": "INTRUSIVE",
                        "HIGH": "INTRUSIVE",
                        "CRITICAL": "INTRUSIVE",
                        "ACTIVE": "INTRUSIVE",
                    }
                    data["risk_level"] = rl_map.get(raw_rl, "LOW")
                    try:
                        action = PlannedAction.model_validate(data)
                    except Exception:
                        action = None
                    if action is not None:
                        # Novelty + TOOL_AVOID gate: reject LLM actions that pick blocked/missing tools or duplicate prior tries.
                        h = compute_command_hash(action.tool, action.target, action.args)
                        if (
                            not self._is_tool_blocked(action.tool, blocked_tools)
                            and self.store.find_try_by_hash(mission_id, h) is None
                            and self._tool_available(action.tool)
                        ):
                            return action
                        return novel[0] if novel else self._deterministic_plan(
                            hypothesis, target, past_tries, lessons, blocked_tools=blocked_tools
                        )
            except Exception:
                pass

        return self._deterministic_plan(
            hypothesis, target, past_tries, lessons, blocked_tools=blocked_tools
        )
