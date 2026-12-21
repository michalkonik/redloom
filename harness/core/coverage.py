"""Coverage Matrix: enumerate every plausibly vulnerable area and track depth per area.

The deep iterative loop checks areas ONE BY ONE. Each area belongs to a planner
layer (the layer selects tool/config genealogy tiers in harness.core.planner).
Statuses: APPLICABLE (queued), IN_PROGRESS, COVERED (min tries reached at >=1 tier),
NOT_APPLICABLE (evidence-based, revisitable), PROVEN (verified finding on the area).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from harness.core.memory import MissionStore

# Target kinds used to decide initial applicability.
TARGET_KINDS = ("url", "host", "subnet", "wifi", "account", "local_path")


@dataclass(frozen=True)
class AreaSpec:
    area_key: str
    layer: str
    title: str
    priority: float
    applies_to: tuple[str, ...] = field(default=("host", "subnet"))


AREA_CATALOG: tuple[AreaSpec, ...] = (
    AreaSpec("network-l3", "network", "L3/L4 reachability, firewalling, IPv6 exposure, routing", 88.0, ("host", "subnet", "url")),
    AreaSpec("ports-services", "network", "Exposed TCP/UDP ports, service versions, admin planes", 95.0, ("host", "subnet", "url")),
    AreaSpec("tls-posture", "tls", "TLS protocols, ciphers, certificates, TLS-side attacks", 75.0, ("host", "url")),
    AreaSpec("web-recon", "web_recon", "HTTP routes, parameters, content discovery, fingerprints", 94.0, ("url", "host")),
    AreaSpec("web-cve", "web_cve", "Known CVEs / KEV / misconfigurations in web stack and firmware", 93.0, ("url", "host")),
    AreaSpec("web-auth", "web_probe", "Authentication, authorization, sessions, JWT, IDOR/BOLA", 92.0, ("url",)),
    AreaSpec("web-injection", "web_sqli", "SQL injection and injection-class flaws across parameters", 86.0, ("url",)),
    AreaSpec("web-xss", "web_xss", "Reflected/DOM/stored XSS proven by dalfox/katana payload evidence", 90.0, ("url",)),
    AreaSpec("web-command-injection", "web_injection", "Command injection and interpreter injection via commix/nuclei/SQLi chains", 89.0, ("url",)),
    AreaSpec("api-surface", "api_surface", "API enumeration (openapi/swagger/graphql), versioned endpoints, mass assignment", 84.0, ("url",)),
    AreaSpec("db-exposure", "database", "Directly exposed database ports, auth posture, excessive grants", 91.0, ("host", "subnet")),
    AreaSpec("host-os", "host_cve", "Host/OS packages, kernel CVEs, container image vulnerabilities", 80.0, ("host",)),
    AreaSpec("lan-shares", "lan_shares", "SMB/NFS/WebDAV shares, signing, anonymous access, remote admin", 85.0, ("host", "subnet")),
    AreaSpec("wireless", "wifi", "WiFi association, WPS/PMF posture, guest/IoT VLAN isolation", 95.0, ("wifi",)),
    AreaSpec("account-posture", "account_takeover", "Account takeover exposure: browser/session hygiene, breach reuse", 82.0, ("account", "host")),
    AreaSpec("email-recovery", "account_takeover", "Recovery email domain SPF/DKIM/DMARC and spoofing chain", 78.0, ("account",)),
    AreaSpec("subdomain-exposure", "surface_exposure", "Shadow subdomains (CT logs), unauthenticated BaaS/API keys, unshielded origin IPs", 90.0, ("url", "host")),
    AreaSpec("side-door-portals", "side_door", "Aux portals (helpdesk/wiki/admin panels), open registration, default-credential posture", 87.0, ("url", "host")),
    AreaSpec("api-exhaustion", "api_exhaustion", "Unbounded consumption: expensive API/token quota and cost-exhaustion posture", 74.0, ("url",)),
    AreaSpec("auth-logic-abuse", "auth_fuzz", "Authenticated logic abuse: BOLA/IDOR two-identity oracle, mass assignment, checkout/coupon tampering", 93.0, ("url",)),
    AreaSpec("web-race-conditions", "race", "Race conditions / TOCTOU: single-packet (HTTP/2) & parallel last-byte (H1.1) double-spend, coupon double-redeem, balance/credit double-apply, one-shot token reuse", 91.0, ("url",)),
    AreaSpec("blind-injection-oob", "blind_injection", "Blind injection proven out-of-band against a unique per-parameter canary: SSRF fetch, XXE external entity, SSTI/JNDI execution, blind command injection, DNS-based SQLi, header/log injection", 89.0, ("url",)),
    AreaSpec("deep-exploitation", "deep_exploit", "Deep exploitation via detached Strix agent teams: injection, XSS/SSRF chains, race conditions, browser-driven flows (PoC-backed)", 76.0, ("url",)),
)

AREA_BY_KEY: dict[str, AreaSpec] = {a.area_key: a for a in AREA_CATALOG}

# Layers that an HTTP endpoint/URL finding can deepen (cross-seeding targets).
WEB_LAYERS = ("web_recon", "web_cve", "web_probe", "web_sqli", "api_surface", "tls",
              "surface_exposure", "side_door", "api_exhaustion", "auth_fuzz", "race",
              "blind_injection", "deep_exploit")


def classify_target_kind(target: str, command_type: str) -> str:
    low = (target or "").strip().lower()
    if low.startswith(("http://", "https://")):
        return "url"
    if command_type == "pen-test-wifi-network":
        return "wifi"
    if command_type == "pen-test-social-media-account":
        return "account"
    if low.endswith("/") and "/" in low[1:]:
        return "local_path"
    if "/" in low:
        return "subnet"
    return "host"


class CoverageMatrix:
    """Durable per-mission coverage bookkeeping backed by MissionStore."""

    def __init__(self, store: MissionStore) -> None:
        self.store = store

    def initialize(
        self,
        mission_id: str,
        *,
        target_kind: str,
        command_type: str,
        evidence: dict[str, Any] | None = None,
    ) -> list[str]:
        """Create area rows. Evidence (open ports, stack) can mark areas NOT_APPLICABLE."""
        evidence = evidence or {}
        open_ports = {int(p.get("port", 0)) for p in evidence.get("ports", []) if isinstance(p, dict)}
        has_http = bool({80, 443, 8000, 8080, 8443, 3000, 5000} & open_ports) or target_kind == "url"
        lan_or_db_ports = {22, 135, 139, 445, 2049, 3389, 5985, 3306, 5432, 6379, 27017, 1433, 1521}
        has_lan = target_kind in ("host", "subnet") or bool(lan_or_db_ports & open_ports)
        created: list[str] = []
        for area in AREA_CATALOG:
            applicable = target_kind in area.applies_to
            reason = ""
            if not applicable:
                if area.area_key in ("web-recon", "web-cve", "web-auth", "web-injection", "web-xss", "web-command-injection", "api-surface", "subdomain-exposure", "side-door-portals", "api-exhaustion") and has_http:
                    applicable = True  # HTTP evidence promotes web areas even for host targets
                    reason = "Applicable: HTTP service discovered."
                elif area.area_key == "host-os" and target_kind in ("host", "local_path"):
                    applicable = True
                    reason = "Applicable: local/host target supports OS/package audit."
                elif area.area_key in ("lan-shares", "db-exposure", "ports-services", "network-l3") and has_lan:
                    applicable = True
                    reason = "Applicable: LAN host evidence."
            if applicable:
                status = "APPLICABLE"
            else:
                status = "NOT_APPLICABLE"
                if target_kind == "url":
                    reason = "No evidence yet of LAN/host/wireless layer for a URL-only scope (revisit if new assets appear)."
                elif target_kind in ("wifi", "account"):
                    reason = f"Not in scope for {target_kind} target (revisit if new assets appear)."
                else:
                    reason = "No supporting evidence in target profile (revisit if new assets appear)."
            self.store.upsert_coverage_area(
                mission_id,
                area_key=area.area_key,
                layer=area.layer,
                title=area.title,
                priority=area.priority,
                status=status,
                reason=reason,
            )
            created.append(area.area_key)
        return created

    def rows(self, mission_id: str) -> list[dict[str, Any]]:
        return self.store.list_coverage_areas(mission_id)

    def mark_layer_saturated(self, mission_id: str, layer: str, *, reason: str) -> int:
        """Close APPLICABLE/IN_PROGRESS areas of a layer whose tier-ceiling commands keep
        reproducing identical (duplicate) commands. Without this the below-floor requeue
        can livelock: duplicates never advance tier_tested, so the same capped area is
        picked forever and no iteration ever gets counted."""
        closed = 0
        for row in self.rows(mission_id):
            if str(row["layer"]) == layer and str(row["status"]) in ("APPLICABLE", "IN_PROGRESS"):
                self.store.update_coverage_area(mission_id, str(row["area_key"]), status="COVERED", reason=reason)
                closed += 1
        return closed

    def register_try(self, mission_id: str, *, layer: str, tier: int, proven: bool) -> None:
        """Record one executed iteration against the first area matching the layer."""
        for row in self.rows(mission_id):
            if row["layer"] != layer or row["status"] in ("NOT_APPLICABLE", "PROVEN"):
                continue
            tries = int(row["tries"]) + 1
            tier_tested = max(int(row["tier_tested"]), int(tier))
            if proven:
                status = "PROVEN"
            elif row["status"] == "APPLICABLE":
                status = "IN_PROGRESS"
            else:
                status = row["status"]
            self.store.update_coverage_area(
                mission_id,
                str(row["area_key"]),
                status=status,
                tier_tested=tier_tested,
                tries=tries,
            )
            return

    def mark_applicable(self, mission_id: str, area_key: str, reason: str) -> None:
        for row in self.rows(mission_id):
            if row["area_key"] == area_key and row["status"] == "NOT_APPLICABLE":
                self.store.update_coverage_area(mission_id, area_key, status="APPLICABLE", reason=reason)
                return

    def next_shallow_area(self, mission_id: str, *, min_tries_per_area: int, max_tier: int) -> dict[str, Any] | None:
        """Pick the highest-priority area still shallow (few tries or below max tier)."""
        candidates = [
            r
            for r in self.rows(mission_id)
            if r["status"] in ("APPLICABLE", "IN_PROGRESS")
            and (int(r["tries"]) < min_tries_per_area or int(r["tier_tested"]) < max_tier)
        ]
        if not candidates:
            return None
        # Shallowest first; priority breaks ties.
        candidates.sort(key=lambda r: (int(r["tier_tested"]), int(r["tries"]), -float(r["priority"])))
        return candidates[0]

    def snapshot(self, mission_id: str) -> dict[str, Any]:
        rows = self.rows(mission_id)
        return {
            "areas": [
                {
                    "area_key": r["area_key"],
                    "layer": r["layer"],
                    "title": r["title"],
                    "status": r["status"],
                    "tier_tested": int(r["tier_tested"]),
                    "tries": int(r["tries"]),
                }
                for r in rows
            ],
            "counts": {
                "total": len(rows),
                "covered": sum(1 for r in rows if r["status"] == "COVERED"),
                "proven": sum(1 for r in rows if r["status"] == "PROVEN"),
                "in_progress": sum(1 for r in rows if r["status"] == "IN_PROGRESS"),
                "open": sum(1 for r in rows if r["status"] == "APPLICABLE"),
                "not_applicable": sum(1 for r in rows if r["status"] == "NOT_APPLICABLE"),
            },
        }

    def context_lines(self, mission_id: str) -> str:
        rows = self.rows(mission_id)
        if not rows:
            return ""
        lines = [
            f"- [{r['status']}] {r['area_key']} tier={r['tier_tested']} tries={r['tries']} (layer={r['layer']}): {r['title']}"
            for r in rows
        ]
        return "\n".join(lines)
