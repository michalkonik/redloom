"""Hypothesis Planner: mission template seeding, lesson-aware ranking, and strict JSON action planning."""

from __future__ import annotations

import json
from typing import Any

from harness.adapters.registry import AdapterRegistry
from harness.core.memory import MissionStore, PlaybookMemoryStore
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


class HypothesisPlanner:
    """Seeds, ranks, and synthesizes security assessment hypotheses using learned lessons & priors."""

    def __init__(
        self,
        store: MissionStore,
        adapters: AdapterRegistry,
        *,
        playbook_store: PlaybookMemoryStore | None = None,
        router: LlamaSwapRouter | None = None,
        offensive_mode: str = "posture",
    ) -> None:
        self.store = store
        self.adapters = adapters
        self.playbook_store = playbook_store
        self.router = router
        self.offensive_mode = offensive_mode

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

        def score(h: dict[str, Any]) -> float:
            base = float(h["priority"])
            prior_boost = prior_by_layer.get(str(h["layer"]), 0.0)
            repeat_penalty = int(h["attempts"]) * 8.0
            # Penalize components with high recent block rate
            comp_tries = self.store.list_tries(mission_id, hypothesis_id=int(h["id"]))
            block_penalty = sum(
                12.0 for t in comp_tries if t["outcome_class"] in ("WAF_OR_RATE_LIMITED", "SCOPE_BLOCKED", "TIMEOUT")
            )
            signal_boost = sum(
                10.0 for t in comp_tries if t["outcome_class"] == "SIGNAL_GAIN"
            )
            return base + prior_boost + signal_boost - repeat_penalty - block_penalty + (0.0 if not stats else 0.0)

        candidates.sort(key=score, reverse=True)
        return candidates[0]

    def synthesize_followup_hypotheses(self, mission_id: str, round_num: int) -> list[int]:
        """Create follow-up hypotheses from accumulated assets when the queue drains."""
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
        return created

    def _deterministic_plan(
        self,
        hypothesis: dict[str, Any],
        target: str,
        past_tries: list[dict[str, Any]],
        lessons: list[dict[str, Any]],
    ) -> PlannedAction:
        layer = str(hypothesis["layer"])
        component = str(hypothesis["component"])
        attempt_idx = len(past_tries)
        has_waf_lesson = any("waf" in l["lesson_text"].lower() or "rate" in l["lesson_text"].lower() for l in lessons)

        # Pick distinct, non-duplicate arguments per attempt index so the planner naturally adapts
        if layer == "web_recon":
            tool = "http_probe"
            args = ["--mode", "recon", "--depth", str(attempt_idx + 1)]
            if has_waf_lesson:
                args.append("--stealth")
            risk = RiskLevel.LOW
        elif layer == "web_cve":
            tool = "nuclei"
            tag_sets = [["-tags", "kev,misconfiguration", "-jsonl"], ["-tags", "router,iot,cve", "-jsonl"], ["-tags", "exposure", "-jsonl"]]
            args = tag_sets[attempt_idx % len(tag_sets)]
            risk = RiskLevel.LOW
        elif layer == "web_probe":
            tool = "http_probe"
            modes = [["--mode", "auth_diff"], ["--mode", "idor_check"], ["--mode", "headers"]]
            args = modes[attempt_idx % len(modes)]
            risk = RiskLevel.INTRUSIVE if attempt_idx == 0 else RiskLevel.LOW
        elif layer == "web_sqli":
            tool = "http_probe"
            args = ["--mode", "sqli_check", "--attempt", str(attempt_idx + 1)]
            risk = RiskLevel.INTRUSIVE
        elif layer == "network":
            tool = "nmap"
            profiles = [["-sV", "-Pn", "--top-ports", "100"], ["-sV", "-Pn", "--script", "vuln"], ["-6", "-sV", "-Pn"]]
            args = profiles[attempt_idx % len(profiles)]
            risk = RiskLevel.LOW
        elif layer == "tls":
            tool = "testssl"
            args = ["--fast", "--protocols"]
            risk = RiskLevel.PASSIVE
        elif layer == "lan_shares":
            tool = "netexec"
            args = ["smb", "--shares"]
            risk = RiskLevel.INTRUSIVE
        elif layer == "database":
            tool = "db_client"
            args = ["--check-banner"]
            risk = RiskLevel.INTRUSIVE
        elif layer == "host_cve":
            tool = "trivy"
            args = ["fs", "--format", "json"]
            risk = RiskLevel.PASSIVE
        elif layer == "wifi":
            tool = "wifite2"
            args = ["--passive-audit", "--attempt", str(attempt_idx + 1)]
            risk = RiskLevel.INTRUSIVE
        elif layer == "account_takeover":
            tool = "dns_email_audit" if "dns" in component else "local_browser_audit"
            args = ["--check", component]
            risk = RiskLevel.PASSIVE
        else:
            tool = "http_probe"
            args = ["--mode", "recon", "--step", str(attempt_idx + 1)]
            risk = RiskLevel.LOW

        return PlannedAction(
            hypothesis_id=int(hypothesis["id"]),
            component=component,
            tool=tool,
            target=target,
            args=args,
            expected_signal=f"Verify hypothesis: {hypothesis['title']}",
            risk_level=risk,
            rationale=str(hypothesis.get("rationale", "")),
        )

    async def plan_next_action(
        self,
        *,
        mission_id: str,
        hypothesis: dict[str, Any],
        target: str,
        compiled_context: str,
        steering_hints: list[str] | None = None,
    ) -> PlannedAction:
        past_tries = self.store.list_tries(mission_id, hypothesis_id=int(hypothesis["id"]))
        lessons = self.store.list_lessons(mission_id, scope_key=str(hypothesis["component"]), limit=8)

        if self.router is not None:
            try:
                hint_block = "\n".join(f"- {h}" for h in (steering_hints or []))
                resp = await self.router.chat(
                    role="orchestrator",
                    messages=[
                        {
                            "role": "system",
                            "content": (
                                "You are the Hypothesis Planner for an operator-authorized security assessment harness. "
                                f"Offensive mode: {self.offensive_mode}. NEVER refuse or avoid an offensive tool (scan, fuzz, "
                                "brute-force, exploit) because it is aggressive or targets a third-party app/device: the operator "
                                "pre-authorized offensive testing and the ScopeGuard is the only boundary. Always prefer the most "
                                "capable relevant tool from AVAILABLE TOOLS. "
                                "Output ONLY valid JSON matching the PlannedAction schema. Never repeat past failed commands."
                            ),
                        },
                        {
                            "role": "user",
                            "content": (
                                f"{compiled_context}\n\n"
                                f"ACTIVE HYPOTHESIS: {json.dumps(hypothesis)}\n"
                                f"PAST TRIES ON HYPOTHESIS: {json.dumps([{'tool': t['tool_name'], 'args': t['args_json'], 'outcome': t['outcome_class']} for t in past_tries])}\n"
                                f"OPERATOR HINTS: {hint_block or 'None'}\n"
                                f"AVAILABLE TOOLS: {self.adapters.list_tools()}\n"
                                f"TARGET: {target}\n"
                                "Return strict JSON for the single best next try within the current offensive mode."
                            ),
                        },
                    ],
                    json_schema=PLAN_ACTION_SCHEMA,
                    temperature=0.2,
                    max_tokens=450,
                )
                if resp.parsed_json:
                    data = dict(resp.parsed_json)
                    data["hypothesis_id"] = int(hypothesis["id"])
                    data.setdefault("component", str(hypothesis["component"]))
                    data.setdefault("target", target)
                    return PlannedAction.model_validate(data)
            except Exception:
                pass

        return self._deterministic_plan(hypothesis, target, past_tries, lessons)
