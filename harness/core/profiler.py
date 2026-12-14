"""Phase-0 Target Profiler: document architecture + tech stack before hypothesis testing.

Runs a deterministic reconnaissance sequence through the ToolRunner (so ScopeGuard,
ResourceGuard, and evidence hashing stay enforced), aggregates structured facts
(ports, services, tech stack, endpoints), optionally enriches them with an LLM
architecture narrative, and writes two mission artifacts:

- ``target_profile.md``   — human-readable architecture & tech-stack document
- ``target_profile.json`` — machine-readable profile consumed by the coverage matrix

The presence of a valid ``target_profile.json`` is the resume marker: a restarted
mission skips Phase 0 when the profile already exists.
"""

from __future__ import annotations

import asyncio
import json
import time
from pathlib import Path
from typing import Any, Awaitable, Callable

from harness.adapters.registry import AdapterRegistry
from harness.core.autoresearch import TargetProfile
from harness.core.memory import MissionStore
from harness.core.runner import ToolRunner
from harness.llm.router import LlamaSwapRouter
from harness.models import PlannedAction, RiskLevel

PROFILE_MD = "target_profile.md"
PROFILE_JSON = "target_profile.json"


def _recon_actions(target: str, kind: str) -> list[tuple[str, str, list[str], RiskLevel]]:
    """(tool, component, args, risk) sequence per target kind — fingerprint baseline."""
    from harness.policy.scope_guard import ScopeGuard

    host = ScopeGuard._extract_host(target) or target
    if kind == "url":
        # Run fast lightweight fingerprinting and route/header recon first, then
        # static JS bundle analysis + deep_profiler so deep profiling benefits from
        # the initial stack/endpoint context.
        actions = [
            ("httpx", "profile-web-fingerprint", ["-title", "-tech-detect", "-status-code", "-server", "-silent", "-json"], RiskLevel.LOW),
            ("http_probe", "profile-web-headers", ["--mode", "headers"], RiskLevel.PASSIVE),
            ("http_probe", "profile-web-recon", ["--mode", "recon", "--depth", "2"], RiskLevel.LOW),
            ("deep_profiler", "profile-deep-stack-cve", ["--timeout", "40"], RiskLevel.PASSIVE),
        ]
        if target.lower().startswith("https://"):
            actions.append(("testssl", "profile-tls", ["--fast", "--protocols"], RiskLevel.PASSIVE))
        actions.append(("nmap", "profile-ports", ["-sV", "-Pn", "--top-ports", "100"], RiskLevel.LOW))
        return actions
    if kind in ("host", "subnet"):
        actions = [("nmap", "profile-ports", ["-sV", "-Pn", "--top-ports", "100"], RiskLevel.LOW)]
        if kind == "host":
            actions.append(("http_probe", "profile-web-recon", ["--mode", "recon", "--depth", "1"], RiskLevel.LOW))
        return actions
    if kind == "wifi":
        return [("wifite2", "profile-wifi", ["--passive-audit", "--attempt", "1"], RiskLevel.LOW)]
    if kind == "account":
        return [
            ("dns_email_audit", "profile-email", ["--check", "recovery-dns"], RiskLevel.PASSIVE),
            ("local_browser_audit", "profile-endpoint", ["--check", "endpoint-browser"], RiskLevel.PASSIVE),
        ]
    if kind == "local_path":
        return [("trivy", "profile-host", ["fs", "--format", "json"], RiskLevel.PASSIVE)]
    return [("http_probe", "profile-web-recon", ["--mode", "recon", "--depth", "1"], RiskLevel.LOW)]


class TargetProfiler:
    """Executes Phase 0 and persists the architecture/tech-stack documentation."""

    def __init__(
        self,
        *,
        store: MissionStore,
        runner: ToolRunner,
        adapters: AdapterRegistry,
        router: LlamaSwapRouter | None = None,
        event_logger: Any | None = None,
        on_ui_event: Callable[[str, dict[str, Any]], Awaitable[None] | None] | None = None,
    ) -> None:
        self.store = store
        self.runner = runner
        self.adapters = adapters
        self.router = router
        self.event_logger = event_logger
        self.on_ui_event = on_ui_event

    @staticmethod
    def profile_paths(mission_dir: Path) -> tuple[Path, Path]:
        return Path(mission_dir) / PROFILE_MD, Path(mission_dir) / PROFILE_JSON

    @staticmethod
    def load_existing(mission_dir: Path) -> dict[str, Any] | None:
        """Back-compat dict view; the canonical marker is ``TargetProfile.load_existing``."""
        _, json_path = TargetProfiler.profile_paths(Path(mission_dir))
        if not json_path.exists():
            return None
        try:
            data = json.loads(json_path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else None
        except Exception:
            return None

    async def profile(
        self,
        *,
        mission_id: str,
        target: str,
        target_kind: str,
        mission_dir: Path,
        next_step: Callable[[], int],
        max_parallel: int = 1,
    ) -> tuple[dict[str, Any], int]:
        """Run the recon sequence; returns (profile_dict, steps_consumed).

        Quality-over-quantity selective parallelism: all Phase-0 profiling actions are
        independent, read-only probes. When host RAM is GREEN (`max_parallel > 1`), up to
        `min(3, max_parallel)` probes run concurrently to accelerate initial profiling without
        affecting target state or reasoning quality.
        """
        available = set(self.adapters.list_tools())
        ports: list[dict[str, Any]] = []
        seen_ports: set[int] = set()
        tech_stack: list[str] = []
        packages: list[dict[str, Any]] = []
        known_cves: list[dict[str, Any]] = []
        endpoints: list[str] = []
        services: list[str] = []
        notes: list[str] = []
        tools_used: list[dict[str, Any]] = []

        planned_specs: list[tuple[str, list[str], PlannedAction]] = []
        for tool, component, args, risk in _recon_actions(target, target_kind):
            if tool not in available:
                notes.append(f"Skipped {tool}: not installed on this host.")
                continue
            planned_specs.append(
                (
                    tool,
                    args,
                    PlannedAction(
                        hypothesis_id=0,
                        component=component,
                        tool=tool,
                        target=target,
                        args=args,
                        expected_signal="Target architecture / tech-stack fingerprint evidence.",
                        risk_level=risk,
                        rationale="Phase-0 profiling: mandatory pre-test target documentation.",
                    ),
                )
            )

        steps_used = len(planned_specs)
        worker_limit = max(1, min(3, int(max_parallel or 1)))
        if worker_limit > 1 and len(planned_specs) > 1:
            sem = asyncio.Semaphore(worker_limit)

            async def _run_one(
                tool_name: str, tool_args: list[str], act: PlannedAction, step_idx: int
            ) -> tuple[str, list[str], Any, str, str]:
                async with sem:
                    res, h, sp = await self.runner.execute(mission_id, step_idx, act)
                    return tool_name, tool_args, res, h, sp

            step_assignments = [(t, a, act, next_step()) for t, a, act in planned_specs]
            exec_results = await asyncio.gather(
                *[_run_one(t, a, act, s) for t, a, act, s in step_assignments]
            )
        else:
            exec_results = []
            for tool, args, action in planned_specs:
                result, _hash, special = await self.runner.execute(mission_id, next_step(), action)
                exec_results.append((tool, args, result, _hash, special))

        for tool, args, result, _hash, special in exec_results:
            if special in ("SCOPE_BLOCKED", "DEFERRED_RAM", "DUPLICATE_TRY"):
                notes.append(f"{tool} {' '.join(args)}: {special} — {result.summary_text}")
                continue
            tools_used.append({"tool": tool, "summary": result.summary_text[:180]})
            for asset in result.discovered_assets:
                for p in asset.get("ports") or []:
                    pnum = int(p.get("port", 0)) if isinstance(p, dict) else 0
                    if pnum and pnum not in seen_ports:
                        seen_ports.add(pnum)
                        ports.append(p if isinstance(p, dict) else {"port": pnum})
                        svc = str(p.get("service") or p.get("name") or "") if isinstance(p, dict) else ""
                        if svc:
                            services.append(f"{pnum}/{svc}")
                for t in asset.get("tech_stack") or []:
                    if t and t not in tech_stack:
                        tech_stack.append(str(t))
                self.store.upsert_asset(
                    mission_id,
                    asset_type=str(asset.get("type", "host")),
                    identifier=str(asset.get("identifier", target)),
                    ip_v4=str(asset.get("ip_v4", "")),
                    ip_v6=str(asset.get("ip_v6", "")),
                    ports=list(asset.get("ports") or []),
                    tech_stack=list(asset.get("tech_stack") or []),
                )
            for ep in result.discovered_endpoints:
                if ep and ep not in endpoints:
                    endpoints.append(str(ep))
            sigs = result.signals if isinstance(result.signals, dict) else {}
            if sigs.get("waf") and str(sigs["waf"]).strip() and str(sigs["waf"]).strip() not in tech_stack:
                tech_stack.append(str(sigs["waf"]).strip())
            for pkg in sigs.get("packages") or []:
                if isinstance(pkg, dict) and pkg not in packages:
                    packages.append(pkg)
            for cve in sigs.get("known_cves") or []:
                if isinstance(cve, dict) and not any(c.get("id") == cve.get("id") for c in known_cves):
                    known_cves.append(cve)
            if result.exit_code != 0 and result.error_kind:
                notes.append(f"{tool} finished with {result.error_kind}: {result.summary_text[:160]}")

        narrative = await self._architecture_narrative(
            target=target,
            kind=target_kind,
            ports=ports,
            tech_stack=tech_stack,
            endpoints=endpoints,
            notes=notes,
            packages=packages,
            known_cves=known_cves,
        )
        md_path, json_path = self.profile_paths(Path(mission_dir))
        profile_obj = TargetProfile(target, json_path)
        profile_obj.kind = target_kind
        profile_obj.open_ports = ports
        profile_obj.services = sorted(set(services))
        profile_obj.technologies = tech_stack
        profile_obj.packages = packages
        profile_obj.known_cves = known_cves
        profile_obj.endpoints = endpoints
        profile_obj.notes = notes
        profile_obj.narrative = narrative
        profile_obj.mark_profiled(steps_used=steps_used)
        profile = profile_obj.to_dict()
        profile["tools_used"] = tools_used
        md_path.write_text(self._render_markdown(profile), encoding="utf-8")
        self.store.add_chat_message(
            mission_id,
            "system",
            f"Phase-0 deep profiling complete: {len(ports)} port(s), {len(tech_stack)} stack marker(s), "
            f"{len(packages)} versioned package(s), {len(known_cves)} known CVE(s), "
            f"{len(endpoints)} endpoint(s). Architecture documented in {md_path.name} / {json_path.name}.",
        )
        if self.on_ui_event is not None:
            res = self.on_ui_event("target_profiled", {"mission_id": mission_id, "profile": profile})
            if isinstance(res, Awaitable):
                await res
        return profile, steps_used

    async def _architecture_narrative(
        self,
        *,
        target: str,
        kind: str,
        ports: list[dict[str, Any]],
        tech_stack: list[str],
        endpoints: list[str],
        notes: list[str],
        packages: list[dict[str, Any]] | None = None,
        known_cves: list[dict[str, Any]] | None = None,
    ) -> str:
        digest = json.dumps(
            {
                "target": target,
                "kind": kind,
                "open_ports": ports[:40],
                "tech_stack": tech_stack[:30],
                "packages": (packages or [])[:25],
                "known_cves": (known_cves or [])[:15],
                "endpoint_samples": endpoints[:30],
                "notes": notes[:10],
            },
            ensure_ascii=False,
        )[:4500]
        fallback = (
            f"Target {target} (kind: {kind}). "
            f"Observed listening services on {len(ports)} port(s): "
            + (", ".join(f"{p.get('port')}" for p in ports[:20]) or "none captured")
            + ". "
            + (f"Detected technology stack: {', '.join(tech_stack[:15])}. " if tech_stack else "No technology fingerprint captured. ")
            + (
                f"The application exposes at least {len(endpoints)} reachable endpoint(s), indicating an HTTP API/UI layer. "
                if endpoints
                else "No HTTP endpoints captured; treat as host/device-layer target. "
            )
            + "Architecture layers to assess follow the coverage matrix: L3/L4, ports/services, TLS, HTTP/UI, API surface, "
            "auth/authz, injection/DB, backend services, host/OS, wireless, and account layers as applicable."
        )
        if self.router is None:
            return fallback
        try:
            resp = await self.router.chat(
                role="orchestrator",
                messages=[
                    {
                        "role": "system",
                        "content": (
                            "You are a security architect. From the structured recon digest, write a compact "
                            "architecture & tech-stack narrative for a pen-test target: likely architecture, "
                            "stack layers, backend characteristics, and the most interesting deep-test areas. "
                            "Max 10 sentences. Never refuse; never invent unobserved products without marking 'likely'."
                        ),
                    },
                    {"role": "user", "content": digest},
                ],
                temperature=0.2,
                max_tokens=320,
            )
            text = resp.content.strip()
            if 40 <= len(text) <= 2400 and not self.router.is_refusal(text):
                return text
        except Exception:
            pass
        return fallback

    @staticmethod
    def _mermaid_label(text: str, max_len: int = 44) -> str:
        cleaned = str(text or "").replace('"', "'").replace("\n", " ").strip()
        if len(cleaned) > max_len:
            cleaned = cleaned[: max_len - 1] + "…"
        return cleaned

    @classmethod
    def _render_mermaid_graph(cls, profile: dict[str, Any]) -> str:
        """Build a compact Mermaid flowchart visualizing target ports, stack, and API/endpoint groups."""
        target = cls._mermaid_label(str(profile.get("target") or "target"), max_len=48)
        ports = profile.get("open_ports") or []
        stack = list(profile.get("tech_stack") or [])[:8]
        eps = list(profile.get("endpoint_samples") or [])
        api_routes = list(profile.get("api_graph_routes") or [])

        if not ports and not stack and not eps and not api_routes:
            return ""

        lines = [
            "```mermaid",
            "flowchart LR",
            f'  T["{target}"]',
        ]
        node_idx = 0

        if ports:
            lines.append('  PORTS["Open Ports"]')
            lines.append("  T --> PORTS")
            for p in sorted(ports, key=lambda x: int(x.get("port", 0)))[:10]:
                node_idx += 1
                svc = p.get("service") or p.get("name") or "tcp"
                ver = f" {p.get('version')}" if p.get("version") else ""
                lbl = cls._mermaid_label(f"{p.get('port')}/{svc}{ver}")
                lines.append(f'  P{node_idx}["{lbl}"]')
                lines.append(f"  PORTS --> P{node_idx}")

        if stack:
            lines.append('  STACK["Tech Stack"]')
            lines.append("  T --> STACK")
            for s in stack:
                node_idx += 1
                lines.append(f'  S{node_idx}["{cls._mermaid_label(s)}"]')
                lines.append(f"  STACK --> S{node_idx}")

        # Prefer structured DirectedApiGraph routes when available; otherwise group sampled URLs by prefix.
        if api_routes:
            lines.append('  API["API Graph"]')
            lines.append("  T --> API")
            for r in api_routes[:15]:
                node_idx += 1
                if isinstance(r, dict):
                    method = str(r.get("method") or "GET").upper()
                    path = str(r.get("path_template") or r.get("path") or "/")
                    auth = " [auth]" if r.get("auth_required") else ""
                    lbl = cls._mermaid_label(f"{method} {path}{auth}", max_len=50)
                else:
                    lbl = cls._mermaid_label(str(r), max_len=50)
                lines.append(f'  A{node_idx}["{lbl}"]')
                lines.append(f"  API --> A{node_idx}")
        elif eps:
            from urllib.parse import urlparse

            groups: dict[str, int] = {}
            for e in eps:
                parsed = urlparse(str(e))
                path = parsed.path or "/"
                parts = [seg for seg in path.split("/") if seg]
                prefix = f"/{parts[0]}" if parts else "/"
                if len(parts) >= 2 and parts[0] in ("api", "v1", "v2", "_next"):
                    prefix = f"/{parts[0]}/{parts[1]}"
                groups[prefix] = groups.get(prefix, 0) + 1
            lines.append('  SURF["Discovered Surface"]')
            lines.append("  T --> SURF")
            for prefix, cnt in sorted(groups.items(), key=lambda kv: (-kv[1], kv[0]))[:12]:
                node_idx += 1
                lbl = cls._mermaid_label(f"{prefix} ({cnt})" if cnt > 1 else prefix)
                lines.append(f'  E{node_idx}["{lbl}"]')
                lines.append(f"  SURF --> E{node_idx}")

        lines.append("```")
        return "\n".join(lines)

    @staticmethod
    def _render_markdown(profile: dict[str, Any]) -> str:
        ports = profile.get("open_ports") or []
        lines = [
            f"# Target Architecture Profile — {profile.get('target')}",
            "",
            f"- Generated: {profile.get('generated_at')}",
            f"- Target kind: `{profile.get('kind')}`",
            f"- Open ports captured: {len(ports)}",
            f"- Tech stack markers: {', '.join(profile.get('tech_stack') or []) or 'none fingerprinted'}",
            f"- Endpoints sampled: {profile.get('endpoint_count', 0)}",
            "",
            "## Architecture narrative",
            "",
            str(profile.get("narrative") or "").strip(),
            "",
        ]
        mermaid_block = TargetProfiler._render_mermaid_graph(profile)
        if mermaid_block:
            lines += [
                "## Attack Surface & API Graph",
                "",
                mermaid_block,
                "",
            ]
        lines += [
            "## Observed ports & services",
            "",
        ]
        if ports:
            lines.append("| Port | Service | Version |")
            lines.append("|---|---|---|")
            for p in sorted(ports, key=lambda x: int(x.get("port", 0))):
                lines.append(
                    f"| {p.get('port')} | {p.get('service') or p.get('name') or ''} | {p.get('version') or ''} |"
                )
        else:
            lines.append("_No ports captured during profiling._")
        pkgs = profile.get("packages") or []
        lines += ["", "## Detected Packages, Libraries & Versions", ""]
        if pkgs:
            lines.append("| Ecosystem | Package / Software | Version | Category | Source |")
            lines.append("|---|---|---|---|---|")
            for pk in pkgs[:40]:
                lines.append(
                    f"| `{pk.get('ecosystem', '')}` | `{pk.get('name', '')}` | `{pk.get('version', '')}` "
                    f"| {pk.get('category', '')} | `{str(pk.get('source', ''))[:70]}` |"
                )
        else:
            lines.append("_No versioned packages/libraries extracted during initial profiling._")

        cves = profile.get("known_cves") or []
        lines += ["", "## Known Vulnerabilities (CVEs / Advisories Matched to Versions)", ""]
        if cves:
            lines.append("| Advisory / CVE | Severity | Package @ Version | Fixed In | Recommended Attack Tools | Summary |")
            lines.append("|---|---|---|---|---|---|")
            for cv in cves[:30]:
                fixed = ", ".join(cv.get("fixed_versions") or []) or "check vendor"
                rtools = ", ".join(cv.get("recommended_tools") or []) or "nuclei"
                lines.append(
                    f"| **`{cv.get('id', '')}`** | `{cv.get('severity', '')}` | `{cv.get('package', '')}@{cv.get('version', '')}` "
                    f"| `{fixed}` | `{rtools}` | {str(cv.get('summary', ''))[:120]} |"
                )
        else:
            lines.append("_No known CVEs matched in OSV.dev for the extracted package versions._")
        lines += ["", "## Endpoint samples", ""]
        eps = profile.get("endpoint_samples") or []
        lines += [f"- `{e}`" for e in eps[:25]] or ["_None._"]
        lines += ["", "## Profiling notes", ""]
        lines += [f"- {n}" for n in profile.get("notes") or []] or ["- Clean profiling run."]
        lines += [
            "",
            "## Coverage decision input",
            "",
            "Applicable vulnerable areas are enumerated in the mission coverage matrix "
            "(`coverage_areas` table, exposed via `GET /api/missions/<id>/coverage`). "
            "Areas marked NOT_APPLICABLE carry the evidence/reason and are revisited when new assets appear.",
            "",
        ]
        return "\n".join(lines)
