"""Generate Markdown, SARIF 2.1.0, and structured JSON handoff artifacts."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from harness import __version__
from harness.models import utc_now_iso


SARIF_LEVEL_MAP = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
    "INFO": "note",
}


class ReportExporter:
    """Exports verified findings, try-ledger telemetry, and learned lessons."""

    def export_all(
        self,
        *,
        out_dir: str | Path,
        mission: dict[str, Any],
        findings: list[dict[str, Any]],
        tries: list[dict[str, Any]],
        lessons: list[dict[str, Any]],
        assets: list[dict[str, Any]],
    ) -> dict[str, Path]:
        out = Path(out_dir)
        out.mkdir(parents=True, exist_ok=True)

        md_path = out / "report.md"
        sarif_path = out / "report.sarif"
        json_path = out / "handoff.json"

        md_path.write_text(
            self.render_markdown(mission=mission, findings=findings, tries=tries, lessons=lessons, assets=assets),
            encoding="utf-8",
        )
        sarif_path.write_text(
            json.dumps(self.build_sarif(mission=mission, findings=findings), indent=2),
            encoding="utf-8",
        )
        json_path.write_text(
            json.dumps(
                {
                    "generated_at": utc_now_iso(),
                    "harness_version": __version__,
                    "mission": mission,
                    "assets": assets,
                    "findings": findings,
                    "tries_summary": {
                        "total_tries": len(tries),
                        "kept": sum(1 for t in tries if t.get("ratchet_decision") == "KEEP"),
                        "discarded": sum(1 for t in tries if t.get("ratchet_decision") == "DISCARD"),
                    },
                    "lessons": lessons,
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        return {"markdown": md_path, "sarif": sarif_path, "json": json_path}

    def render_markdown(
        self,
        *,
        mission: dict[str, Any],
        findings: list[dict[str, Any]],
        tries: list[dict[str, Any]],
        lessons: list[dict[str, Any]],
        assets: list[dict[str, Any]],
    ) -> str:
        tier_a = [f for f in findings if f.get("tier") == "TIER_A"]
        tier_b = [f for f in findings if f.get("tier") == "TIER_B"]
        kept = sum(1 for t in tries if t.get("ratchet_decision") == "KEEP")
        discarded = sum(1 for t in tries if t.get("ratchet_decision") == "DISCARD")

        lines = [
            f"# Security Assessment Handoff Report — {mission.get('id', 'mission')}",
            "",
            f"- **Target:** `{mission.get('target', '')}`",
            f"- **Mission Type:** `{mission.get('command_type', 'freeform')}`",
            f"- **Autonomy Mode:** `{mission.get('autonomy_mode', '')}`",
            f"- **Status:** `{mission.get('status', '')}`",
            f"- **Generated:** {utc_now_iso()}",
            "",
            "## Executive Summary",
            "",
            f"- **Tier A (Demonstrated Impact / PoC):** {len(tier_a)}",
            f"- **Tier B (Verified Critical/High Exposure):** {len(tier_b)}",
            f"- **Assets Discovered:** {len(assets)}",
            f"- **Total Tries Executed:** {len(tries)} (KEEP: {kept} / DISCARD: {discarded})",
            "",
            "> All reported findings passed deterministic verification in `harness/core/verifiers.py` (no LLM self-grading). Patching and post-patch verification are handled separately.",
            "",
            "## Verified Findings",
            "",
        ]

        if not findings:
            lines.append("_No verified Tier A or Tier B vulnerabilities were confirmed within the authorized scope._")
            lines.append("")
        else:
            lines.append("| # | Tier | Severity | Title | CVE/CWE | Affected Asset | Verifier |")
            lines.append("|---|---|---|---|---|---|---|")
            for idx, f in enumerate(findings, 1):
                lines.append(
                    f"| {idx} | `{f.get('tier')}` | **{f.get('severity')}** | {f.get('title')} | "
                    f"`{f.get('cve_cwe') or '-'}` | `{f.get('affected_asset')}` | `{f.get('verifier_type')}` |"
                )
            lines.append("")
            for idx, f in enumerate(findings, 1):
                lines.extend(
                    [
                        f"### {idx}. [{f.get('tier')} / {f.get('severity')}] {f.get('title')}",
                        f"- **Affected Asset:** `{f.get('affected_asset')}`",
                        f"- **Identifier:** `{f.get('cve_cwe') or 'N/A'}`",
                        f"- **Deterministic Verifier:** `{f.get('verifier_type')}`",
                        f"- **Proof Summary:** {f.get('proof_summary')}",
                        f"- **Root Cause:** {f.get('root_cause')}",
                        f"- **Recommended Action:** {f.get('recommended_action')}",
                        f"- **Evidence Paths:** `{f.get('evidence_paths_json', '[]')}`",
                        "",
                    ]
                )

        lines.extend(["## Distilled Lessons & Efficiency Notes", ""])
        if not lessons:
            lines.append("_No lessons distilled._")
        else:
            for ls in lessons[:20]:
                lines.append(f"- **[{ls.get('scope_key')}]** {ls.get('lesson_text')}")
        lines.append("")
        return "\n".join(lines)

    def build_sarif(
        self,
        *,
        mission: dict[str, Any],
        findings: list[dict[str, Any]],
    ) -> dict[str, Any]:
        rules: list[dict[str, Any]] = []
        results: list[dict[str, Any]] = []
        seen_rules: set[str] = set()

        for idx, f in enumerate(findings, 1):
            rule_id = str(f.get("cve_cwe") or f.get("verifier_type") or f"BH-{idx:03d}")
            if rule_id not in seen_rules:
                seen_rules.add(rule_id)
                rules.append(
                    {
                        "id": rule_id,
                        "name": str(f.get("title", rule_id)),
                        "shortDescription": {"text": str(f.get("title", rule_id))},
                        "fullDescription": {"text": str(f.get("root_cause", ""))},
                        "help": {"text": str(f.get("recommended_action", ""))},
                        "properties": {
                            "tier": str(f.get("tier", "TIER_B")),
                            "verifier_type": str(f.get("verifier_type", "")),
                        },
                    }
                )
            results.append(
                {
                    "ruleId": rule_id,
                    "level": SARIF_LEVEL_MAP.get(str(f.get("severity", "MEDIUM")).upper(), "warning"),
                    "message": {"text": str(f.get("proof_summary", f.get("title", "")))},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": str(f.get("affected_asset", mission.get("target", "")))}
                            }
                        }
                    ],
                    "properties": {
                        "tier": str(f.get("tier", "TIER_B")),
                        "severity": str(f.get("severity", "MEDIUM")),
                        "verifier_type": str(f.get("verifier_type", "")),
                    },
                }
            )

        return {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "bounties-hunter",
                            "version": __version__,
                            "informationUri": "https://github.com/michalkonik/bounties-hunter",
                            "rules": rules,
                        }
                    },
                    "results": results,
                }
            ],
        }
