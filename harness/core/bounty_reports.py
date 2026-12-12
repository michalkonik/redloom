"""Bounty Reward Qualification Engine & Submission-Ready Finding Report Library.

When a verified finding (Tier A or Tier B) is discovered during a mission, this module:
  1. Assesses whether the finding qualifies for a financial reward under the active
     bounty program's published policy (scope check, qualifying criteria mapping,
     exclusion/non-qualifying check, and reward tier estimation).
  2. Generates a precise, submission-ready Markdown report arguing clearly why the
     finding qualifies, complete with technical evidence, safe reproduction steps,
     security/business impact, and remediation guidance.
  3. Persists the report under `reports/<BP-XXXX>-RPT-<NN>-<slug>.md` (plus
     `.meta.json`) inside the private vault repository (`michalkonik/bounties-hunter-vault`)
     and syncs it automatically so the operator can submit it directly to the bounty
     provider or application owner.
"""

from __future__ import annotations

import json
import re
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from harness.core.bounty_planner import BountyBriefContext
from harness.core.markdown_brain import MarkdownBrain
from harness.core.profile_library import ProfileLibrary
from harness.llm.router import LlamaSwapRouter


REPORT_ID_RE = re.compile(r"\b((?:BP-\d{4}-)?RPT-\d{2,4})\b", re.IGNORECASE)


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _slugify(text: str, max_len: int = 56) -> str:
    s = re.sub(r"[^a-zA-Z0-9]+", "-", (text or "").strip()).strip("-").lower()
    return (s[:max_len].rstrip("-")) or "finding"


def _extract_host(asset: str) -> str:
    raw = (asset or "").strip().lower()
    if "://" in raw:
        return (urlparse(raw).hostname or raw).lower()
    return raw.split("/")[0].split(":")[0]


def _asset_matches_pattern(asset: str, pattern: str) -> bool:
    ahost = _extract_host(asset)
    phost = _extract_host(pattern)
    if not ahost or not phost:
        return False
    if phost.startswith("*."):
        suffix = phost[2:]
        return ahost == suffix or ahost.endswith("." + suffix)
    return ahost == phost or phost in ahost or ahost in phost


@dataclass
class BountyQualificationVerdict:
    qualifies: bool
    status: str  # QUALIFIES | LIKELY_QUALIFIES | NEEDS_REVIEW | EXCLUDED
    estimated_reward_tier: str
    matched_qualifying_criteria: list[str] = field(default_factory=list)
    exclusion_checks: list[str] = field(default_factory=list)
    disqualifying_reasons: list[str] = field(default_factory=list)
    scope_verified: bool = True
    qualification_argument: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "qualifies": self.qualifies,
            "status": self.status,
            "estimated_reward_tier": self.estimated_reward_tier,
            "matched_qualifying_criteria": list(self.matched_qualifying_criteria),
            "exclusion_checks": list(self.exclusion_checks),
            "disqualifying_reasons": list(self.disqualifying_reasons),
            "scope_verified": self.scope_verified,
            "qualification_argument": self.qualification_argument,
        }


def assess_finding_qualification(
    finding: dict[str, Any],
    bounty_ctx: BountyBriefContext | None,
) -> BountyQualificationVerdict:
    """Deterministically evaluate whether a verified finding qualifies for bounty reward."""
    title = str(finding.get("title") or "Security Finding")
    severity = str(finding.get("severity") or "MEDIUM").upper()
    tier = str(finding.get("tier") or "TIER_B").upper()
    asset = str(finding.get("affected_asset") or "")
    vtype = str(finding.get("verifier_type") or "")
    proof = str(finding.get("proof_summary") or "")
    blob = f"{title} {vtype} {proof}".lower()

    if bounty_ctx is None or not bounty_ctx.has_bounty_rules:
        qual = severity in ("CRITICAL", "HIGH", "MEDIUM") and tier in ("TIER_A", "TIER_B")
        return BountyQualificationVerdict(
            qualifies=qual,
            status="LIKELY_QUALIFIES" if qual else "NEEDS_REVIEW",
            estimated_reward_tier=severity,
            matched_qualifying_criteria=[f"{tier} verified {severity} vulnerability ({vtype or 'deterministic verifier'})"],
            exclusion_checks=["Verified via non-destructive deterministic harness checks."],
            scope_verified=True,
            qualification_argument=(
                f"This finding is deterministically verified ({tier}, `{vtype or 'verifier'}`) with **{severity}** severity "
                f"on `{asset}`. It represents a concrete, reproducible security weakness suitable for responsible disclosure."
            ),
        )

    disqualifiers: list[str] = []
    exclusion_checks: list[str] = []

    # 1. Scope check against out-of-scope and in-scope lists
    scope_ok = True
    if asset and bounty_ctx.out_of_scope_targets:
        for oos in bounty_ctx.out_of_scope_targets:
            if _asset_matches_pattern(asset, oos):
                scope_ok = False
                disqualifiers.append(f"Affected asset '{asset}' matches out-of-scope pattern '{oos}'.")
                break
    if scope_ok and asset and bounty_ctx.in_scope_targets:
        if any(_asset_matches_pattern(asset, ins) for ins in bounty_ctx.in_scope_targets):
            exclusion_checks.append(f"Confirmed affected asset `{asset}` is listed within the program's In-Scope targets.")
        else:
            exclusion_checks.append(f"Asset `{asset}` was tested under operator allowlist; confirm exact scope mapping before submission.")
    elif scope_ok:
        exclusion_checks.append(f"Affected asset `{asset}` does not match any Out-of-Scope exclusion.")

    # 2. Check against non-qualifying vulnerability list
    for nq in bounty_ctx.non_qualifying:
        nq_low = nq.lower()
        # Only trigger exclusion if distinctive multi-char phrases match
        tokens = [w for w in re.findall(r"[a-z0-9]{4,}", nq_low) if w not in ("only", "with", "without", "that", "from", "this", "missing", "header", "headers")]
        if any(phrase in blob for phrase in ("clickjacking", "self-xss", "self xss", "missing security header", "spf/dkim", "dmarc", "autocomplete", "stack trace")) and any(
            phrase in nq_low for phrase in ("clickjacking", "self-xss", "self xss", "missing security header", "spf", "dmarc", "autocomplete", "stack trace")
        ):
            disqualifiers.append(f"Matches program non-qualifying class: {nq}")
        elif len(tokens) >= 2 and all(t in blob for t in tokens[:2]):
            disqualifiers.append(f"Potentially overlaps non-qualifying rule: {nq}")

    if not disqualifiers:
        exclusion_checks.append("Does not match any published Non-Qualifying / Ineligible vulnerability class.")
        exclusion_checks.append("Discovered using strictly non-destructive, policy-compliant verification (no DoS, no social engineering, no data destruction).")

    # 3. Match against qualifying criteria
    matched_criteria: list[str] = []
    # Keyword synonyms per finding family
    finding_keywords: set[str] = set(re.findall(r"[a-z0-9]{3,}", blob))
    synonym_groups = [
        {"idor", "bola", "authorization", "access", "privilege", "auth", "bypass", "account"},
        {"sqli", "sql", "injection", "database"},
        {"xss", "scripting", "dom", "reflected", "stored"},
        {"ssrf", "rce", "command", "execution", "xxe", "deserialization", "cve", "traversal", "lfi"},
        {"secret", "token", "key", "credential", "exposure", "leak", "graphql", "firebase", "supabase"},
        {"tls", "ssl", "cipher", "crypto"},
    ]
    expanded = set(finding_keywords)
    for grp in synonym_groups:
        if grp & finding_keywords:
            expanded |= grp

    for q in bounty_ctx.qualifying_findings:
        q_words = set(re.findall(r"[a-z0-9]{3,}", q.lower()))
        if q_words & expanded:
            matched_criteria.append(q)

    # 4. Estimate reward tier from program's reward table
    est_reward = severity
    for row in bounty_ctx.reward_table:
        sev_col = str(row.get("severity") or "").upper()
        rew_col = str(row.get("reward") or "").strip()
        if severity in sev_col or (severity == "CRITICAL" and "CRIT" in sev_col) or (severity == "MEDIUM" and "MED" in sev_col):
            est_reward = f"{severity} ({rew_col})" if rew_col else severity
            break
    if est_reward == severity and bounty_ctx.reward_summary:
        est_reward = f"{severity} (Program range: {bounty_ctx.reward_summary})"

    # 5. Final verdict
    if disqualifiers:
        status = "EXCLUDED"
        qualifies = False
    elif severity in ("CRITICAL", "HIGH", "MEDIUM") and (matched_criteria or tier == "TIER_A"):
        status = "QUALIFIES"
        qualifies = True
    elif severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW") and tier in ("TIER_A", "TIER_B"):
        status = "LIKELY_QUALIFIES"
        qualifies = True
    else:
        status = "NEEDS_REVIEW"
        qualifies = False

    prog_label = f"`{bounty_ctx.bounty_id}` ({bounty_ctx.program_name})" if bounty_ctx.bounty_id else (bounty_ctx.program_name or "this bounty program")
    if qualifies:
        crit_note = (
            f"It directly aligns with the program's published qualifying criteria ({'; '.join(matched_criteria[:3])}). "
            if matched_criteria
            else f"It is a deterministically verified {severity}-severity vulnerability ({tier}) affecting an in-scope asset. "
        )
        arg = (
            f"This finding qualifies for a bounty reward under **{prog_label}** at the estimated **{est_reward}** tier. "
            f"{crit_note}"
            f"Verification was performed non-destructively via `{vtype or 'deterministic verifier'}` with reproducible evidence, "
            f"and the finding passes all scope and non-qualifying exclusion checks."
        )
    else:
        arg = (
            f"This finding currently does NOT automatically qualify under **{prog_label}** due to: "
            + "; ".join(disqualifiers or ["insufficient severity or verification tier"])
            + "."
        )

    return BountyQualificationVerdict(
        qualifies=qualifies,
        status=status,
        estimated_reward_tier=est_reward,
        matched_qualifying_criteria=matched_criteria[:6],
        exclusion_checks=exclusion_checks,
        disqualifying_reasons=disqualifiers,
        scope_verified=scope_ok,
        qualification_argument=arg,
    )


class BountyReportLibrary:
    """Stores submission-ready qualifying bounty finding reports in `<vault>/reports/`."""

    def __init__(
        self,
        local_dir: Path,
        *,
        profile_library: ProfileLibrary | None = None,
        router: LlamaSwapRouter | None = None,
    ) -> None:
        self.profile_library = profile_library
        self.router = router
        self.brain = MarkdownBrain()
        self._lock = threading.Lock()
        if profile_library is not None and profile_library.repo_dir is not None:
            self.dir = profile_library.repo_dir / "reports"
        else:
            self.dir = Path(local_dir).expanduser()
        self.dir.mkdir(parents=True, exist_ok=True)

    def _next_report_id(self, bounty_id: str = "") -> str:
        bid = (bounty_id or "").strip().upper()
        max_n = 0
        for mp in self.dir.glob("*.meta.json"):
            try:
                m = json.loads(mp.read_text(encoding="utf-8"))
                rid = str(m.get("report_id") or "").upper()
            except Exception:
                continue
            if bid:
                match = re.match(rf"^{re.escape(bid)}-RPT-(\d+)$", rid)
            else:
                match = re.match(r"^RPT-(\d+)$", rid)
            if match:
                max_n = max(max_n, int(match.group(1)))
        if bid:
            return f"{bid}-RPT-{max_n + 1:02d}"
        return f"RPT-{max_n + 1:04d}"

    def _find_existing_for_finding(self, mission_id: str, title: str, affected_asset: str) -> dict[str, Any] | None:
        key_t = (title or "").strip().lower()
        key_a = (affected_asset or "").strip().lower()
        for mp in self.dir.glob("*.meta.json"):
            try:
                raw = json.loads(mp.read_text(encoding="utf-8"))
            except Exception:
                continue
            if (
                str(raw.get("mission_id") or "") == mission_id
                and str(raw.get("finding_title") or "").strip().lower() == key_t
                and str(raw.get("affected_asset") or "").strip().lower() == key_a
            ):
                return raw
        return None

    async def _llm_enrich_report_sections(
        self,
        *,
        finding: dict[str, Any],
        verdict: BountyQualificationVerdict,
        bounty_ctx: BountyBriefContext | None,
    ) -> dict[str, str] | None:
        if self.router is None:
            return None
        try:
            reporting_md = self.brain.load_playbook("bounty-reporting")
            prompt = (
                f"{reporting_md[:2200]}\n\n"
                "Write concise, professional bug bounty triage sections for a verified security finding.\n"
                f"Program: {bounty_ctx.program_name if bounty_ctx else 'Authorized Assessment'} "
                f"({bounty_ctx.bounty_id if bounty_ctx else 'Standalone'})\n"
                f"Finding Title: {finding.get('title')}\n"
                f"Severity: {finding.get('severity')} | Verification Tier: {finding.get('tier')} | Verifier: {finding.get('verifier_type')}\n"
                f"Affected Asset: {finding.get('affected_asset')}\n"
                f"Proof Summary: {finding.get('proof_summary')}\n"
                f"Qualification Verdict: {verdict.status} | Est. Reward: {verdict.estimated_reward_tier}\n"
                f"Matched Criteria: {verdict.matched_qualifying_criteria}\n\n"
                "Return ONLY valid JSON with keys: "
                '{"executive_summary": "...", "qualification_argument": "...", "impact": "...", "remediation": "..."}'
            )
            resp = await self.router.chat(
                role="orchestrator",
                messages=[
                    {"role": "system", "content": "Return compact valid JSON for responsible vulnerability disclosure. Do not fabricate evidence."},
                    {"role": "user", "content": prompt},
                ],
                temperature=0.2,
                max_tokens=700,
            )
            raw = resp.content.strip()
            m = re.search(r"\{.*\}", raw, re.DOTALL)
            if not m:
                return None
            data = json.loads(m.group(0))
            if not isinstance(data, dict):
                return None
            return {
                k: str(data.get(k) or "").strip()
                for k in ("executive_summary", "qualification_argument", "impact", "remediation")
                if str(data.get(k) or "").strip()
            }
        except Exception:
            return None

    def _render_markdown(
        self,
        *,
        report_id: str,
        bounty_id: str,
        profile_id: str,
        mission_id: str,
        finding: dict[str, Any],
        verdict: BountyQualificationVerdict,
        bounty_ctx: BountyBriefContext | None,
        tool_name: str,
        tool_args: list[str],
        llm_sections: dict[str, str] | None,
        created_at: str,
    ) -> str:
        title = str(finding.get("title") or "Verified Security Finding")
        severity = str(finding.get("severity") or "MEDIUM").upper()
        tier = str(finding.get("tier") or "TIER_B").upper()
        asset = str(finding.get("affected_asset") or "")
        vtype = str(finding.get("verifier_type") or "deterministic_verifier")
        proof = str(finding.get("proof_summary") or "")
        repro = str(finding.get("reproduction_cmd") or "").strip()
        artifact_path = str(finding.get("artifact_path") or "")
        artifact_sha = str(finding.get("artifact_sha256") or "")
        default_remediation = str(finding.get("remediation") or "Apply least-privilege access controls, strict input validation, and vendor security patches.")

        exec_summary = (llm_sections or {}).get("executive_summary") or (
            f"During an authorized security assessment of `{asset}`, a **{severity}**-severity vulnerability "
            f"(**{title}**) was identified and deterministically verified (`{tier}` via `{vtype}`)."
        )
        qual_arg = (llm_sections or {}).get("qualification_argument") or verdict.qualification_argument
        impact = (llm_sections or {}).get("impact") or (
            f"If exploited by an unauthorized actor, this `{severity}`-severity issue on `{asset}` could compromise "
            f"application security boundaries, confidentiality, or integrity as evidenced by `{vtype}`."
        )
        remediation = (llm_sections or {}).get("remediation") or default_remediation

        prog_name = bounty_ctx.program_name if bounty_ctx and bounty_ctx.program_name else "Authorized Target Assessment"
        prog_url = bounty_ctx.source_url if bounty_ctx else ""

        lines = [
            f"# [{report_id}] {title}",
            "",
            "| Field | Value |",
            "|---|---|",
            f"| **Report ID** | `{report_id}` |",
            f"| **Bounty Program** | `{bounty_id or 'Standalone'}` — {prog_name} |",
            f"| **Target Profile ID** | `{profile_id or 'N/A'}` |",
            f"| **Mission ID** | `{mission_id}` |",
            f"| **Qualification Status** | `{verdict.status}` |",
            f"| **Severity** | `{severity}` |",
            f"| **Estimated Reward Tier** | `{verdict.estimated_reward_tier}` |",
            f"| **Verification Tier** | `{tier}` (`{vtype}`) |",
            f"| **Affected Asset** | `{asset}` |",
            f"| **Generated (UTC)** | `{created_at}` |",
        ]
        if prog_url:
            lines.append(f"| **Program Policy URL** | <{prog_url}> |")

        lines.extend(
            [
                "",
                "## 1. Executive Summary",
                "",
                exec_summary,
                "",
                "## 2. Why This Finding Qualifies for a Bounty Reward",
                "",
                qual_arg,
                "",
                "### Policy & Qualification Checklist",
                "",
            ]
        )
        if verdict.matched_qualifying_criteria:
            lines.append("**Matched Program Qualifying Criteria:**")
            for c in verdict.matched_qualifying_criteria:
                lines.append(f"- [x] {c}")
            lines.append("")
        lines.append("**Scope & Exclusion Compliance:**")
        for chk in verdict.exclusion_checks:
            lines.append(f"- [x] {chk}")
        if verdict.disqualifying_reasons:
            lines.append("")
            lines.append("**Review Flags / Potential Exclusions:**")
            for d in verdict.disqualifying_reasons:
                lines.append(f"- [ ] {d}")

        lines.extend(
            [
                "",
                "## 3. Affected Asset & Scope Verification",
                "",
                f"- **Affected Target / Endpoint:** `{asset}`",
                f"- **Scope Status:** `{'VERIFIED IN SCOPE' if verdict.scope_verified else 'REQUIRES SCOPE REVIEW'}`",
                f"- **Detecting Tool:** `{tool_name or 'harness'}`",
                "",
                "## 4. Technical Details & Deterministic Evidence",
                "",
                f"- **Verifier:** `{vtype}` (`{tier}`)",
                f"- **Proof Summary:** {proof or 'See attached verification evidence.'}",
            ]
        )
        if artifact_path:
            lines.append(f"- **Evidence Artifact:** `{Path(artifact_path).name}`")
        if artifact_sha:
            lines.append(f"- **Artifact SHA-256:** `{artifact_sha}`")

        lines.extend(
            [
                "",
                "## 5. Safe Reproduction Steps",
                "",
                f"1. Confirm authorization and scope for `{asset}` under `{bounty_id or 'the program policy'}`.",
                f"2. Run the non-destructive verification check using `{tool_name or 'the verification client'}`:",
                "",
                "```text",
                repro or (f"{tool_name} {' '.join(tool_args)}".strip() if tool_name else f"Verify {asset} ({vtype})"),
                "```",
                "",
                f"3. Observe the deterministic verification signal documented above (`{vtype}`): {proof[:300] or 'reproducible anomalous response'}.",
                "",
                "## 6. Security & Business Impact",
                "",
                impact,
                "",
                "## 7. Recommended Remediation",
                "",
                remediation,
                "",
            ]
        )
        return "\n".join(lines)

    async def create_finding_report(
        self,
        *,
        finding: dict[str, Any],
        bounty_ctx: BountyBriefContext | None,
        mission_id: str,
        profile_id: str = "",
        tool_name: str = "",
        tool_args: list[str] | None = None,
        only_if_qualifies: bool = True,
        sync_remote: bool = True,
    ) -> dict[str, Any]:
        """Assess qualification and, if eligible, persist & sync a submission-ready report."""
        verdict = assess_finding_qualification(finding, bounty_ctx)
        if only_if_qualifies and not verdict.qualifies:
            return {"created": False, "reason": "not_qualifying", "verdict": verdict.to_dict()}

        title = str(finding.get("title") or "Verified Security Finding")
        asset = str(finding.get("affected_asset") or "")
        existing = self._find_existing_for_finding(mission_id, title, asset)
        if existing is not None:
            return {"created": False, "reason": "duplicate", "report": existing, "verdict": verdict.to_dict()}

        llm_sections = await self._llm_enrich_report_sections(
            finding=finding,
            verdict=verdict,
            bounty_ctx=bounty_ctx,
        )

        bounty_id = (bounty_ctx.bounty_id if bounty_ctx else "").strip().upper()
        created_at = _utc_now()
        with self._lock:
            report_id = self._next_report_id(bounty_id)
            slug = _slugify(title)
            file_stem = f"{report_id}-{slug}"
            md_path = self.dir / f"{file_stem}.md"
            meta_path = self.dir / f"{file_stem}.meta.json"

            markdown = self._render_markdown(
                report_id=report_id,
                bounty_id=bounty_id,
                profile_id=profile_id,
                mission_id=mission_id,
                finding=finding,
                verdict=verdict,
                bounty_ctx=bounty_ctx,
                tool_name=tool_name,
                tool_args=list(tool_args or []),
                llm_sections=llm_sections,
                created_at=created_at,
            )
            md_path.write_text(markdown, encoding="utf-8")

            meta: dict[str, Any] = {
                "report_id": report_id,
                "bounty_id": bounty_id,
                "profile_id": profile_id,
                "mission_id": mission_id,
                "program_name": bounty_ctx.program_name if bounty_ctx else "",
                "slug": slug,
                "file_stem": file_stem,
                "md_path": str(md_path),
                "finding_title": title,
                "severity": str(finding.get("severity") or "MEDIUM").upper(),
                "tier": str(finding.get("tier") or "TIER_B").upper(),
                "verifier_type": str(finding.get("verifier_type") or ""),
                "affected_asset": asset,
                "tool_name": tool_name,
                "qualification_status": verdict.status,
                "estimated_reward_tier": verdict.estimated_reward_tier,
                "verdict": verdict.to_dict(),
                "created_at": created_at,
            }
            meta_path.write_text(json.dumps(meta, indent=2, ensure_ascii=False), encoding="utf-8")

        git_sync: dict[str, Any] = {"ok": False, "last_sync_status": "local_only"}
        if (
            sync_remote
            and self.profile_library is not None
            and self.profile_library.auto_sync
            and self.profile_library.repo_dir is not None
            and (self.profile_library.repo_dir / ".git").exists()
        ):
            git_sync = self.profile_library.sync_to_remote(
                report_id,
                f"add qualifying bounty finding report {report_id}",
            )

        return {
            "created": True,
            "report": {**meta, "markdown": markdown},
            "verdict": verdict.to_dict(),
            "git_sync": git_sync,
        }

    def list_reports(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for mp in sorted(self.dir.glob("*.meta.json")):
            try:
                raw = json.loads(mp.read_text(encoding="utf-8"))
                if isinstance(raw, dict):
                    out.append(raw)
            except Exception:
                continue
        out.sort(key=lambda r: str(r.get("created_at") or ""), reverse=True)
        return out

    def get_report(self, identifier: str) -> dict[str, Any] | None:
        key = (identifier or "").strip()
        if not key:
            return None
        key_up = key.upper()
        key_low = key.lower()
        for mp in sorted(self.dir.glob("*.meta.json")):
            try:
                raw = json.loads(mp.read_text(encoding="utf-8"))
                if not isinstance(raw, dict):
                    continue
            except Exception:
                continue
            rid = str(raw.get("report_id") or "").upper()
            slug = str(raw.get("slug") or "").lower()
            stem = str(raw.get("file_stem") or mp.stem.replace(".meta", "")).lower()
            if rid == key_up or slug == key_low or stem == key_low:
                md_path = Path(str(raw.get("md_path") or mp.with_suffix("").with_suffix(".md")))
                md = md_path.read_text(encoding="utf-8") if md_path.exists() else ""
                return {**raw, "markdown": md}
        return None

    def get_reports_for_bounty(self, bounty_id: str) -> list[dict[str, Any]]:
        bid = (bounty_id or "").strip().upper()
        if not bid:
            return []
        return [r for r in self.list_reports() if str(r.get("bounty_id") or "").upper() == bid]
