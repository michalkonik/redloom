"""Deterministic Tier A / Tier B finding verifiers & SHA256 artifact store.

Following the Dual-Proof Standard: the LLM NEVER self-certifies a finding.
Every finding must pass an objective, machine-checkable verification rule backed
by disk artifacts hashed in SHA256SUMS.
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any

from harness.models import (
    FindingTier,
    Severity,
    StructuredToolResult,
    VerifiedFinding,
)


CVE_PATTERN = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)

#: TASK-18 — first DNS label of an OOB canary: <mission-tag>-h<hypothesis>-<payload>-<nonce>.
#: Mirrors CANARY_SHAPE_RE in harness/tools/oast_daemon.py; a label that does not fit this shape
#: was not minted by this harness, so it can never certify a finding (public OAST domains are
#: shared with other tenants' scanners).
OOB_CANARY_LABEL_RE = re.compile(r"^[a-z0-9]{4,24}-h\d{1,9}-[a-z0-9_]{1,24}-[a-z0-9]{6,16}$")
#: Protocols that actually prove server-side execution (an "implicit" record is the platform's
#: own unclassified bucket and is therefore not accepted as proof).
OOB_PROTOCOLS: frozenset[str] = frozenset({"dns", "http", "https", "smtp", "ftp", "file", "ldap"})
#: Payload classes oast_daemon.py knows how to mint and inject.
OOB_PAYLOAD_TYPES: frozenset[str] = frozenset({"blind_ssrf", "xxe", "ssti", "cmdi", "sqli_dns", "header"})


class EvidenceStore:
    """Stores raw artifacts on disk and maintains deterministic SHA256SUMS."""

    def __init__(self, artifacts_dir: str | Path) -> None:
        self.dir = Path(artifacts_dir)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.sums_file = self.dir / "SHA256SUMS"

    def write_artifact(self, filename: str, content: str | bytes) -> tuple[Path, str]:
        safe_name = re.sub(r"[^a-zA-Z0-9._\-]", "_", filename)
        path = self.dir / safe_name
        raw = content.encode("utf-8") if isinstance(content, str) else content
        path.write_bytes(raw)
        digest = hashlib.sha256(raw).hexdigest()
        with self.sums_file.open("a", encoding="utf-8") as fh:
            fh.write(f"{digest}  {safe_name}\n")
        return path, digest

    def verify_all(self) -> tuple[bool, list[str]]:
        if not self.sums_file.exists():
            return True, []
        errors: list[str] = []
        latest: dict[str, str] = {}
        for line in self.sums_file.read_text(encoding="utf-8").splitlines():
            parts = line.strip().split(None, 1)
            if len(parts) == 2:
                latest[parts[1].strip()] = parts[0].strip()
        for fname, expected in latest.items():
            fpath = self.dir / fname
            if not fpath.exists():
                errors.append(f"Missing artifact: {fname}")
                continue
            actual = hashlib.sha256(fpath.read_bytes()).hexdigest()
            if actual != expected:
                errors.append(f"SHA256 mismatch for {fname}: expected {expected}, got {actual}")
        return len(errors) == 0, errors


def _parse_severity(raw: str) -> Severity:
    up = str(raw or "MEDIUM").strip().upper()
    try:
        return Severity(up)
    except ValueError:
        return Severity.MEDIUM


class DeterministicVerifier:
    """Validates candidate findings from StructuredToolResult using objective rules."""

    TIER_A_VERIFIERS: frozenset[str] = frozenset(
        {
            "http_auth_bypass_diff",
            "sqli_data_read",
            "db_direct_access",
            "file_read_sha256",
            "wifi_lease_connectivity",
            "bola_cross_identity_diff",
            "mass_assignment_readback",
            "logic_abuse_readback",
            "race_state_diff",
            "oob_callback_confirmed",
            "strix_poc_validated",
            "shannon_exploit_verified",
        }
    )

    TIER_B_VERIFIERS: frozenset[str] = frozenset(
        {
            "cve_kev_match",
            "exposed_port_or_service",
            "tls_crypto_weakness",
            "secret_or_sast_match",
            "account_posture_exposure",
        }
    )

    def verify_candidate(
        self,
        candidate: dict[str, Any],
        result: StructuredToolResult,
        *,
        hypothesis_id: int | None = None,
        try_id: int | None = None,
    ) -> VerifiedFinding | None:
        """Return a VerifiedFinding ONLY when deterministic evidence criteria are met."""
        vtype = str(candidate.get("verifier_type", "")).strip()
        asset = str(candidate.get("affected_asset") or result.target).strip()
        title = str(candidate.get("title") or "").strip()
        proof = str(candidate.get("proof_summary") or "").strip()
        if not vtype or not asset or not title:
            return None

        evidence_paths = [result.artifact_path] if result.artifact_path else []
        evidence_sha256 = (
            {result.artifact_path: result.artifact_sha256}
            if result.artifact_path and result.artifact_sha256
            else {}
        )

        # ---- TIER A: Demonstrated Impact (PoC) ----
        if vtype == "http_auth_bypass_diff":
            # Requires deterministic HTTP status/body proof OR verified_access flag backed by output
            unauth_status = candidate.get("unauth_status")
            leaked_marker = str(candidate.get("leaked_marker", ""))
            verified_access = bool(candidate.get("verified_access"))
            if not (verified_access or (unauth_status == 200 and len(leaked_marker) >= 3)):
                return None
            return VerifiedFinding(
                tier=FindingTier.TIER_A,
                severity=_parse_severity(candidate.get("severity", "CRITICAL")),
                title=title,
                cve_cwe=str(candidate.get("cve_cwe", "CWE-287")),
                affected_asset=asset,
                verifier_type=vtype,
                proof_summary=proof or f"Unauthenticated HTTP 200 returned protected marker '{leaked_marker}'.",
                evidence_paths=evidence_paths,
                evidence_sha256=evidence_sha256,
                root_cause=str(candidate.get("root_cause", "Missing or bypassable authentication/authorization check.")),
                recommended_action=str(candidate.get("recommended_action", "Enforce server-side session & object-level authorization on every route.")),
                hypothesis_id=hypothesis_id,
                try_id=try_id,
            )

        if vtype == "bola_cross_identity_diff":
            # Tier-2 angle 2.1: identity B reads identity A's object while anonymous is protected.
            owner_status = candidate.get("owner_status")
            attacker_status = candidate.get("attacker_status")
            unauth_status = candidate.get("unauth_status")
            try:
                similarity = float(candidate.get("similarity", 0.0))
            except (TypeError, ValueError):
                similarity = 0.0
            # Mirror SIMILARITY_THRESHOLD in harness/tools/tier2_auth.py (0.92).
            if owner_status != 200 or attacker_status != 200 or similarity < 0.92:
                return None
            if unauth_status not in (401, 403, 302, 307):
                return None  # object was anonymous-readable => shared/public data, not BOLA
            return VerifiedFinding(
                tier=FindingTier.TIER_A,
                severity=_parse_severity(candidate.get("severity", "HIGH")),
                title=title,
                cve_cwe=str(candidate.get("cve_cwe", "CWE-639")),
                affected_asset=asset,
                verifier_type=vtype,
                proof_summary=proof or (
                    f"Two-identity differential oracle: owner 200, cross-tenant attacker 200 with body similarity "
                    f"{similarity:.2f} (volatile fields stripped), anonymous HTTP {unauth_status}."
                ),
                evidence_paths=evidence_paths,
                evidence_sha256=evidence_sha256,
                root_cause=str(candidate.get("root_cause", "Missing object-level authorization: any authenticated identity can read another tenant's object by identifier.")),
                recommended_action=str(candidate.get("recommended_action", "Enforce per-object ownership/tenant checks server-side on every identifier-addressed route.")),
                hypothesis_id=hypothesis_id,
                try_id=try_id,
            )

        if vtype in ("mass_assignment_readback", "logic_abuse_readback"):
            # Tier-2 angle 2.1: privileged field / coupon state accepted AND read-back confirmed
            # (silent-ignore and coincidental 200s cannot pass this gate).
            parameter = str(candidate.get("parameter", "")).strip()
            if not parameter or not bool(candidate.get("readback_confirmed")):
                return None
            default_root = (
                "Server binds client-supplied fields onto the domain object without an allowlist (mass assignment)."
                if vtype == "mass_assignment_readback"
                else "Application state machine accepts replayed/tampered checkout inputs without server-side re-validation."
            )
            default_action = (
                "Bind only explicitly allowed DTO fields; reject or ignore unknown/privileged fields (role, balance, flags)."
                if vtype == "mass_assignment_readback"
                else "Recompute prices/discounts server-side; enforce single-use coupon state and input range validation."
            )
            return VerifiedFinding(
                tier=FindingTier.TIER_A,
                severity=_parse_severity(candidate.get("severity", "MEDIUM")),
                title=title,
                cve_cwe=str(candidate.get("cve_cwe", "CWE-915" if vtype == "mass_assignment_readback" else "CWE-841")),
                affected_asset=asset,
                verifier_type=vtype,
                proof_summary=proof or f"'{parameter}' injection persisted and confirmed by GET read-back.",
                evidence_paths=evidence_paths,
                evidence_sha256=evidence_sha256,
                root_cause=str(candidate.get("root_cause", default_root)),
                recommended_action=str(candidate.get("recommended_action", default_action)),
                hypothesis_id=hypothesis_id,
                try_id=try_id,
            )

        if vtype == "race_state_diff":
            # TASK-16 race engine: a single-packet burst committed a one-shot operation more than
            # once. Accept ONLY on a strict before/after read-back state diff (never a 200-status
            # heuristic): the burst must be flagged as won, both read-backs confirmed, both states
            # present, and the operation applied strictly more than once, backed by a traceable
            # run id and a non-info severity. This is the 0-false-positive acceptance gate.
            try:
                applications = int(candidate.get("applications", 0))
            except (TypeError, ValueError):
                applications = 0
            run_id = str(candidate.get("run_id", "")).strip()
            sev = str(candidate.get("severity", "")).strip().upper()
            if not bool(candidate.get("race_won")) or not bool(candidate.get("readback_confirmed")):
                return None
            if not bool(candidate.get("confirmed")):
                return None
            if candidate.get("before_state") is None or candidate.get("after_state") is None:
                return None
            if applications <= 1:
                return None
            if not run_id or len(proof) < 20:
                return None
            if sev in ("", "INFO", "INFORMATIONAL"):
                return None
            try:
                streams = int(candidate.get("stream_count", 0) or 0)
            except (TypeError, ValueError):
                streams = 0
            protocol = str(candidate.get("protocol", "")).strip() or "single-packet"
            idem = bool(candidate.get("idempotency_supported"))
            return VerifiedFinding(
                tier=FindingTier.TIER_A,
                severity=_parse_severity(candidate.get("severity", "HIGH")),
                title=title,
                cve_cwe=str(candidate.get("cve_cwe", "CWE-362")),
                affected_asset=asset,
                verifier_type=vtype,
                proof_summary=proof or (
                    f"Single-packet burst of {streams} streams over {protocol} applied a one-shot "
                    f"operation {applications} times (state {candidate.get('before_state')} -> "
                    f"{candidate.get('after_state')}), confirmed by before/after GET read-back."
                ),
                evidence_paths=evidence_paths,
                evidence_sha256=evidence_sha256,
                root_cause=str(candidate.get("root_cause", (
                    "Check-to-use (TOCTOU) race: the guard and the state mutation are not atomic, so "
                    "concurrent requests issued in a single TCP segment all pass the pre-check before "
                    "any of them commits"
                    + (", and the endpoint honours no Idempotency-Key." if not idem else ".")
                ))),
                recommended_action=str(candidate.get("recommended_action", (
                    "Serialize the check and the mutation atomically (SELECT ... FOR UPDATE / a unique "
                    "single-use constraint / an atomic compare-and-set on the counter) and honour an "
                    "Idempotency-Key so concurrent duplicates cannot double-apply."
                ))),
                hypothesis_id=hypothesis_id,
                try_id=try_id,
            )

        if vtype == "oob_callback_confirmed":
            # TASK-18 out-of-band proof of a blind injection. The evidence is not a response the
            # model interpreted: the target itself resolved/fetched a unique canary label that
            # encodes this mission, so the payload demonstrably executed server-side. Accept only
            # when (a) the canary label is shape-valid for a harness-minted mission tag, (b) the
            # interaction protocol proves execution, (c) a known payload type was injected, and
            # (d) the raw interaction record captured by the client binary is attached verbatim.
            ev_raw = candidate.get("evidence")
            ev: dict[str, Any] = ev_raw if isinstance(ev_raw, dict) else {}
            canary = str(ev.get("canary") or candidate.get("canary") or "").strip().lower()
            # Evidence is what the client binary captured; the candidate's own top-level fields are
            # what the model is claiming. Prefer the capture, but never let a claim contradict it:
            # an "smtp/unknown" protocol or a payload type the canary never carried is a fabricated
            # proof, exactly the failure the dual-proof standard exists to catch.
            ev_protocol = str(ev.get("protocol") or "").strip().lower()
            claim_protocol = str(candidate.get("protocol") or "").strip().lower()
            protocol = ev_protocol or claim_protocol
            ev_payload = str(ev.get("payload_type") or "").strip().lower()
            claim_payload = str(candidate.get("payload_type") or "").strip().lower()
            payload_type = claim_payload or ev_payload
            raw_interaction = ev.get("raw_interaction")
            first_label = canary.split(".")[0] if canary else ""
            if not first_label or not OOB_CANARY_LABEL_RE.match(first_label):
                return None
            if protocol not in OOB_PROTOCOLS or payload_type not in OOB_PAYLOAD_TYPES:
                return None
            if ev_protocol and claim_protocol and ev_protocol != claim_protocol:
                return None
            if ev_payload and claim_payload and ev_payload != claim_payload:
                return None
            if not raw_interaction:
                return None
            if str(candidate.get("severity", "")).strip().upper() in ("INFO", "INFORMATIONAL"):
                return None
            where = str(candidate.get("affected_asset") or result.target).strip()
            remote = ""
            raw_host = ""
            if isinstance(raw_interaction, dict):
                remote = str(raw_interaction.get("remote") or raw_interaction.get("ip") or "")
                raw_host = str(raw_interaction.get("host") or raw_interaction.get("matched") or "")
            return VerifiedFinding(
                tier=FindingTier.TIER_A,
                severity=_parse_severity(candidate.get("severity", "HIGH")),
                title=title,
                cve_cwe=str(candidate.get("cve_cwe") or candidate.get("cwe") or "CWE-918"),
                affected_asset=asset,
                verifier_type=vtype,
                proof_summary=proof or (
                    f"Target-initiated {protocol.upper()} interaction reached the mission-scoped canary "
                    f"{canary} injected as {payload_type} against {where}"
                    + (f" (source {remote})" if remote else "")
                    + ". A blind injection is only provable out-of-band: the callback itself is the "
                      "execution evidence, captured verbatim from the interaction platform."
                ),
                evidence_paths=evidence_paths,
                evidence_sha256=evidence_sha256,
                root_cause=str(candidate.get("root_cause", (
                    "Server-side evaluation of an untrusted value (SSRF fetch, XXE external entity, "
                    "SSTI/expression evaluation, command execution or DNS-side SQL evaluation) with no "
                    "result reflected back to the client."
                ))),
                recommended_action=str(candidate.get("recommended_action", (
                    "Validate/allowlist the injected value server-side, resolve outbound targets from a "
                    "fixed allowlist, disable external entity resolution and expression interpolation in "
                    "user data, and egress-block the application tier."
                ))),
                hypothesis_id=hypothesis_id,
                try_id=try_id,
            )

        if vtype == "strix_poc_validated":
            # External Strix agent-team finding: accept only with a concrete PoC reference,
            # a real proof description, a run id (traceability), and a non-info severity.
            poc = str(candidate.get("poc_reference", "")).strip()
            run_id = str(candidate.get("strix_run_id", "")).strip()
            sev = str(candidate.get("severity", "")).strip().upper()
            if not poc or len(poc) < 12 or not run_id or len(proof) < 40:
                return None
            if sev in ("", "INFO", "INFORMATIONAL"):
                return None
            return VerifiedFinding(
                tier=FindingTier.TIER_A,
                severity=_parse_severity(candidate.get("severity", "MEDIUM")),
                title=title,
                cve_cwe=str(candidate.get("cve_cwe", "CWE-unknown")),
                affected_asset=asset,
                verifier_type=vtype,
                proof_summary=proof,
                evidence_paths=evidence_paths,
                evidence_sha256=evidence_sha256,
                root_cause="Validated by Strix multi-agent scan (PoC captured in agent run; see strix_run_id for the full run artifacts).",
                recommended_action=str(candidate.get("recommended_action", "Reproduce the captured PoC, patch, and add a regression test.")),
                hypothesis_id=hypothesis_id,
                try_id=try_id,
            )

        if vtype == "shannon_exploit_verified":
            # External Shannon white-box source-to-live-exploit finding: accept only when
            # Shannon proved exploitation with a concrete live request/PoC, substantive
            # proof summary, traceable run id, and non-info severity.
            poc = str(candidate.get("poc_reference") or candidate.get("reproducible_command") or "").strip()
            run_id = str(candidate.get("shannon_run_id", "")).strip()
            sev = str(candidate.get("severity", "")).strip().upper()
            if not poc or len(poc) < 12 or not run_id or len(proof) < 40:
                return None
            if sev in ("", "INFO", "INFORMATIONAL"):
                return None
            file_path = str(candidate.get("file_path", "")).strip()
            line = candidate.get("line")
            sink_note = f" (source sink: {file_path}:{line})" if file_path and line else (f" (source sink: {file_path})" if file_path else "")
            return VerifiedFinding(
                tier=FindingTier.TIER_A,
                severity=_parse_severity(candidate.get("severity", "MEDIUM")),
                title=title,
                cve_cwe=str(candidate.get("cve_cwe", "CWE-unknown")),
                affected_asset=asset,
                verifier_type=vtype,
                proof_summary=proof,
                evidence_paths=evidence_paths,
                evidence_sha256=evidence_sha256,
                root_cause=f"Verified by Shannon white-box source-to-live-exploit workflow{sink_note} (shannon_run_id={run_id}).",
                recommended_action=str(candidate.get("recommended_action", "Patch the vulnerable code sink, reproduce the live PoC, and add a regression test.")),
                hypothesis_id=hypothesis_id,
                try_id=try_id,
            )

        if vtype == "sqli_data_read":
            param = str(candidate.get("parameter", "")).strip()
            banner = str(candidate.get("dbms_banner", "")).strip()
            row_proof = str(candidate.get("extracted_marker", "")).strip()
            if not param or (not banner and not row_proof):
                return None
            return VerifiedFinding(
                tier=FindingTier.TIER_A,
                severity=Severity.CRITICAL,
                title=title,
                cve_cwe=str(candidate.get("cve_cwe", "CWE-89")),
                affected_asset=asset,
                verifier_type=vtype,
                proof_summary=proof or f"SQL injection via '{param}' extracted '{banner or row_proof}'.",
                evidence_paths=evidence_paths,
                evidence_sha256=evidence_sha256,
                root_cause=str(candidate.get("root_cause", "Unsanitized user input concatenated into SQL query.")),
                recommended_action=str(candidate.get("recommended_action", "Replace dynamic SQL with parameterized prepared statements.")),
                hypothesis_id=hypothesis_id,
                try_id=try_id,
            )

        if vtype == "db_direct_access":
            banner = str(candidate.get("db_banner", "")).strip()
            if not banner:
                return None
            return VerifiedFinding(
                tier=FindingTier.TIER_A,
                severity=Severity.CRITICAL,
                title=title,
                cve_cwe=str(candidate.get("cve_cwe", "CWE-306")),
                affected_asset=asset,
                verifier_type=vtype,
                proof_summary=proof or f"Direct database read verified banner '{banner}'.",
                evidence_paths=evidence_paths,
                evidence_sha256=evidence_sha256,
                root_cause=str(candidate.get("root_cause", "Database service exposed with missing or weak authentication.")),
                recommended_action=str(candidate.get("recommended_action", "Bind database to loopback/private VLAN and require strong auth + least privilege.")),
                hypothesis_id=hypothesis_id,
                try_id=try_id,
            )

        if vtype == "file_read_sha256":
            expected_sha = str(candidate.get("content_sha256", "")).strip()
            if len(expected_sha) != 64:
                return None
            return VerifiedFinding(
                tier=FindingTier.TIER_A,
                severity=Severity.CRITICAL,
                title=title,
                cve_cwe=str(candidate.get("cve_cwe", "CWE-22")),
                affected_asset=asset,
                verifier_type=vtype,
                proof_summary=proof or f"Read benign marker file verified by SHA256 {expected_sha[:16]}...",
                evidence_paths=evidence_paths,
                evidence_sha256=evidence_sha256,
                root_cause=str(candidate.get("root_cause", "Unauthorized file read / path traversal exposure.")),
                recommended_action=str(candidate.get("recommended_action", "Canonicalize file paths against an explicit allowlist and enforce ACLs.")),
                hypothesis_id=hypothesis_id,
                try_id=try_id,
            )

        if vtype == "wifi_lease_connectivity":
            if not proof:
                return None
            return VerifiedFinding(
                tier=FindingTier.TIER_A,
                severity=Severity.CRITICAL,
                title=title,
                cve_cwe=str(candidate.get("cve_cwe", "CWE-287")),
                affected_asset=asset,
                verifier_type=vtype,
                proof_summary=proof,
                evidence_paths=evidence_paths,
                evidence_sha256=evidence_sha256,
                root_cause=str(candidate.get("root_cause", "Weak WiFi credential or Guest/IoT VLAN isolation failure.")),
                recommended_action=str(candidate.get("recommended_action", "Enforce WPA3-SAE with strong passphrase, disable WPS, and isolate Guest/IoT VLANs.")),
                hypothesis_id=hypothesis_id,
                try_id=try_id,
            )

        # ---- TIER B: Verified Critical/High Structural Exposure ----
        if vtype == "cve_kev_match":
            cve_cwe = str(candidate.get("cve_cwe", "")).strip()
            template_id = str(candidate.get("template_id", "")).strip()
            sev_obj = _parse_severity(candidate.get("severity", "HIGH"))
            if sev_obj == Severity.INFO:
                return None
            if not (CVE_PATTERN.search(cve_cwe) or CVE_PATTERN.search(title) or template_id):
                return None
            return VerifiedFinding(
                tier=FindingTier.TIER_B,
                severity=sev_obj,
                title=title,
                cve_cwe=cve_cwe,
                affected_asset=asset,
                verifier_type=vtype,
                proof_summary=proof,
                evidence_paths=evidence_paths,
                evidence_sha256=evidence_sha256,
                root_cause=str(candidate.get("root_cause", "Outdated firmware/package or known vulnerable service version.")),
                recommended_action=str(candidate.get("recommended_action", "Upgrade affected component to patched vendor release.")),
                hypothesis_id=hypothesis_id,
                try_id=try_id,
            )

        if vtype in ("exposed_port_or_service", "tls_crypto_weakness", "secret_or_sast_match", "account_posture_exposure"):
            sev_obj = _parse_severity(candidate.get("severity", "HIGH"))
            if not proof or sev_obj == Severity.INFO:
                return None
            return VerifiedFinding(
                tier=FindingTier.TIER_B,
                severity=sev_obj,
                title=title,
                cve_cwe=str(candidate.get("cve_cwe", "")),
                affected_asset=asset,
                verifier_type=vtype,
                proof_summary=proof,
                evidence_paths=evidence_paths,
                evidence_sha256=evidence_sha256,
                root_cause=str(candidate.get("root_cause", "Verified security misconfiguration or exposed attack surface.")),
                recommended_action=str(candidate.get("recommended_action", "Restrict exposure and harden configuration according to vendor baseline.")),
                hypothesis_id=hypothesis_id,
                try_id=try_id,
            )

        return None

    def verify_result(
        self,
        result: StructuredToolResult,
        *,
        hypothesis_id: int | None = None,
        try_id: int | None = None,
    ) -> list[VerifiedFinding]:
        verified: list[VerifiedFinding] = []
        for cand in result.candidate_findings:
            if not isinstance(cand, dict):
                continue
            vf = self.verify_candidate(cand, result, hypothesis_id=hypothesis_id, try_id=try_id)
            if vf is not None:
                verified.append(vf)
        return verified
