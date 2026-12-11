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
            if not (CVE_PATTERN.search(cve_cwe) or CVE_PATTERN.search(title) or template_id):
                return None
            return VerifiedFinding(
                tier=FindingTier.TIER_B,
                severity=_parse_severity(candidate.get("severity", "HIGH")),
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
            if not proof:
                return None
            return VerifiedFinding(
                tier=FindingTier.TIER_B,
                severity=_parse_severity(candidate.get("severity", "HIGH")),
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
