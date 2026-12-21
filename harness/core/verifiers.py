"""Deterministic Tier A / Tier B finding verifiers & SHA256 artifact store.

Following the Dual-Proof Standard: the LLM NEVER self-certifies a finding.
Every finding must pass an objective, machine-checkable verification rule backed
by disk artifacts hashed in SHA256SUMS.
"""

from __future__ import annotations

import hashlib
import json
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

# --- Out-of-band (OOB) provenance rules -------------------------------------------------------
# A callback is only evidence about THIS assessment if the label it arrived at can be recomputed
# from the mission id the runner bound.  These constants mirror the minting side
# (`harness/tools/oast_daemon.py`) deliberately kept as a local copy: core must not import a tool
# module, and tests assert the two definitions agree.
CANARY_SHAPE_RE = re.compile(
    r"^(?P<tag>[a-z0-9]{4,24})-h(?P<hypothesis>\d{1,9})-(?P<payload>[a-z0-9_]{1,24})-(?P<nonce>[a-z0-9]{6,16})$"
)
OOB_PROTOCOLS = frozenset(
    {"http", "https", "dns", "smtp", "ftp", "ldap", "redis", "mysql", "ssh", "websocket", "imap", "smb"}
)
OOB_VERIFIER_TYPES = ("oob_callback_confirmed", "oob_callback_unverified")


def _mission_tag(mission_id: str) -> str:
    """Same derivation as ``harness.tools.oast_daemon.mission_tag`` (asserted in tests)."""
    slug = re.sub(r"[^a-z0-9]", "", (mission_id or "").lower())[:14]
    return ("m" + slug).ljust(4, "0")


def _registered_canaries(mission_dir: str) -> frozenset[str] | None:
    """First DNS label of every canary this mission minted, or None when the registry is absent.

    The minting tool writes ``<mission-dir>/artifacts/oast/canaries.json``.  When that file exists we
    require membership instead of trusting the shape alone: a label with a valid shape that was never
    planted is a fabricated callback, which is exactly the failure mode a generative step produces.
    A missing or unreadable registry returns None (no opinion) rather than a rejection, so a run whose
    artifacts live elsewhere is judged on shape + tag, never silently zeroed.
    """
    if not mission_dir:
        return None
    path = Path(mission_dir) / "artifacts" / "oast" / "canaries.json"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    records = data.get("canaries") if isinstance(data, dict) else None
    if not isinstance(records, list) or not records:
        return None
    out = set()
    for item in records:
        label = str((item or {}).get("canary") if isinstance(item, dict) else "").strip().lower()
        if label:
            out.add(label.split(".")[0])
    return frozenset(out) or None


def _flag_value(args: list[Any], flag: str) -> str:
    """Read ``--flag value`` or ``--flag=value`` out of the argv the runner actually executed."""
    argv = [str(a) for a in (args or [])]
    for idx, tok in enumerate(argv):
        head, _, inline = tok.partition("=")
        if head != flag:
            continue
        if inline:
            return inline.strip()
        if idx + 1 < len(argv):
            return str(argv[idx + 1]).strip()
    return ""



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
            "strix_poc_validated",
            "shannon_exploit_verified",
            "oob_callback_confirmed",
        }
    )

    TIER_B_VERIFIERS: frozenset[str] = frozenset(
        {
            "cve_kev_match",
            "exposed_port_or_service",
            "tls_crypto_weakness",
            "secret_or_sast_match",
            "account_posture_exposure",
            "xss_poc_detected",
            "command_injection_detected",
        }
    )

    #: Every ``verifier_type`` that reaches a real dispatch branch below.  A candidate whose type
    #: is missing here is dropped silently by ``verify_result`` -- the orchestrator must know that,
    #: because a tool emitting such a type can spend an iteration and still produce zero findings.
    DISPATCHED_VERIFIER_TYPES: frozenset[str] = frozenset(
        {
            "http_auth_bypass_diff",
            "bola_cross_identity_diff",
            "mass_assignment_readback",
            "logic_abuse_readback",
            "race_state_diff",
            "oob_callback_confirmed",
            "oob_callback_unverified",
            "strix_poc_validated",
            "shannon_exploit_verified",
            "sqli_data_read",
            "db_direct_access",
            "file_read_sha256",
            "wifi_lease_connectivity",
            "cve_kev_match",
            "exposed_port_or_service",
            "tls_crypto_weakness",
            "secret_or_sast_match",
            "account_posture_exposure",
            "xss_poc_detected",
            "command_injection_detected",
        }
    )

    #: Why the last rejected candidate was rejected (informational; never changes a verdict).
    last_rejection_reason: str | None = None

    def verify_candidate(
        self,
        candidate: dict[str, Any],
        result: StructuredToolResult,
        *,
        hypothesis_id: int | None = None,
        try_id: int | None = None,
        mission_id: str | None = None,
        mission_dir: str | None = None,
    ) -> VerifiedFinding | None:
        """Return a VerifiedFinding ONLY when deterministic evidence criteria are met.

        ``mission_id`` / ``mission_dir`` are the mission the orchestrator has bound the run to.  They
        are the authority for out-of-band attribution: the runner appends ``--mission-id`` itself, so
        the argv recorded on the result is what the *caller* asked for, not necessarily what ran.
        Both fall back to the recorded argv when omitted, which keeps single-tool callers honest.
        """
        self.last_rejection_reason = None
        finding = self._verify_candidate_impl(
            candidate,
            result,
            hypothesis_id=hypothesis_id,
            try_id=try_id,
            mission_id=mission_id,
            mission_dir=mission_dir,
        )
        if finding is None and self.last_rejection_reason is None:
            self.last_rejection_reason = (
                "EVIDENCE_CRITERIA_UNMET: the rule ran and the candidate evidence did not satisfy it"
            )
        return finding

    def _verify_candidate_impl(
        self,
        candidate: dict[str, Any],
        result: StructuredToolResult,
        *,
        hypothesis_id: int | None = None,
        try_id: int | None = None,
        mission_id: str | None = None,
        mission_dir: str | None = None,
    ) -> VerifiedFinding | None:
        """One branch per certifiable ``verifier_type``; see ``DISPATCHED_VERIFIER_TYPES``."""
        vtype = str(candidate.get("verifier_type", "")).strip()
        asset = str(candidate.get("affected_asset") or result.target).strip()
        title = str(candidate.get("title") or "").strip()
        proof = str(candidate.get("proof_summary") or "").strip()
        if not vtype or not asset or not title:
            self.last_rejection_reason = (
                "INCOMPLETE_CANDIDATE: verifier_type, affected_asset and title are all required"
            )
            return None
        if vtype not in self.DISPATCHED_VERIFIER_TYPES:
            self.last_rejection_reason = (
                f"NO_DISPATCH_BRANCH: no verifier rule exists for '{vtype}', so this tool can only "
                f"produce evidence, never a finding"
            )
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

        if vtype in OOB_VERIFIER_TYPES:
            # Certification is allowed ONLY on recomputable provenance, never on the tool's say-so:
            # the callback label must have the exact minted shape AND carry this mission's tag, so a
            # foreign or guessed callback cannot become a finding.  A shape-only check cannot prove
            # same-mission ownership; the tag check is what makes it certifiable.
            evidence = candidate.get("evidence") if isinstance(candidate.get("evidence"), dict) else {}
            canary = str(evidence.get("canary") or candidate.get("canary") or "").strip().lower()
            label = canary.split(".")[0] if canary else ""
            match = CANARY_SHAPE_RE.match(label)
            if not match:
                return None
            bound_mission = str(
                mission_id or _flag_value(list(result.args or []), "--mission-id") or ""
            ).strip()
            expected_tag = _mission_tag(bound_mission) if bound_mission else ""
            if not expected_tag or expected_tag != match.group("tag"):
                self.last_rejection_reason = (
                    f"OOB_FOREIGN_OR_UNBOUND_MISSION: canary tag '{match.group('tag')}' is not "
                    f"{expected_tag or 'a tag (no mission bound to this verification)'}, so the callback "
                    f"is not attributable to this assessment"
                )
                return None
            protocol = str(candidate.get("protocol") or evidence.get("protocol") or "").strip().lower()
            if protocol not in OOB_PROTOCOLS:
                return None
            payload = match.group("payload")
            claimed_payload = str(candidate.get("payload_type") or "").strip().lower().replace("-", "_")
            if claimed_payload and claimed_payload != payload:
                return None  # The candidate disagrees with the label it is citing.
            matched_host = str(evidence.get("matched_host") or "").strip().lower()
            if matched_host and matched_host.split(".")[0] != label:
                return None  # The interaction landed on a different label (platform catch-all).
            raw = evidence.get("raw_interaction")
            if not raw or label not in json.dumps(raw, ensure_ascii=False, default=str).lower():
                return None  # The stored artifact must BE the interaction for this canary, not prose.
            registered = _registered_canaries(
                str(mission_dir or _flag_value(list(result.args or []), "--mission-dir") or "")
            )
            if registered is not None and label not in registered:
                self.last_rejection_reason = (
                    f"OOB_CANARY_NOT_REGISTERED: '{label}' never appears in this mission's canary registry, "
                    f"so the callback cannot be attributed to a plant we made"
                )
                return None
            minted_for = match.group("hypothesis")
            if hypothesis_id is not None and str(hypothesis_id) != minted_for:
                self.last_rejection_reason = (
                    f"OOB_HYPOTHESIS_MISMATCH: canary was minted for hypothesis {minted_for}, "
                    f"correlated under hypothesis {hypothesis_id}"
                )
                return None
            severity = _parse_severity(candidate.get("severity", "MEDIUM"))
            if severity == Severity.INFO:
                severity = Severity.MEDIUM  # A proven same-mission callback is not informational.
            return VerifiedFinding(
                tier=FindingTier.TIER_A,
                severity=severity,
                title=title,
                cve_cwe=str(candidate.get("cve_cwe", "CWE-918")),
                affected_asset=asset,
                # The tool's honest claim is 'unverified'; the verifier's own verdict -- provenance
                # recomputed from the bound mission -- is the confirmed type, and that is what the
                # reward gate in benchmark.py keys on.
                verifier_type="oob_callback_confirmed",
                proof_summary=proof or (
                    f"Out-of-band {protocol} interaction arrived at canary '{canary}', whose label carries "
                    f"this mission's tag '{match.group('tag')}' and the minted payload '{payload}'; the raw "
                    f"interaction is stored in the mission artifacts."
                ),
                evidence_paths=evidence_paths,
                evidence_sha256=evidence_sha256,
                root_cause=str(candidate.get("root_cause", (
                    "The application passed attacker-controlled input to a server-side resolver/fetcher, so "
                    "the target reached an address the attacker chose; the response body never showed the effect."
                ))),
                recommended_action=str(candidate.get("recommended_action", (
                    "Validate outbound destinations against an allowlist (literal IP + scheme + port), resolve "
                    "inside the fetcher to block DNS-rebinding, and send no credentials to third-party hosts."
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

        if vtype in (
            "exposed_port_or_service",
            "tls_crypto_weakness",
            "secret_or_sast_match",
            "account_posture_exposure",
            "xss_poc_detected",
            "command_injection_detected",
        ):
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
                root_cause=str(
                    candidate.get(
                        "root_cause",
                        "Verified injection/XSS evidence from deterministic scanner output."
                        if vtype in ("xss_poc_detected", "command_injection_detected")
                        else "Verified security misconfiguration or exposed attack surface.",
                    )
                ),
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
        mission_id: str | None = None,
        mission_dir: str | None = None,
    ) -> list[VerifiedFinding]:
        verified, _ = self.verify_result_detailed(
            result,
            hypothesis_id=hypothesis_id,
            try_id=try_id,
            mission_id=mission_id,
            mission_dir=mission_dir,
        )
        return verified

    def verify_result_detailed(
        self,
        result: StructuredToolResult,
        *,
        hypothesis_id: int | None = None,
        try_id: int | None = None,
        mission_id: str | None = None,
        mission_dir: str | None = None,
    ) -> tuple[list[VerifiedFinding], list[dict[str, Any]]]:
        """Same verdicts as ``verify_result``, plus why every dropped candidate was dropped.

        The drop list is what makes the Dual-Proof Standard teachable: without it a zero-finding try
        is indistinguishable from a tool that emitted nothing, so the orchestrator cannot tell
        whether to re-run the tool with different arguments or abandon the hypothesis.
        """
        verified, rejected = [], []
        for cand in result.candidate_findings:
            if not isinstance(cand, dict):
                continue
            vf = self.verify_candidate(
                cand,
                result,
                hypothesis_id=hypothesis_id,
                try_id=try_id,
                mission_id=mission_id,
                mission_dir=mission_dir,
            )
            if vf is not None:
                verified.append(vf)
                continue
            rejected.append(
                {
                    "candidate_id": str(cand.get("candidate_id") or ""),
                    "verifier_type": str(cand.get("verifier_type") or ""),
                    "title": str(cand.get("title") or "")[:200],
                    "reason": self.last_rejection_reason or "UNKNOWN_REJECTION",
                }
            )
        return verified, rejected
