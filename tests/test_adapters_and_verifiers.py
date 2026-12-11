"""Unit tests for ToolAdapters, EvidenceStore SHA256SUMS, and DeterministicVerifier."""

from __future__ import annotations

import json
from pathlib import Path

from harness.adapters.registry import AdapterRegistry
from harness.core.verifiers import DeterministicVerifier, EvidenceStore
from harness.models import FindingTier, Severity, StructuredToolResult


def test_evidence_store_writes_and_detects_tampering(tmp_path: Path) -> None:
    store = EvidenceStore(tmp_path / "artifacts")
    p, sha = store.write_artifact("step1_nmap.log", "22/tcp open ssh OpenSSH 9.6\n")
    assert len(sha) == 64
    ok, errs = store.verify_all()
    assert ok is True
    assert errs == []

    # Tamper with artifact on disk -> verify_all must catch SHA256 mismatch
    p.write_text("tampered content\n", encoding="utf-8")
    ok2, errs2 = store.verify_all()
    assert ok2 is False
    assert any("SHA256 mismatch" in e for e in errs2)


def test_adapters_parse_and_verifier_certifies_deterministically() -> None:
    reg = AdapterRegistry()
    verifier = DeterministicVerifier()

    # 1. nmap -> exposed DB port + CVE match (Tier B)
    nmap = reg.get("nmap")
    nmap_out = (
        "PORT     STATE SERVICE    VERSION\n"
        "80/tcp   open  http       nginx 1.24\n"
        "5432/tcp open  postgresql PostgreSQL DB 16\n"
        "| vulners: CVE-2024-12345 9.8\n"
    )
    nmap_res = nmap.parse_output(
        target="192.168.50.20", args=["-sV"], exit_code=0, duration_s=2.5, stdout=nmap_out, stderr=""
    )
    assert len(nmap_res.discovered_assets) == 1
    nmap_verified = verifier.verify_result(nmap_res)
    assert any(f.tier == FindingTier.TIER_B and "5432" in f.affected_asset for f in nmap_verified)
    assert any(f.cve_cwe == "CVE-2024-12345" for f in nmap_verified)

    # 2. nuclei JSONL -> Tier B CVE match
    nuclei = reg.get("nuclei")
    nuc_line = json.dumps(
        {
            "template-id": "CVE-2024-99999",
            "matched-at": "http://127.0.0.1:8081/admin",
            "info": {"name": "Router Admin Unauth CVE", "severity": "critical"},
        }
    )
    nuc_res = nuclei.parse_output(
        target="http://127.0.0.1:8081", args=["-jsonl"], exit_code=0, duration_s=1.2, stdout=nuc_line, stderr=""
    )
    nuc_verified = verifier.verify_result(nuc_res)
    assert len(nuc_verified) == 1
    assert nuc_verified[0].tier == FindingTier.TIER_B
    assert nuc_verified[0].severity == Severity.CRITICAL

    # 3. db_client -> Tier A direct DB read proof
    db = reg.get("psql")
    db_res = db.parse_output(
        target="127.0.0.1:5433",
        args=["-c", "SELECT version();"],
        exit_code=0,
        duration_s=0.4,
        stdout="PostgreSQL 16.4 on x86_64-pc-linux-musl\n",
        stderr="",
    )
    db_verified = verifier.verify_result(db_res)
    assert len(db_verified) == 1
    assert db_verified[0].tier == FindingTier.TIER_A

    # 4. gitleaks -> redacted secret finding (Tier B)
    gl = reg.get("gitleaks")
    gl_out = json.dumps([{"RuleID": "generic-api-key", "File": "app/settings.py", "StartLine": 42}])
    gl_res = gl.parse_output(target="app/", args=["detect"], exit_code=1, duration_s=0.3, stdout=gl_out, stderr="")
    assert gl_res.error_kind == ""
    assert len(verifier.verify_result(gl_res)) == 1

    # 5. testssl -> deprecated TLS 1.0 (Tier B)
    tssl = reg.get("testssl.sh")
    tssl_res = tssl.parse_output(
        target="192.168.50.1:443", args=["--fast"], exit_code=0, duration_s=3.0, stdout=" TLS 1.0   offered (deprecated)\n", stderr=""
    )
    assert len(verifier.verify_result(tssl_res)) == 1


def test_verifier_rejects_unsubstantiated_claims_no_llm_self_grading() -> None:
    verifier = DeterministicVerifier()
    bogus_res = StructuredToolResult(
        tool_name="http_probe",
        target="http://127.0.0.1:8081",
        args=[],
        exit_code=0,
        duration_s=1.0,
        candidate_findings=[
            # Missing unauth_status == 200 and leaked_marker -> MUST be rejected!
            {"verifier_type": "http_auth_bypass_diff", "title": "LLM thinks auth is weak", "affected_asset": "http://127.0.0.1:8081"},
            # Missing CVE ID and template_id -> MUST be rejected!
            {"verifier_type": "cve_kev_match", "title": "Vague vulnerability guess", "affected_asset": "http://127.0.0.1:8081"},
            # Missing 64-char SHA256 -> MUST be rejected!
            {"verifier_type": "file_read_sha256", "title": "File read guess", "affected_asset": "http://127.0.0.1:8081", "content_sha256": "short"},
        ],
    )
    assert verifier.verify_result(bogus_res) == []
