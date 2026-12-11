"""Unit tests proving hard code-enforced scope-guard blocking and audit chain integrity."""

from __future__ import annotations

from pathlib import Path

import pytest

from harness.models import Allowlist
from harness.policy.audit import AuditLogger
from harness.policy.scope_guard import ScopeGuard, ScopeViolationError


def _make_guard(tmp_path: Path, **overrides) -> tuple[ScopeGuard, AuditLogger]:
    audit = AuditLogger(tmp_path / "audit.jsonl")
    defaults = dict(
        mission_id="m-scope-test",
        owner_type="own_environment",
        non_destructive_only=True,
        cidrs=["192.168.50.0/24", "fd00:1ab::/64"],
        hosts=["127.0.0.1", "lab-router.local"],
        domains=["lab.internal"],
        urls=["http://127.0.0.1:9001"],
        ssids=["HomeLab-WiFi", "HomeLab-Guest"],
        local_paths=[str(tmp_path / "app_src")],
        excluded_hosts=["192.168.50.10", "excluded.lab.internal"],
        max_rps=50.0,
    )
    defaults.update(overrides)
    guard = ScopeGuard(Allowlist(**defaults), audit)
    return guard, audit


def test_allows_in_scope_ipv4_ipv6_domain_url_ssid_path(tmp_path: Path) -> None:
    (tmp_path / "app_src").mkdir()
    guard, audit = _make_guard(tmp_path)

    assert guard.authorize(tool="nmap", target="192.168.50.25", args=["-sV"]).allowed
    assert guard.authorize(tool="nmap", target="192.168.50.0/28", args=["-sn"]).allowed
    assert guard.authorize(tool="nmap", target="fd00:1ab::42", args=["-6", "-sV"]).allowed
    assert guard.authorize(tool="httpx", target="https://api.lab.internal/v1").allowed
    assert guard.authorize(tool="nuclei", target="http://127.0.0.1:9001/login").allowed
    assert guard.authorize(tool="wifite2", target="HomeLab-WiFi").allowed
    assert guard.authorize(tool="semgrep", target=str(tmp_path / "app_src" / "main.py")).allowed
    assert audit.verify_chain()


def test_blocks_out_of_scope_ips_domains_ssids_and_logs_audit(tmp_path: Path) -> None:
    guard, audit = _make_guard(tmp_path)

    with pytest.raises(ScopeViolationError, match="outside allowlisted"):
        guard.authorize(tool="nmap", target="8.8.8.8", args=["-sV"])

    with pytest.raises(ScopeViolationError, match="outside allowlisted"):
        guard.authorize(tool="nmap", target="2001:4860:4860::8888", args=["-6"])

    with pytest.raises(ScopeViolationError, match="outside allowlisted"):
        guard.authorize(tool="httpx", target="https://evil.example.org")

    with pytest.raises(ScopeViolationError, match="not in allowlisted SSIDs"):
        guard.authorize(tool="hcxdumptool", target="Neighbor-WiFi-5G")

    with pytest.raises(ScopeViolationError, match="explicitly excluded"):
        guard.authorize(tool="nmap", target="192.168.50.10")

    with pytest.raises(ScopeViolationError, match="explicitly excluded"):
        guard.authorize(tool="httpx", target="https://excluded.lab.internal")

    with pytest.raises(ScopeViolationError, match="outside allowlisted local_paths"):
        guard.authorize(tool="semgrep", target="/etc/passwd")

    entries = audit.read_all()
    assert len(entries) == 7
    assert all(e["decision"] == "DENY" for e in entries)
    assert audit.verify_chain()


def test_blocks_active_probing_against_third_party_platforms(tmp_path: Path) -> None:
    # Even if someone mistakenly puts facebook.com in domains, active probing is still blocked!
    guard, audit = _make_guard(tmp_path, domains=["facebook.com", "lab.internal"])

    with pytest.raises(ScopeViolationError, match="third-party platform"):
        guard.authorize(tool="sqlmap", target="https://www.facebook.com/login")

    with pytest.raises(ScopeViolationError, match="third-party platform"):
        guard.authorize(tool="ffuf", target="https://lab.internal", args=["-u", "https://accounts.google.com/FUZZ"])

    # Passive local/DNS/OSINT tools remain permitted when explicitly allowlisted
    assert guard.authorize(tool="dns_email_audit", target="lab.internal").allowed
    assert audit.verify_chain()


def test_blocks_destructive_arguments_and_requires_third_party_auth(tmp_path: Path) -> None:
    guard, _ = _make_guard(tmp_path)

    with pytest.raises(ScopeViolationError, match="Destructive pattern"):
        guard.authorize(tool="sqlmap", target="http://127.0.0.1:9001", args=["--os-pwn"])

    with pytest.raises(ScopeViolationError, match="Destructive pattern"):
        guard.authorize(tool="psql", target="127.0.0.1", args=["-c", "DROP TABLE users;"])

    with pytest.raises(ScopeViolationError, match="written_authorization_ref"):
        _make_guard(tmp_path, owner_type="authorized_third_party", written_authorization_ref="")

    ok_third_party, _ = _make_guard(
        tmp_path,
        owner_type="authorized_third_party",
        written_authorization_ref="SIGNED-AUTH-2026-12-11",
    )
    assert ok_third_party.authorize(tool="nmap", target="192.168.50.5").allowed


def test_blocks_embedded_out_of_scope_url_in_args(tmp_path: Path) -> None:
    guard, _ = _make_guard(tmp_path)
    with pytest.raises(ScopeViolationError, match="Argument URL out of scope"):
        guard.authorize(
            tool="nuclei",
            target="127.0.0.1",
            args=["-u", "http://10.99.99.99:8080/admin"],
        )
