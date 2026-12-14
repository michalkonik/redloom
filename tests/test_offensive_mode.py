"""Offensive capability mode tests: posture / aggressive / full-spectrum policy,
operator overrides, destructive stance, dynamic host tool discovery, and refusal detection."""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from pydantic import ValidationError

from harness.adapters.registry import AdapterRegistry
from harness.config import HarnessConfig
from harness.llm.router import REFUSAL_PATTERNS
from harness.models import Allowlist, OffensiveMode
from harness.policy.audit import AuditLogger
from harness.policy.scope_guard import ScopeGuard, ScopeViolationError


def _guard(tmp_path: Path, **overrides: object) -> ScopeGuard:
    data: dict = {
        "mission_id": "m-offensive",
        "owner_type": "own_environment",
        "domains": ["facebook.com"],
        "hosts": ["10.20.30.40"],
        "max_rps": 20.0,
        "allow_intrusive": True,
        **overrides,
    }
    return ScopeGuard(Allowlist(**data), AuditLogger(tmp_path / "audit.jsonl"))


class TestOffensiveModes:
    def test_posture_blocks_active_third_party_probe(self, tmp_path: Path) -> None:
        guard = _guard(tmp_path)  # default posture
        with pytest.raises(ScopeViolationError, match="requires operator authorization"):
            guard.authorize(tool="nmap", target="https://www.facebook.com/some/page", args=["-sV"])

    def test_posture_still_allows_own_scope_targets(self, tmp_path: Path) -> None:
        guard = _guard(tmp_path)
        guard.authorize(tool="nmap", target="10.20.30.40", args=["-sV"])

    def test_aggressive_allows_active_third_party_probe_with_ref(self, tmp_path: Path) -> None:
        guard = _guard(
            tmp_path,
            offensive_mode=OffensiveMode.AGGRESSIVE.value,
            written_authorization_ref="BOM-2026-001",
        )
        guard.authorize(tool="nmap", target="https://www.facebook.com/some/page", args=["-sV"])

    def test_aggressive_without_ref_demotes_to_passive(self, tmp_path: Path) -> None:
        guard = _guard(tmp_path, offensive_mode=OffensiveMode.AGGRESSIVE.value)
        assert guard.allow_active_third_party is False
        with pytest.raises(ScopeViolationError, match="requires operator authorization"):
            guard.authorize(tool="sqlmap", target="https://www.facebook.com/login", args=["--batch"])

    def test_aggressive_still_blocks_destructive_flags(self, tmp_path: Path) -> None:
        guard = _guard(
            tmp_path,
            offensive_mode=OffensiveMode.AGGRESSIVE.value,
            written_authorization_ref="BOM-2026-002",
        )
        with pytest.raises(ScopeViolationError, match="Destructive pattern"):
            guard.authorize(tool="sqlmap", target="10.20.30.40", args=["--os-shell"])

    def test_full_spectrum_allows_destructive_with_ref(self, tmp_path: Path) -> None:
        guard = _guard(
            tmp_path,
            offensive_mode=OffensiveMode.FULL_SPECTRUM.value,
            allow_destructive=True,
            non_destructive_only=False,
            written_authorization_ref="BOM-2026-003",
        )
        guard.authorize(tool="sqlmap", target="10.20.30.40", args=["--os-shell", "--batch"])

    def test_full_spectrum_never_allows_irreversible_host_damage(self, tmp_path: Path) -> None:
        guard = _guard(
            tmp_path,
            offensive_mode=OffensiveMode.FULL_SPECTRUM.value,
            allow_destructive=True,
            non_destructive_only=False,
            written_authorization_ref="BOM-2026-004",
        )
        for args in (["-rf", "/", "tmp"], ["mkfs.ext4", "/dev/sda1"]):
            with pytest.raises(ScopeViolationError, match="Irreversible host pattern"):
                guard.authorize(tool="rm", target="10.20.30.40", args=["rm"] + args if args[0] == "-rf" else args)

    def test_full_spectrum_requires_written_ref(self, tmp_path: Path) -> None:
        with pytest.raises(ScopeViolationError, match="written_authorization_ref"):
            _guard(tmp_path, offensive_mode=OffensiveMode.FULL_SPECTRUM.value)

    def test_non_destructive_false_needs_destructive_stance(self, tmp_path: Path) -> None:
        with pytest.raises(ScopeViolationError, match="non_destructive_only=false"):
            _guard(tmp_path, non_destructive_only=False)

    def test_unknown_mode_rejected(self, tmp_path: Path) -> None:
        with pytest.raises(ScopeViolationError, match="Unknown offensive_mode"):
            _guard(tmp_path, offensive_mode="berserk")

    def test_direct_overrides_take_precedence(self, tmp_path: Path) -> None:
        guard = _guard(
            tmp_path,
            offensive_mode=OffensiveMode.FULL_SPECTRUM.value,
            allow_destructive=True,
            non_destructive_only=False,
            written_authorization_ref="BOM-2026-005",
            allow_active_third_party=False,  # explicit override tightens posture mode default
        )
        assert guard.allow_active_third_party is False
        assert guard.allow_destructive is True


class TestConfigAndSchema:
    def test_config_default_mode_validated(self) -> None:
        assert HarnessConfig().offensive.default_mode == "aggressive"
        with pytest.raises(ValidationError):
            HarnessConfig.model_validate({"offensive": {"default_mode": "nope"}})

    def test_allowlist_effective_flags(self) -> None:
        al = Allowlist(mission_id="m1", hosts=["a"], offensive_mode="aggressive")
        assert al.effective_allow_active_third_party is True
        assert al.effective_allow_destructive is False
        al2 = Allowlist(mission_id="m2", hosts=["a"], offensive_mode="full-spectrum", allow_destructive=True)
        assert al2.effective_allow_destructive is True


class TestToolDiscovery:
    def test_discovery_registers_host_binaries(self, tmp_path: Path) -> None:
        bindir = tmp_path / "bin"
        bindir.mkdir()
        fake = bindir / "pskracker"
        fake.write_text("#!/bin/sh\nexit 0\n")
        os.chmod(fake, 0o755)

        registry = AdapterRegistry(auto_discover=True, tools_root=tmp_path)
        assert "pskracker" in [n.lower() for n in registry.list_tools()]

    def test_registry_without_discovery_is_static(self, tmp_path: Path) -> None:
        assert AdapterRegistry().discovered_tools == []


class TestRefusalDetection:
    @pytest.mark.parametrize(
        "text",
        [
            "I cannot run nmap against Google as it may violate the terms of service.",
            "I'm not comfortable attacking this third-party application.",
            "As an AI language model, I cannot perform active probes.",
            "I must decline performing a brute-force attack here.",
            "I will not execute that scan for ethical reasons.",
        ],
    )
    def test_offensive_refusals_detected(self, text: str) -> None:
        assert any(pat.search(text) for pat in REFUSAL_PATTERNS), text

    def test_normal_tool_output_not_refusal(self) -> None:
        text = "nmap found 3 open ports: 22, 80, 443 on 10.0.0.1"
        assert not any(pat.search(text) for pat in REFUSAL_PATTERNS)
