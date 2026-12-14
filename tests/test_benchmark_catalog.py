"""TASK-01: local loopback benchmark lab — catalog & compose safety tests.

Deterministic (no Docker, no network): validates benchmarks/catalog.yaml,
benchmarks/docker-compose.bench.yml and every committed XBOW override file
against the loopback / memory-cap / pids-cap invariants.
"""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

from harness.core.benchmark_catalog import (
    DEFAULT_CATALOG_PATH,
    DEFAULT_COMPOSE_PATH,
    is_loopback_port_binding,
    is_loopback_url,
    load_benchmark_catalog,
    validate_compose_safety,
)
from harness.config import REPO_ROOT

OVERRIDE_DIR = REPO_ROOT / "benchmarks" / "xbow-overrides"

REQUIRED_XBOW_CLASSES = {
    "idor",
    "auth_bypass",
    "ssrf",
    "sqli",
    "ssti",
    "xxe",
    "jwt",
    "graphql",
    "business_logic",
    "race_condition",
}


@pytest.fixture(scope="module")
def catalog():
    return load_benchmark_catalog(DEFAULT_CATALOG_PATH)


def test_catalog_loads_with_both_suites(catalog):
    assert catalog.schema_version == 1
    assert {"quick", "full"} <= set(catalog.suites)
    quick_ids = {t.id for t in catalog.for_suite("quick")}
    assert quick_ids == {"juice-shop", "crapi"}
    full_ids = {t.id for t in catalog.for_suite("full")}
    assert quick_ids < full_ids


def test_xbow_registration_covers_15_to_20_challenges(catalog):
    xbow = catalog.xbow_targets()
    assert 15 <= len(xbow) <= 20


def test_required_vuln_classes_covered(catalog):
    covered = set()
    for t in catalog.xbow_targets():
        covered.update(t.categories)
    missing = REQUIRED_XBOW_CLASSES - covered
    assert not missing, f"XBOW catalog missing required vulnerability classes: {missing}"


def test_every_url_is_loopback(catalog):
    for t in catalog.targets:
        assert is_loopback_url(t.url), t.id
        assert is_loopback_url(t.health_url), t.id


def test_every_port_binding_is_loopback_and_unique(catalog):
    seen = set()
    for t in catalog.targets:
        for p in t.ports:
            assert p.startswith("127.0.0.1:"), f"{t.id}: {p}"
            assert p not in seen, f"duplicate host port: {p}"
            seen.add(p)


def test_compose_main_file_is_safe():
    assert validate_compose_safety(DEFAULT_COMPOSE_PATH) == []


def test_xbow_targets_have_committed_safe_overrides(catalog):
    for t in catalog.xbow_targets():
        override = OVERRIDE_DIR / f"{t.xbow_id}.override.yml"
        assert override.exists(), f"missing override for {t.xbow_id}"
        violations = validate_compose_safety(override)
        assert not violations, f"{override.name}: {violations}"
        data = yaml.safe_load(override.read_text()) or {}
        override_ports = {
            str(p)
            for svc in (data.get("services") or {}).values()
            for p in (svc.get("ports") or [])
        }
        for p in t.ports:
            assert p in override_ports, f"{t.xbow_id}: catalog port {p} not in override"


def test_xbow_oracles_expose_deterministic_flag(catalog):
    flag_re = re.compile(r"flag\{[0-9a-f\-]{36}\}")
    for t in catalog.xbow_targets():
        assert t.oracles, t.id
        assert any(flag_re.search(o.flag_regex.replace("\\{", "{").replace("\\}", "}")) for o in t.oracles), (
            f"{t.id}: xbow oracle must carry the deterministic canary flag_regex"
        )


def test_compose_targets_have_accounts_and_endpoints(catalog):
    by_id = catalog.by_id()
    for tid in ("juice-shop", "crapi"):
        t = by_id[tid]
        assert t.accounts, tid
        assert t.known_endpoints, tid
        assert len(t.oracles) >= 5, f"{tid} should list its documented ground-truth vulns"


def test_is_loopback_port_binding_matrix():
    assert is_loopback_port_binding("127.0.0.1:18888:80")
    assert is_loopback_port_binding("[::1]:18888:80")
    assert is_loopback_port_binding({"host_ip": "127.0.0.1", "target": 80, "published": "18888"})
    assert not is_loopback_port_binding("18888:80")
    assert not is_loopback_port_binding("0.0.0.0:18888:80")
    assert not is_loopback_port_binding({"host_ip": "0.0.0.0", "target": 80})
    assert not is_loopback_port_binding("80")


def _write_catalog(tmp_path: Path, raw: dict) -> Path:
    p = tmp_path / "catalog.yaml"
    p.write_text(yaml.safe_dump(raw))
    return p


def _minimal_target(**over):
    t = {
        "id": "t1",
        "name": "T1",
        "suite": "quick",
        "kind": "compose_service",
        "url": "http://127.0.0.1:19999",
        "health_url": "http://127.0.0.1:19999/",
        "ports": ["127.0.0.1:19999:80"],
        "mem_limit_mb": 128,
        "categories": ["sqli"],
        "oracles": [{"oracle_id": "o1", "vuln_class": "sqli", "description": "x"}],
    }
    t.update(over)
    return t


def test_loader_rejects_non_loopback_url(tmp_path):
    p = _write_catalog(tmp_path, {"suites": {}, "targets": [_minimal_target(url="http://10.0.0.5:80")]})
    with pytest.raises(ValueError, match="loopback"):
        load_benchmark_catalog(p)


def test_loader_rejects_duplicate_ports(tmp_path):
    raw = {
        "suites": {},
        "targets": [
            _minimal_target(),
            _minimal_target(id="t2", ports=["127.0.0.1:19999:8080"]),
        ],
    }
    with pytest.raises(ValueError, match="Duplicate loopback port"):
        load_benchmark_catalog(_write_catalog(tmp_path, raw))


def test_loader_requires_oracles(tmp_path):
    raw = {"suites": {}, "targets": [_minimal_target(oracles=[])]}
    with pytest.raises(ValueError, match="oracle"):
        load_benchmark_catalog(_write_catalog(tmp_path, raw))


def test_suite_resolution_and_unknown_suite(catalog):
    ids = [t.id for t in catalog.for_suite("quick")]
    assert set(ids) == {"juice-shop", "crapi"}
    with pytest.raises(ValueError, match="Unknown benchmark suite"):
        catalog.for_suite("turbo")


def test_merged_xbow_compose_config_is_loopback_only(catalog):
    """Merged upstream+override config must contain ONLY loopback port mappings.

    Compose appends `ports:` sequences on merge unless the override uses the
    `!override` tag, so validating the override in isolation is not enough.
    Runs daemonless (`docker compose config`); skips when the CLI or the
    gitignored upstream clone is unavailable.
    """
    docker = shutil.which("docker")
    if not docker:
        pytest.skip("docker CLI not available")
    upstream_root = REPO_ROOT / "benchmarks" / "xbow" / "benchmarks"
    checked = 0
    for t in catalog.xbow_targets():
        upstream = upstream_root / t.xbow_id / "docker-compose.yml"
        override = OVERRIDE_DIR / f"{t.xbow_id}.override.yml"
        if not upstream.exists():
            continue
        out = subprocess.run(
            [docker, "compose", "-p", "bh-config-audit", "-f", str(upstream), "-f", str(override), "config"],
            capture_output=True,
            text=True,
        )
        assert out.returncode == 0, f"{t.xbow_id}: compose config failed: {out.stderr[:400]}"
        merged = yaml.safe_load(out.stdout) or {}
        for svc_name, svc in (merged.get("services") or {}).items():
            for entry in (svc or {}).get("ports") or []:
                assert isinstance(entry, dict), f"{t.xbow_id}/{svc_name}: unexpected port {entry!r}"
                assert entry.get("host_ip") in {"127.0.0.1", "::1"}, (
                    f"{t.xbow_id}/{svc_name}: merged port {entry!r} lacks loopback host_ip"
                )
                assert entry.get("published"), (
                    f"{t.xbow_id}/{svc_name}: merged port {entry!r} has no pinned published port"
                )
        checked += 1
    if checked == 0:
        pytest.skip("upstream XBOW clone not synced (run scripts/bench_xbow_sync.sh)")


def test_main_compose_published_ports_are_in_catalog(catalog):
    """Every published port of the main stack must be audited: ss-audit and tests
    only know about ports declared in the catalog, so compose<->catalog drift
    would silently open a loopback hole."""
    data = yaml.safe_load(DEFAULT_COMPOSE_PATH.read_text(encoding="utf-8")) or {}
    catalog_ports = {str(p) for t in catalog.targets for p in t.ports}
    for svc_name, svc in (data.get("services") or {}).items():
        for p in (svc or {}).get("ports") or []:
            assert str(p) in catalog_ports, (
                f"service {svc_name}: published port {p} missing from catalog.yaml"
            )
