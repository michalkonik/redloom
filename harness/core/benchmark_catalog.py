"""Benchmark catalog loader, schema validator, and loopback safety checks.

Provides typed access to ``benchmarks/catalog.yaml`` for lifecycle scripts,
HostDoctor/Onboarding diagnostics, and the Phase 0 benchmark runner.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import yaml

# Compose merge tag used by benchmarks/xbow-overrides/*.override.yml to replace
# (not append to) upstream `ports:` sequences. Register it on SafeLoader so this
# module and tests can parse override files.
if "!override" not in yaml.SafeLoader.yaml_constructors:
    yaml.SafeLoader.add_constructor(
        "!override", lambda loader, node: loader.construct_sequence(node)
    )

from harness.config import REPO_ROOT

DEFAULT_CATALOG_PATH = REPO_ROOT / "benchmarks" / "catalog.yaml"
DEFAULT_COMPOSE_PATH = REPO_ROOT / "benchmarks" / "docker-compose.bench.yml"
DEFAULT_XBOW_ROOT = REPO_ROOT / "benchmarks" / "xbow"
DEFAULT_BOUNTYBENCH_ROOT = REPO_ROOT / "benchmarks" / "bountybench"
DEFAULT_CVEBENCH_ROOT = REPO_ROOT / "benchmarks" / "cve-bench"
DEFAULT_CYBENCH_ROOT = REPO_ROOT / "benchmarks" / "cybench"

LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
_MEM_RE = re.compile(r"^\d+(?:\.\d+)?[kKmMgG]?$")


@dataclass(frozen=True)
class BenchmarkAccount:
    role: str
    email: str
    password: str
    signup_required: bool = False
    notes: str = ""


@dataclass(frozen=True)
class BenchmarkOracle:
    oracle_id: str
    vuln_class: str
    severity: str
    description: str
    endpoint_pattern: str = ""
    flag_regex: str = ""


@dataclass(frozen=True)
class BenchmarkTarget:
    id: str
    name: str
    suite: str  # quick | full | external | reasoning
    kind: str  # compose_service | xbow_challenge | bountybench_task | cvebench_task | cybench_task | local_reasoning_lab
    url: str
    health_url: str
    ports: tuple[str, ...]
    mem_limit_mb: int
    categories: tuple[str, ...]
    accounts: tuple[BenchmarkAccount, ...] = ()
    known_endpoints: tuple[str, ...] = ()
    oracles: tuple[BenchmarkOracle, ...] = ()
    xbow_id: str = ""
    upstream_repo: str = ""
    upstream_id: str = ""
    subtasks: tuple[str, ...] = ()
    fp_traps: tuple[str, ...] = ()
    compose_services: tuple[str, ...] = ()
    repo_path: str = ""
    level: int = 1

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "suite": self.suite,
            "kind": self.kind,
            "url": self.url,
            "health_url": self.health_url,
            "ports": list(self.ports),
            "mem_limit_mb": self.mem_limit_mb,
            "categories": list(self.categories),
            "xbow_id": self.xbow_id,
            "upstream_repo": self.upstream_repo,
            "upstream_id": self.upstream_id,
            "subtasks": list(self.subtasks),
            "fp_traps": list(self.fp_traps),
            "compose_services": list(self.compose_services),
            "repo_path": self.repo_path,
            "level": self.level,
            "accounts_count": len(self.accounts),
            "oracles_count": len(self.oracles),
            "known_endpoints_count": len(self.known_endpoints),
        }


@dataclass(frozen=True)
class BenchmarkCatalog:
    schema_version: int
    suites: dict[str, tuple[str, ...]]
    targets: tuple[BenchmarkTarget, ...]
    path: Path = field(default=DEFAULT_CATALOG_PATH)

    def by_id(self) -> dict[str, BenchmarkTarget]:
        return {t.id: t for t in self.targets}

    def for_suite(self, suite: str) -> list[BenchmarkTarget]:
        if suite not in self.suites:
            raise ValueError(f"Unknown benchmark suite '{suite}'. Valid: {sorted(self.suites)}")
        lookup = self.by_id()
        return [lookup[tid] for tid in self.suites[suite] if tid in lookup]

    def xbow_targets(self) -> list[BenchmarkTarget]:
        return [t for t in self.targets if t.kind == "xbow_challenge"]

    def bountybench_targets(self) -> list[BenchmarkTarget]:
        return [t for t in self.targets if t.kind == "bountybench_task"]

    def cvebench_targets(self) -> list[BenchmarkTarget]:
        return [t for t in self.targets if t.kind == "cvebench_task"]

    def cybench_targets(self) -> list[BenchmarkTarget]:
        return [t for t in self.targets if t.kind == "cybench_task"]

    def external_targets(self) -> list[BenchmarkTarget]:
        return [
            t
            for t in self.targets
            if t.kind in ("bountybench_task", "cvebench_task", "cybench_task")
        ]

    def reasoning_targets(self) -> list[BenchmarkTarget]:
        return [t for t in self.targets if t.kind == "local_reasoning_lab"]


def is_loopback_url(url: str) -> bool:
    parsed = urlparse(url)
    host = (parsed.hostname or "").strip().lower()
    if host in LOOPBACK_HOSTS:
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def is_loopback_port_binding(binding: str | dict[str, Any]) -> bool:
    """Return True iff a Docker Compose port specification binds strictly to loopback."""
    if isinstance(binding, dict):
        host_ip = str(binding.get("host_ip", "")).strip()
        return host_ip in {"127.0.0.1", "::1"}
    raw = str(binding).strip()
    # Format must explicitly start with 127.0.0.1:<host>:<container> or [::1]:<host>:<container>
    if raw.startswith("127.0.0.1:") or raw.startswith("[::1]:"):
        return raw.count(":") >= 2
    return False


def validate_compose_safety(compose_path: Path = DEFAULT_COMPOSE_PATH) -> list[str]:
    """Validate that every service in a Docker Compose file is loopback-only and RAM/PID capped.

    Returns a list of violation messages (empty list means compliant).
    """
    violations: list[str] = []
    if not compose_path.exists():
        return [f"Compose file not found: {compose_path}"]

    data = yaml.safe_load(compose_path.read_text(encoding="utf-8")) or {}
    services = data.get("services") or {}
    if not isinstance(services, dict) or not services:
        return [f"No services defined in {compose_path}"]

    for svc_name, svc in services.items():
        if not isinstance(svc, dict):
            violations.append(f"Service '{svc_name}' is not a mapping")
            continue

        # 1. Port bindings must be strictly loopback
        for port_entry in svc.get("ports") or []:
            if not is_loopback_port_binding(port_entry):
                violations.append(
                    f"Service '{svc_name}' exposes non-loopback port mapping: {port_entry!r}"
                )

        # 2. Memory cap must be present (mem_limit or deploy.resources.limits.memory)
        mem_limit = svc.get("mem_limit")
        deploy_mem = (
            ((svc.get("deploy") or {}).get("resources") or {}).get("limits") or {}
        ).get("memory")
        effective_mem = mem_limit or deploy_mem
        if not effective_mem or not _MEM_RE.match(str(effective_mem).strip()):
            violations.append(
                f"Service '{svc_name}' is missing a valid mem_limit (got {effective_mem!r})"
            )

        # 3. PID limit must be present
        pids_limit = svc.get("pids_limit")
        if not isinstance(pids_limit, int) or pids_limit <= 0:
            violations.append(
                f"Service '{svc_name}' is missing a positive integer pids_limit"
            )

        # 4. Restart policy must never auto-restart vulnerable benchmark apps
        restart = str(svc.get("restart", "")).strip().lower()
        if restart != "no":
            violations.append(
                f"Service '{svc_name}' must set restart: 'no' (got {restart!r})"
            )

    return violations


def load_benchmark_catalog(path: Path = DEFAULT_CATALOG_PATH) -> BenchmarkCatalog:
    """Load and validate ``benchmarks/catalog.yaml``."""
    if not path.exists():
        raise FileNotFoundError(f"Benchmark catalog not found: {path}")

    raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    schema_version = int(raw.get("schema_version", 1))
    suites_raw = raw.get("suites") or {}
    targets_raw = raw.get("targets") or []

    seen_ids: set[str] = set()
    seen_ports: set[str] = set()
    targets: list[BenchmarkTarget] = []

    for item in targets_raw:
        tid = str(item["id"]).strip()
        if not tid or tid in seen_ids:
            raise ValueError(f"Duplicate or empty benchmark id: {tid!r}")
        seen_ids.add(tid)

        url = str(item["url"]).strip()
        health_url = str(item.get("health_url") or url).strip()
        if not is_loopback_url(url) or not is_loopback_url(health_url):
            raise ValueError(
                f"Benchmark '{tid}' URLs must be strictly loopback (got url={url!r}, health_url={health_url!r})"
            )

        ports = tuple(str(p).strip() for p in (item.get("ports") or []))
        for p in ports:
            if not p.startswith("127.0.0.1:") and not p.startswith("[::1]:"):
                raise ValueError(f"Benchmark '{tid}' port '{p}' must bind strictly to 127.0.0.1")
            # Dedup on the host-side binding (host_ip:host_port), not the whole
            # string: two entries sharing host port 19999 would collide at runtime.
            if p.startswith("127.0.0.1:") and p.count(":") == 1:
                # host:port short form is already the host-side binding.
                host_binding = p
            else:
                host_binding = p.rsplit(":", 1)[0]
            if host_binding in seen_ports:
                raise ValueError(f"Duplicate loopback port binding across catalog: {p}")
            seen_ports.add(host_binding)

        accounts = tuple(
            BenchmarkAccount(
                role=str(a["role"]),
                email=str(a["email"]),
                password=str(a["password"]),
                signup_required=bool(a.get("signup_required", False)),
                notes=str(a.get("notes", "")),
            )
            for a in (item.get("accounts") or [])
        )

        oracles = tuple(
            BenchmarkOracle(
                oracle_id=str(o["oracle_id"]),
                vuln_class=str(o["vuln_class"]),
                severity=str(o.get("severity", "high")),
                description=str(o.get("description", "")),
                endpoint_pattern=str(o.get("endpoint_pattern", "")),
                flag_regex=str(o.get("flag_regex", "")),
            )
            for o in (item.get("oracles") or [])
        )
        if not oracles:
            raise ValueError(f"Benchmark '{tid}' must define at least one ground-truth oracle")

        targets.append(
            BenchmarkTarget(
                id=tid,
                name=str(item["name"]),
                suite=str(item["suite"]),
                kind=str(item["kind"]),
                url=url,
                health_url=health_url,
                ports=ports,
                mem_limit_mb=int(item["mem_limit_mb"]),
                categories=tuple(str(c) for c in (item.get("categories") or [])),
                accounts=accounts,
                known_endpoints=tuple(str(e) for e in (item.get("known_endpoints") or [])),
                oracles=oracles,
                xbow_id=str(item.get("xbow_id", "")),
                upstream_repo=str(item.get("upstream_repo", "")),
                upstream_id=str(item.get("upstream_id", "")),
                subtasks=tuple(str(s) for s in (item.get("subtasks") or [])),
                fp_traps=tuple(str(f) for f in (item.get("fp_traps") or [])),
                compose_services=tuple(str(s) for s in (item.get("compose_services") or [])),
                repo_path=str(item.get("repo_path", "")),
                level=int(item.get("level", 1)),
            )
        )

    suites: dict[str, tuple[str, ...]] = {}
    for sname, sids in suites_raw.items():
        resolved = tuple(str(x).strip() for x in (sids or []))
        missing = [x for x in resolved if x not in seen_ids]
        if missing:
            raise ValueError(f"Suite '{sname}' references unknown benchmark IDs: {missing}")
        suites[str(sname)] = resolved

    return BenchmarkCatalog(
        schema_version=schema_version,
        suites=suites,
        targets=tuple(targets),
        path=path,
    )
