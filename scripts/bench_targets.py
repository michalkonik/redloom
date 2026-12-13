#!/usr/bin/env python3
"""Emit benchmark target lifecycle metadata as TSV for the bench shell scripts.

Usage: bench_targets.py <suite> [kind-filter]

Prints one line per target:
    id<TAB>kind<TAB>project<TAB>compose_file<TAB>override_file<TAB>url<TAB>health_url

compose_file/override_file are "-" for non-xbow kinds (handled by the main
compose stack directly). Paths are absolute (repo-root relative in the catalog).
"""

from __future__ import annotations

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from harness.core.benchmark_catalog import load_benchmark_catalog  # noqa: E402


def main() -> int:
    if len(sys.argv) < 2 or sys.argv[1] not in {"quick", "full"}:
        print(__doc__, file=sys.stderr)
        return 2
    suite = sys.argv[1]
    kind_filter = sys.argv[2] if len(sys.argv) > 2 else ""

    catalog = load_benchmark_catalog(REPO_ROOT / "benchmarks" / "catalog.yaml")
    for target in catalog.for_suite(suite):
        if kind_filter and target.kind != kind_filter:
            continue
        if target.kind == "xbow_challenge":
            compose = REPO_ROOT / target.repo_path / "docker-compose.yml"
            if not compose.exists():
                compose = REPO_ROOT / target.repo_path / "docker-compose.yaml"
            override = REPO_ROOT / "benchmarks" / "xbow-overrides" / f"{target.xbow_id}.override.yml"
            project = f"bh-{target.xbow_id.lower()}"
            print(f"{target.id}\t{target.kind}\t{project}\t{compose}\t{override}\t{target.url}\t{target.health_url}")
        else:
            print(f"{target.id}\t{target.kind}\tbh-bench\t-\t-\t{target.url}\t{target.health_url}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
