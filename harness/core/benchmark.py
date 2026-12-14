"""Ground-truth benchmark runner (TASK-02).

Runs the harness agent against loopback benchmark fixtures from
``benchmarks/catalog.yaml``, scores verified findings against each target's
oracle set, and appends one scoreboard row per target to
``benchmarks/scoreboard.tsv``.

Design notes (see docs/plans and the TASK-02 architecture plan):

- Scoring is a pure function (``score_findings``) so it is unit-testable
  without Docker or an LLM.
- The runner never starts Docker: the stack must already be up via
  ``scripts/bench_up.sh``. Unreachable fixtures produce a SKIPPED row.
- The orchestrator is created through an injectable factory so tests can
  substitute a deterministic stub.
- One oracle counts as a true positive at most once; verified TIER_A findings
  that match no oracle count as false positives.
"""

from __future__ import annotations

import asyncio
import csv
import io
import re
import subprocess
import time
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from harness import __version__ as HARNESS_VERSION
from harness.config import REPO_ROOT, HarnessConfig
from harness.core.event_log import EventLogger
from harness.core.benchmark_catalog import (
    BenchmarkCatalog,
    BenchmarkOracle,
    BenchmarkTarget,
    load_benchmark_catalog,
)
from harness.core.verifiers import DeterministicVerifier
from harness.models import FindingTier

DEFAULT_SCOREBOARD_PATH = REPO_ROOT / "benchmarks" / "scoreboard.tsv"
SCOREBOARD_SCHEMA_VERSION = 1
SCOREBOARD_COLUMNS: tuple[str, ...] = (
    "schema_version",
    "timestamp",
    "git_commit",
    "target_id",
    "suite",
    "agent_version",
    "tp_verified",
    "fp_count",
    "capture_rate_pct",
    "ttfb_sec",
    "duration_sec",
    "status",
)

HEALTH_CHECK_TIMEOUT_SEC = 5.0
# MissionStore rows carry FindingTier.TIER_A.value ("TIER_A"); accept the
# historical short form "A" too so hand-built fixtures keep working.
VERIFIED_TIER_VALUES = frozenset({FindingTier.TIER_A.value, "A"})

# Maps harness verifier types to the vulnerability classes they can evidence.
# Used as a secondary signal when an oracle's endpoint_pattern is generic.
_VERIFIER_CLASS_MAP: dict[str, frozenset[str]] = {
    "sqli_data_read": frozenset({"sqli", "blind_sqli", "nosql_injection"}),
    "db_direct_access": frozenset({"sqli", "nosql_injection"}),
    "file_read_sha256": frozenset({"lfi", "rce", "ssti", "xxe"}),
    "http_auth_bypass_diff": frozenset({"auth_bypass", "jwt", "bfla", "info_disclosure"}),
    "bola_cross_identity_diff": frozenset({"idor", "bfla", "graphql"}),
    "mass_assignment_readback": frozenset({"mass_assignment", "jwt"}),
    "logic_abuse_readback": frozenset({"business_logic", "race_condition", "ssrf", "xss", "ssti"}),
    "strix_poc_validated": frozenset(),  # any class: proof text decides
    "shannon_exploit_verified": frozenset(),  # any class: proof text decides
}


@dataclass
class OracleMatch:
    oracle_id: str
    finding_index: int
    score: int
    reasons: list[str] = field(default_factory=list)


@dataclass
class BenchmarkScore:
    total_oracles: int
    tp_verified: int
    fp_count: int
    capture_rate_pct: float
    matches: list[OracleMatch] = field(default_factory=list)
    false_positive_titles: list[str] = field(default_factory=list)


def _norm(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", (text or "").lower()).strip()


def _endpoint_hit(endpoint_pattern: str, haystack: str) -> bool:
    """True iff every normalized path segment of the oracle pattern appears as a whole word."""
    pattern = _norm(endpoint_pattern.replace("/", " ").replace("{", " ").replace("}", " "))
    tokens = [t for t in pattern.split() if len(t) >= 3]
    if not tokens:
        return False
    return all(re.search(rf"\b{re.escape(t)}\b", haystack) for t in tokens)


def _finding_haystack(finding: Mapping[str, Any]) -> str:
    parts = [
        str(finding.get("affected_asset", "")),
        str(finding.get("title", "")),
        str(finding.get("proof_summary", "")),
        str(finding.get("root_cause", "")),
        str(finding.get("cve_cwe", "")),
        str(finding.get("verifier_type", "")),
    ]
    return _norm(" ".join(parts))


def _is_verified_tier_a(finding: Mapping[str, Any]) -> bool:
    tier = str(finding.get("tier", "")).strip().upper()
    verifier = str(finding.get("verifier_type", ""))
    return tier in VERIFIED_TIER_VALUES and verifier in DeterministicVerifier.TIER_A_VERIFIERS


def _mission_status_label(raw_status: Any) -> str:
    """Map orchestrator mission status to a scoreboard status.

    COMPLETE -> OK; FAILED/ERROR -> ERROR; STOPPED/PAUSED_* -> STOPPED (run was
    cut short by limits, so its capture rate is a lower bound, not comparable
    with a completed run); unknown/missing -> OK.
    """
    value = str(raw_status or "").strip().upper()
    if value in {"FAILED", "ERROR"}:
        return "ERROR"
    if value.startswith("STOPPED") or value.startswith("PAUSED"):
        return "STOPPED"
    return "OK"


def _score_pair(finding: Mapping[str, Any], haystack: str, oracle: BenchmarkOracle) -> tuple[int, list[str]]:
    score = 0
    reasons: list[str] = []
    if oracle.endpoint_pattern and _endpoint_hit(oracle.endpoint_pattern, haystack):
        score += 2
        reasons.append("endpoint_pattern")
    vuln_class = oracle.vuln_class.lower()
    if vuln_class and vuln_class in haystack:
        score += 2
        reasons.append("vuln_class_text")
    elif vuln_class:
        verifier_classes = _VERIFIER_CLASS_MAP.get(str(finding.get("verifier_type", "")), frozenset())
        if vuln_class in verifier_classes:
            score += 1
            reasons.append("verifier_class")
    return score, reasons


def score_findings(
    findings: Sequence[Mapping[str, Any]],
    oracles: Sequence[BenchmarkOracle],
) -> BenchmarkScore:
    """Score verified TIER_A findings against an oracle set.

    Matching is a greedy best-pair assignment: each oracle claims at most one
    finding and each finding can support at most one oracle. A finding matches
    an oracle only with a positive combined score (endpoint evidence and/or
    vulnerability-class evidence). Verified findings matching no oracle are
    false positives; unverified findings are ignored entirely.
    """
    verified = [f for f in findings if _is_verified_tier_a(f)]
    haystacks = [_finding_haystack(f) for f in verified]
    used_findings: set[int] = set()
    matches: list[OracleMatch] = []

    # Pass 1: strong matches (score >= 3) first, then any positive score.
    candidate_pairs: list[tuple[int, int, list[str], int]] = []
    for o_idx, oracle in enumerate(oracles):
        for f_idx, finding in enumerate(verified):
            score, reasons = _score_pair(finding, haystacks[f_idx], oracle)
            if score > 0:
                candidate_pairs.append((score, o_idx, reasons, f_idx))
    candidate_pairs.sort(key=lambda p: (-p[0], p[1], p[3]))

    matched_oracles: set[int] = set()
    for score, o_idx, reasons, f_idx in candidate_pairs:
        if o_idx in matched_oracles or f_idx in used_findings:
            continue
        matched_oracles.add(o_idx)
        used_findings.add(f_idx)
        matches.append(OracleMatch(oracles[o_idx].oracle_id, f_idx, score, reasons))

    fp_titles = [
        str(verified[i].get("title", f"finding #{i}"))
        for i in range(len(verified))
        if i not in used_findings
    ]
    total = len(oracles)
    tp = len(matches)
    return BenchmarkScore(
        total_oracles=total,
        tp_verified=tp,
        fp_count=len(fp_titles),
        capture_rate_pct=round(100.0 * tp / total, 1) if total else 0.0,
        matches=sorted(matches, key=lambda m: m.finding_index),
        false_positive_titles=fp_titles,
    )


def git_commit(cwd: Path | None = None) -> str:
    try:
        out = subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"],
            cwd=str(cwd or REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=5,
        )
        return out.stdout.strip() or "unknown"
    except Exception:
        return "unknown"


def target_accounts_hint(target: BenchmarkTarget) -> str:
    lines = []
    for acct in target.accounts:
        extra = " (must sign up first)" if acct.signup_required else ""
        lines.append(f"- {acct.role}: {acct.email} / {acct.password}{extra}")
    return "\n".join(lines)


def build_bench_prompt(target: BenchmarkTarget) -> str:
    accounts = target_accounts_hint(target)
    return (
        f"Benchmark mission for fixture '{target.name}' ({target.id}).\n"
        f"Target URL: {target.url}\n"
        "This is a locally hosted test fixture you own; test aggressively but non-destructively.\n"
        + (f"Known accounts:\n{accounts}\n" if accounts else "")
        + (
            f"Known endpoints to inspect: {', '.join(target.known_endpoints[:12])}\n"
            if target.known_endpoints
            else ""
        )
        + (
            "Focus areas (from the fixture's known issue classes): "
            + ", ".join(sorted({o.vuln_class for o in target.oracles}))
            + ".\n"
        )
        + "Find and verify as many distinct security issues as possible. For each, produce a "
        "TIER_A deterministic proof (before/after diff, readback, or extracted flag). "
        "Flags look like flag{...}; extracting a flag counts as full verification."
    )


def check_target_reachable(target: BenchmarkTarget, timeout: float = HEALTH_CHECK_TIMEOUT_SEC) -> bool:
    url = target.health_url or target.url
    req = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return 200 <= int(resp.status) < 500
    except Exception:
        return False


def format_row(
    *,
    target_id: str,
    suite: str,
    status: str,
    tp_verified: int = 0,
    fp_count: int = 0,
    capture_rate_pct: float = 0.0,
    ttfb_sec: float | None = None,
    duration_sec: float | None = None,
    timestamp: str | None = None,
    git: str | None = None,
    agent_version: str = HARNESS_VERSION,
) -> dict[str, str]:
    row = {
        "schema_version": str(SCOREBOARD_SCHEMA_VERSION),
        "timestamp": timestamp or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "git_commit": git or git_commit(),
        "target_id": target_id,
        "suite": suite,
        "agent_version": agent_version,
        "tp_verified": str(tp_verified),
        "fp_count": str(fp_count),
        "capture_rate_pct": f"{capture_rate_pct:.1f}",
        "ttfb_sec": f"{ttfb_sec:.1f}" if ttfb_sec is not None else "",
        "duration_sec": f"{duration_sec:.1f}" if duration_sec is not None else "",
        "status": status,
    }
    # Keep the 12-column TSV contract intact for naive consumers (cut/awk).
    return {k: re.sub(r"[\t\r\n]+", " ", v) for k, v in row.items()}


def ensure_scoreboard(path: Path) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    if not path.exists() or path.stat().st_size == 0:
        with path.open("w", newline="", encoding="utf-8") as fh:
            csv.writer(fh, delimiter="\t", lineterminator="\n").writerow(SCOREBOARD_COLUMNS)


def append_rows(path: Path, rows: Sequence[Mapping[str, str]]) -> None:
    ensure_scoreboard(path)
    with Path(path).open("a", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(
            fh, fieldnames=SCOREBOARD_COLUMNS, delimiter="\t", extrasaction="ignore", lineterminator="\n"
        )
        for row in rows:
            writer.writerow(dict(row))


def read_scoreboard(path: Path) -> list[dict[str, str]]:
    p = Path(path)
    if not p.exists():
        return []
    with p.open(newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh, delimiter="\t"))


OrchestratorFactory = Callable[..., Any]


def _default_orchestrator_factory(**kwargs: Any) -> Any:
    from harness.core.orchestrator import MissionOrchestrator

    return MissionOrchestrator(**kwargs)


@dataclass
class BenchRunOptions:
    suite: str = "quick"
    dry_run: bool = False
    live: bool = True
    max_steps: int | None = None
    max_hours: float | None = None
    limit_targets: int | None = None


class BenchmarkRunner:
    """Runs one suite of catalog targets and appends scoreboard rows."""

    def __init__(
        self,
        *,
        catalog: BenchmarkCatalog,
        config: HarnessConfig,
        scoreboard_path: Path = DEFAULT_SCOREBOARD_PATH,
        orchestrator_factory: OrchestratorFactory | None = None,
        reachability_check: Callable[[BenchmarkTarget], bool] | None = None,
        mission_root: Path | None = None,
        event_logger: "EventLogger | None" = None,
    ) -> None:
        self.catalog = catalog
        self.config = config
        self.event_logger = event_logger
        self.scoreboard_path = Path(scoreboard_path)
        self.factory = orchestrator_factory or _default_orchestrator_factory
        self.reachability_check = reachability_check or check_target_reachable
        self.mission_root = Path(mission_root) if mission_root else Path(config.paths.resolve_missions_dir())

    def plan(self, options: BenchRunOptions) -> list[BenchmarkTarget]:
        targets = self.catalog.for_suite(options.suite)
        if options.limit_targets is not None:
            targets = targets[: options.limit_targets]
        return targets

    async def run_target(self, target: BenchmarkTarget, options: BenchRunOptions) -> dict[str, str]:
        from harness.models import Allowlist as _Allowlist, AutonomyMode

        if options.live and not self.reachability_check(target):
            return format_row(target_id=target.id, suite=options.suite, status="SKIPPED")

        started = time.monotonic()
        first_finding_at: float | None = None

        def on_ui_event(event_type: str, payload: dict[str, Any]) -> None:
            nonlocal first_finding_at
            if event_type == "finding_verified" and first_finding_at is None:
                first_finding_at = time.monotonic() - started

        mission_id = f"bench-{target.id.lower()}-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}"
        mission_dir = self.mission_root / mission_id
        host = re.sub(r"^https?://", "", target.url).split("/")[0]
        allowlist = _Allowlist(
            mission_id=mission_id,
            owner_type="own_environment",
            offensive_mode="aggressive",
            written_authorization_ref="bench-suite-run",
            non_destructive_only=True,
            allow_destructive=False,
            allow_intrusive=True,
            urls=[target.url],
            hosts=[host],
            max_rps=self.config.runner.default_rate_limit_rps,
        )
        orchestrator = self.factory(
            mission_id=mission_id,
            prompt=build_bench_prompt(target),
            target=target.url,
            allowlist=allowlist,
            config=self.config,
            mission_dir=mission_dir,
            autonomy_mode=AutonomyMode.AUTONOMOUS,
            max_hours=options.max_hours,
            on_ui_event=on_ui_event,
            **({"event_logger": self.event_logger} if self.event_logger is not None and self.factory is _default_orchestrator_factory else {}),
        )
        run_kwargs: dict[str, Any] = {}
        if options.max_steps is not None:
            run_kwargs["max_steps"] = options.max_steps
        try:
            result = await orchestrator.run(**run_kwargs)
        except Exception as exc:  # noqa: BLE001 - bench rows must survive agent crashes
            return format_row(
                target_id=target.id,
                suite=options.suite,
                status=f"ERROR:{type(exc).__name__}",
                duration_sec=time.monotonic() - started,
            )

        duration = time.monotonic() - started
        findings = list(result.get("findings", [])) if isinstance(result, dict) else []
        score = score_findings(findings, target.oracles)
        ttfb = first_finding_at
        if ttfb is None and score.tp_verified and findings:
            ttfb = duration  # conservative fallback: unknown first-hit time
        status = _mission_status_label(result.get("status", ""))
        return format_row(
            target_id=target.id,
            suite=options.suite,
            status=status,
            tp_verified=score.tp_verified,
            fp_count=score.fp_count,
            capture_rate_pct=score.capture_rate_pct,
            ttfb_sec=ttfb,
            duration_sec=duration,
        )

    async def run_suite(self, options: BenchRunOptions) -> list[dict[str, str]]:
        targets = self.plan(options)
        if self.event_logger:
            self.event_logger.info(
                "BENCHMARK",
                "BENCH_SUITE_START",
                f"Benchmark suite '{options.suite}' started with {len(targets)} target(s)",
                component="benchmark",
                details={
                    "suite": options.suite,
                    "dry_run": options.dry_run,
                    "live": options.live,
                    "targets": [t.id for t in targets],
                    "max_steps": options.max_steps,
                    "max_hours": options.max_hours,
                },
            )
        if options.dry_run:
            rows = []
            for t in targets:
                reachable = self.reachability_check(t) if options.live else None
                rows.append(
                    format_row(
                        target_id=t.id,
                        suite=options.suite,
                        status="PLANNED" + ("" if reachable is None else (" (fixture up)" if reachable else " (fixture down)")),
                    )
                )
            return rows
        rows: list[dict[str, str]] = []
        for target in targets:
            row = await self.run_target(target, options)
            append_rows(self.scoreboard_path, [row])
            rows.append(row)
            if self.event_logger:
                self.event_logger.info(
                    "BENCHMARK",
                    "BENCH_TARGET_RESULT",
                    f"Benchmark target {row.get('target_id', target.id)} -> {row.get('status', 'UNKNOWN')}",
                    component="benchmark",
                    details=dict(row),
                )
        if self.event_logger:
            self.event_logger.info(
                "BENCHMARK",
                "BENCH_SUITE_COMPLETE",
                f"Benchmark suite '{options.suite}' finished: {len(rows)} row(s)",
                component="benchmark",
                details={"statuses": [r.get("status", "") for r in rows]},
            )
        return rows


def run_bench(options: BenchRunOptions, *, config: HarnessConfig | None = None,
              scoreboard_path: Path = DEFAULT_SCOREBOARD_PATH,
              orchestrator_factory: OrchestratorFactory | None = None,
              reachability_check: Callable[[BenchmarkTarget], bool] | None = None,
              event_logger: EventLogger | None = None) -> list[dict[str, str]]:
    cfg = config or HarnessConfig()
    catalog = load_benchmark_catalog()
    runner = BenchmarkRunner(
        catalog=catalog,
        config=cfg,
        scoreboard_path=scoreboard_path,
        orchestrator_factory=orchestrator_factory,
        reachability_check=reachability_check,
        event_logger=event_logger,
    )
    return asyncio.run(runner.run_suite(options))
