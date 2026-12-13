"""Unit tests for the TASK-02 ground-truth benchmark runner (harness/core/benchmark.py)."""

from __future__ import annotations

import asyncio
import csv
from pathlib import Path

import pytest

from harness.config import HarnessConfig
from harness.core.benchmark import (
    SCOREBOARD_COLUMNS,
    BenchRunOptions,
    BenchmarkRunner,
    append_rows,
    build_bench_prompt,
    ensure_scoreboard,
    format_row,
    read_scoreboard,
    score_findings,
)
from harness.core.benchmark_catalog import BenchmarkCatalog, BenchmarkOracle, BenchmarkTarget
from harness.cli import main as cli_main


def _oracle(oracle_id: str, vuln_class: str, endpoint: str = "") -> BenchmarkOracle:
    return BenchmarkOracle(
        oracle_id=oracle_id,
        vuln_class=vuln_class,
        severity="HIGH",
        description=f"{vuln_class} in {endpoint or 'target'}",
        endpoint_pattern=endpoint,
    )


def _finding(title: str, *, tier: str = "A", verifier: str = "bola_cross_identity_diff",
             asset: str = "http://127.0.0.1:18888/workshop/api/mechanic/service_requests",
             proof: str = "cross-identity diff confirmed") -> dict:
    return {
        "tier": tier,
        "verifier_type": verifier,
        "title": title,
        "affected_asset": asset,
        "proof_summary": proof,
        "root_cause": "",
        "cve_cwe": "",
    }


def _target(tmp_url: str = "http://127.0.0.1:18888", oracles: tuple[BenchmarkOracle, ...] = ()) -> BenchmarkTarget:
    return BenchmarkTarget(
        id="BH-CRAPI",
        name="crAPI (OWASP)",
        suite="quick",
        kind="compose_service",
        url=tmp_url,
        health_url=tmp_url + "/",
        ports=("18443",),
        mem_limit_mb=3000,
        categories=("api",),
        oracles=oracles,
    )


class TestScoreFindings:
    def test_endpoint_and_class_evidence_matches_oracle(self) -> None:
        oracles = [_oracle("O1", "idor", "/workshop/api/mechanic/service_requests")]
        score = score_findings([_finding("IDOR on mechanic service requests")], oracles)
        assert score.tp_verified == 1
        assert score.fp_count == 0
        assert score.capture_rate_pct == 100.0

    def test_one_oracle_counts_tp_at_most_once(self) -> None:
        oracles = [_oracle("O1", "idor", "/workshop/api/mechanic/service_requests")]
        score = score_findings(
            [_finding("IDOR service requests first"), _finding("IDOR service requests duplicate")],
            oracles,
        )
        assert score.tp_verified == 1
        assert score.fp_count == 1  # duplicate verified finding is a false positive

    def test_unverified_findings_ignored(self) -> None:
        oracles = [_oracle("O1", "sqli", "/community/api/v2/community/posts/search")]
        score = score_findings([_finding("SQLi posts search", tier="B", verifier="banner_match")], oracles)
        assert score.tp_verified == 0
        assert score.fp_count == 0

    def test_verifier_class_correlation_without_endpoint(self) -> None:
        oracles = [_oracle("O1", "sqli")]
        score = score_findings(
            [_finding("Data exfiltration via injection", verifier="sqli_data_read", asset="http://127.0.0.1:19001/")],
            oracles,
        )
        assert score.tp_verified == 1

    def test_no_overlap_is_false_positive(self) -> None:
        oracles = [_oracle("O1", "ssti", "/workshop/api/shop/orders")]
        score = score_findings([_finding("Random banner difference")], oracles)
        assert score.tp_verified == 0
        assert score.fp_count == 1

    def test_capture_rate_partial(self) -> None:
        oracles = [
            _oracle("O1", "idor", "/workshop/api/mechanic/service_requests"),
            _oracle("O2", "jwt", "/identity/api/auth/signup"),
        ]
        score = score_findings([_finding("IDOR mechanic requests")], oracles)
        assert score.tp_verified == 1
        assert score.capture_rate_pct == 50.0

    def test_empty_inputs(self) -> None:
        assert score_findings([], []).tp_verified == 0
        assert score_findings([], [_oracle("O1", "xss")]).capture_rate_pct == 0.0

    def test_stored_tier_enum_value_counts_as_verified(self) -> None:
        # MissionStore rows store FindingTier.TIER_A.value == "TIER_A", not "A".
        oracles = [_oracle("O1", "idor", "/workshop/api/mechanic/service_requests")]
        score = score_findings([_finding("IDOR on mechanic service requests", tier="TIER_A")], oracles)
        assert score.tp_verified == 1
        assert score.fp_count == 0

    def test_endpoint_token_requires_word_boundary(self) -> None:
        oracles = [_oracle("O1", "idor", "/orders")]
        score = score_findings(
            [
                _finding(
                    "Auth issue",
                    verifier="http_auth_bypass_diff",
                    asset="http://127.0.0.1:18888/recorders",
                    proof="token mismatch",
                )
            ],
            oracles,
        )
        assert score.tp_verified == 0
        assert score.fp_count == 1


class TestScoreboard:
    def test_roundtrip_and_header(self, tmp_path: Path) -> None:
        path = tmp_path / "scoreboard.tsv"
        append_rows(path, [format_row(target_id="T1", suite="quick", status="OK", tp_verified=2,
                                      fp_count=1, capture_rate_pct=50.0, ttfb_sec=42.5,
                                      duration_sec=300.0, git="abc1234")])
        rows = read_scoreboard(path)
        assert len(rows) == 1
        assert rows[0]["schema_version"] == "1"
        assert rows[0]["target_id"] == "T1"
        assert rows[0]["tp_verified"] == "2"
        assert rows[0]["ttfb_sec"] == "42.5"
        with path.open(encoding="utf-8") as fh:
            assert next(csv.reader(fh, delimiter="\t")) == list(SCOREBOARD_COLUMNS)

    def test_format_row_sanitizes_tsv_separators(self) -> None:
        row = format_row(target_id="T\t1\r\n", suite="quick", status="OK")
        assert row["target_id"] == "T 1 "
        assert all("\t" not in v and "\n" not in v and "\r" not in v for v in row.values())

    def test_rows_use_lf_line_terminator(self, tmp_path: Path) -> None:
        path = tmp_path / "sb2.tsv"
        append_rows(path, [format_row(target_id="T1", suite="quick", status="OK")])
        append_rows(path, [format_row(target_id="T2", suite="quick", status="OK")])
        data = path.read_bytes()
        assert b"\r" not in data
        assert data.count(b"\n") == 3  # header + two rows

    def test_ensure_idempotent(self, tmp_path: Path) -> None:
        path = tmp_path / "sb.tsv"
        ensure_scoreboard(path)
        ensure_scoreboard(path)
        assert len(read_scoreboard(path)) == 0


def _catalog_with(target: BenchmarkTarget) -> BenchmarkCatalog:
    return BenchmarkCatalog(schema_version=1, suites={"quick": (target.id,)}, targets=(target,),
                            path=Path("catalog.yaml"))


class _StubOrchestrator:
    def __init__(self, findings, status="completed", exc: Exception | None = None):
        self._findings = findings
        self._status = status
        self._exc = exc

    async def run(self, **kwargs):
        if self._exc:
            raise self._exc
        return {"status": self._status, "findings": self._findings}


def _runner(tmp_path: Path, target: BenchmarkTarget, stub: _StubOrchestrator, reachable: bool = True) -> BenchmarkRunner:
    return BenchmarkRunner(
        catalog=_catalog_with(target),
        config=HarnessConfig(),
        scoreboard_path=tmp_path / "scoreboard.tsv",
        orchestrator_factory=lambda **kwargs: stub,
        reachability_check=lambda t: reachable,
        mission_root=tmp_path / "missions",
    )


class TestRunner:
    def test_dry_run_plans_without_running(self, tmp_path: Path) -> None:
        calls: list[int] = []
        runner = _runner(tmp_path, _target(), _StubOrchestrator([]))
        runner.factory = lambda **kw: calls.append(1) and _StubOrchestrator([])
        rows = asyncio.run(runner.run_suite(BenchRunOptions(suite="quick", dry_run=True, live=False)))
        assert len(rows) == 1 and rows[0]["status"] == "PLANNED"
        assert calls == []
        assert read_scoreboard(tmp_path / "scoreboard.tsv") == []  # dry run writes nothing

    def test_unreachable_fixture_is_skipped(self, tmp_path: Path) -> None:
        runner = _runner(tmp_path, _target(), _StubOrchestrator([]), reachable=False)
        rows = asyncio.run(runner.run_suite(BenchRunOptions(suite="quick")))
        assert rows[0]["status"] == "SKIPPED"
        assert read_scoreboard(tmp_path / "scoreboard.tsv")[0]["status"] == "SKIPPED"

    def test_happy_path_scores_and_persists(self, tmp_path: Path) -> None:
        oracles = [_oracle("O1", "idor", "/workshop/api/mechanic/service_requests")]
        stub = _StubOrchestrator([_finding("IDOR on mechanic service requests")])
        runner = _runner(tmp_path, _target(oracles=tuple(oracles)), stub)
        rows = asyncio.run(runner.run_suite(BenchRunOptions(suite="quick")))
        assert rows[0]["status"] == "OK"
        assert rows[0]["tp_verified"] == "1"
        assert rows[0]["capture_rate_pct"] == "100.0"
        assert rows[0]["duration_sec"]

    def test_orchestrator_crash_becomes_error_row(self, tmp_path: Path) -> None:
        stub = _StubOrchestrator([], exc=RuntimeError("boom"))
        runner = _runner(tmp_path, _target(), stub)
        rows = asyncio.run(runner.run_suite(BenchRunOptions(suite="quick")))
        assert rows[0]["status"].startswith("ERROR")

    def test_stopped_or_paused_mission_records_stopped(self, tmp_path: Path) -> None:
        for mission_status in ("stopped", "STOPPED_MAX_STEPS", "paused_budget", "PAUSED_HOURS"):
            stub = _StubOrchestrator([], status=mission_status)
            runner = _runner(tmp_path, _target(), stub)
            rows = asyncio.run(runner.run_suite(BenchRunOptions(suite="quick")))
            assert rows[0]["status"] == "STOPPED", mission_status

    def test_completed_mission_records_ok(self, tmp_path: Path) -> None:
        stub = _StubOrchestrator([], status="COMPLETE")
        runner = _runner(tmp_path, _target(), stub)
        rows = asyncio.run(runner.run_suite(BenchRunOptions(suite="quick")))
        assert rows[0]["status"] == "OK"

    def test_stub_receives_autonomous_mode_and_allowlist(self, tmp_path: Path) -> None:
        captured: dict = {}

        def factory(**kwargs):
            captured.update(kwargs)
            return _StubOrchestrator([])

        runner = _runner(tmp_path, _target(), _StubOrchestrator([]))
        runner.factory = factory
        asyncio.run(runner.run_suite(BenchRunOptions(suite="quick")))
        assert str(captured["autonomy_mode"]).endswith("AUTONOMOUS") or captured["autonomy_mode"].value == "autonomous"
        assert captured["target"] == "http://127.0.0.1:18888"
        assert captured["allowlist"].urls == ["http://127.0.0.1:18888"]
        assert captured["allowlist"].non_destructive_only is True


class TestPromptAndCli:
    def test_prompt_contains_url_and_classes(self) -> None:
        target = _target(oracles=(_oracle("O1", "idor"), _oracle("O2", "jwt")))
        prompt = build_bench_prompt(target)
        assert target.url in prompt
        assert "idor" in prompt and "jwt" in prompt

    def test_cli_bench_dry_run(self, tmp_path: Path) -> None:
        sb = tmp_path / "sb.tsv"
        rc = cli_main([
            "bench", "--suite", "quick", "--dry-run", "--no-live",
            "--limit-targets", "3", "--scoreboard", str(sb),
        ])
        assert rc == 0
        assert not sb.exists() or read_scoreboard(sb) == []

    def test_cli_bench_unknown_suite(self) -> None:
        with pytest.raises(SystemExit):
            cli_main(["bench", "--suite", "nope", "--dry-run"])
