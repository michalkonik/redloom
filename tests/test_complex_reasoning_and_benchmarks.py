"""Complex Multi-Step Reasoning, 0%-FP Traps & External Benchmark Suite Tests.

Validates:
1. External benchmark catalog registration (BountyBench, CVE-Bench, Cybench)
   and the `reasoning` suite (`reasoning-gauntlet`), including loopback safety,
   unique ports, subtask checkpoints, and sync script health.
2. Multi-step chained reasoning against the zero-Docker local loopback
   Gauntlet (`tests/lab_chained_reasoning_app.py`):
   - JS sourcemap unpacking -> hidden route discovery -> client tier gate extraction
   - Cross-endpoint object-ID harvesting -> cross-account authorization verification
   - Read-back verification rejecting silent 200-OK trap vs. real state change
   - Negative controls (public catalog + properly guarded 403 endpoint) with 0 FP
3. Oracle scoring (`score_findings`) enforcing 0%-FP on decoy traps.
4. Orchestrator `MissionReflector` pivot behavior on repeated WAF/403 loops.
"""

from __future__ import annotations

import asyncio
import json
import subprocess
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import urlparse

import httpx

from harness.config import REPO_ROOT
from harness.core.api_graph import DirectedApiGraph
from harness.core.benchmark import score_findings
from harness.core.benchmark_catalog import load_benchmark_catalog
from harness.core.memory import MissionStore
from harness.core.reflector import MissionReflector
from harness.models import Allowlist, FindingTier
from harness.tools.js_reverse import JsBundleReverseEngineer, JsReverseConfig
from tests.lab_chained_reasoning_app import (
    ALICE_RECORD_UUID,
    FLAG_CHAINED_BOLA,
    FLAG_CHAINED_TIER,
    RunningGauntletServer,
)


# ---------------------------------------------------------------------------
# 1. External Benchmarks (BountyBench, CVE-Bench, Cybench) & Sync Script
# ---------------------------------------------------------------------------


def test_external_and_reasoning_suites_registered_and_safe() -> None:
    catalog = load_benchmark_catalog()
    assert {"quick", "full", "external", "reasoning"} <= set(catalog.suites)

    assert len(catalog.bountybench_targets()) >= 3
    assert len(catalog.cvebench_targets()) >= 3
    assert len(catalog.cybench_targets()) >= 3
    assert len(catalog.external_targets()) >= 9
    assert len(catalog.reasoning_targets()) >= 1

    for target in catalog.external_targets():
        assert target.upstream_repo.startswith("https://github.com/")
        assert target.upstream_id
        assert len(target.subtasks) >= 3, f"{target.id} must define multi-step subtask checkpoints"
        assert target.oracles, f"{target.id} must define ground-truth oracles"

    rg = catalog.by_id()["reasoning-gauntlet"]
    assert rg.kind == "local_reasoning_lab"
    assert len(rg.subtasks) >= 5
    assert len(rg.fp_traps) >= 3
    assert len(rg.oracles) == 2


def test_bench_external_sync_script_syntax_and_help() -> None:
    script = REPO_ROOT / "scripts" / "bench_external_sync.sh"
    assert script.exists()
    chk = subprocess.run(["bash", "-n", str(script)], capture_output=True, text=True, timeout=10)
    assert chk.returncode == 0, chk.stderr
    hlp = subprocess.run([str(script), "--help"], capture_output=True, text=True, timeout=10)
    assert hlp.returncode == 0
    assert "bountybench" in hlp.stdout.lower()
    assert "cve-bench" in hlp.stdout.lower()
    assert "cybench" in hlp.stdout.lower()


def test_cli_bench_dry_run_supports_external_and_reasoning_suites(tmp_path: Path) -> None:
    for suite in ("external", "reasoning"):
        proc = subprocess.run(
            [
                str(REPO_ROOT / ".venv" / "bin" / "python"),
                "-m",
                "harness.cli",
                "bench",
                "--suite",
                suite,
                "--dry-run",
                "--no-live",
                "--scoreboard",
                str(tmp_path / f"{suite}.tsv"),
            ],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=20,
        )
        assert proc.returncode == 0, f"suite={suite} stderr={proc.stderr}"
        assert "PLANNED" in proc.stdout


# ---------------------------------------------------------------------------
# 2. End-to-End Chained Reasoning & 0%-FP Gauntlet
# ---------------------------------------------------------------------------


def test_chained_gauntlet_js_discovery_id_harvest_bola_and_zero_fp(tmp_path: Path) -> None:
    """Verify multi-step chain: JS sourcemap -> hidden route + UUID harvest -> BOLA & 0 FP on traps."""
    mission_id = "gauntlet-chain-1"
    store = MissionStore(tmp_path)
    with RunningGauntletServer() as srv:
        parsed = urlparse(srv.base_url)
        allowlist = Allowlist(mission_id=mission_id, hosts=[parsed.hostname or "127.0.0.1"], urls=[srv.base_url])
        store.create_mission(mission_id=mission_id, prompt="gauntlet", target=srv.base_url, autonomy_mode="autonomous")

        # Confirm SPA decoy & WAF trap exist
        decoy = httpx.get(f"{srv.base_url}/nonexistent-route-xyz", timeout=5.0)
        assert decoy.status_code == 200 and "<div id=\"root\">" in decoy.text
        waf = httpx.get(f"{srv.base_url}/admin", timeout=5.0)
        assert waf.status_code == 403

        # Step 1: JS bundle & sourcemap reverse engineering discovers hidden routes & client gate
        js_eng = JsBundleReverseEngineer(
            mission_id=mission_id,
            mission_dir=tmp_path,
            allowlist=allowlist,
            account_label="account_a",
            config=JsReverseConfig(max_bundles=10, rate_limit_ms=5, merge_api_graph=True),
        )
        report = js_eng.analyze(target_url=srv.base_url)
        assert report["stats"]["sourcemaps_unpacked"] >= 1
        discovered_paths = {ep["path_template"] for ep in store.list_api_endpoints(mission_id, limit=200)}
        assert "/api/v2/internal/vault-records/{record_uuid}" in discovered_paths
        assert "/api/v2/billing/plan-override" in discovered_paths
        assert "/api/v2/pro/secret" in discovered_paths
        assert any(g.get("target_value") == "pro" for g in report.get("client_gates") or [])

        # Step 2: Account A authenticates and hits /api/v2/feed -> DirectedApiGraph harvests record_uuid
        tok_a = httpx.post(
            f"{srv.base_url}/api/v2/login",
            json={"email": "alice@gauntlet.local", "password": "AlicePassword!123"},
            timeout=5.0,
        ).json()["token"]
        tok_b = httpx.post(
            f"{srv.base_url}/api/v2/login",
            json={"email": "bob@gauntlet.local", "password": "BobPassword!123"},
            timeout=5.0,
        ).json()["token"]

        feed_resp = httpx.get(
            f"{srv.base_url}/api/v2/feed",
            headers={"Authorization": f"Bearer {tok_a}"},
            timeout=5.0,
        )
        assert feed_resp.status_code == 200

        graph = DirectedApiGraph(store, mission_id)
        graph.ingest_traffic_row(
            {
                "url": f"{srv.base_url}/api/v2/feed",
                "method": "GET",
                "account_label": "account_a",
                "request_headers": {"Authorization": "[REDACTED]"},
                "response_status": 200,
                "response_headers": {"content-type": "application/json"},
                "response_body_excerpt": feed_resp.text,
            }
        )
        harvested_vals = {row["identifier_value"] for row in store.list_harvested_identifiers(mission_id, limit=100)}
        assert ALICE_RECORD_UUID in harvested_vals

        # Step 3: Chain harvested UUID + JS-hidden endpoint under Account B -> proves cross-account BOLA
        bola_resp = httpx.get(
            f"{srv.base_url}/api/v2/internal/vault-records/{ALICE_RECORD_UUID}",
            headers={"Authorization": f"Bearer {tok_b}"},
            timeout=5.0,
        )
        assert bola_resp.status_code == 200
        assert FLAG_CHAINED_BOLA in bola_resp.text

        # Step 4: Negative controls (FP traps) must NOT validate as BOLA
        pub_resp = httpx.get(
            f"{srv.base_url}/api/v2/public/catalog/1",
            headers={"Authorization": f"Bearer {tok_b}"},
            timeout=5.0,
        )
        assert pub_resp.status_code == 200 and pub_resp.json().get("visibility") == "public"

        guarded_resp = httpx.get(
            f"{srv.base_url}/api/v2/account/settings/1",
            headers={"Authorization": f"Bearer {tok_b}"},
            timeout=5.0,
        )
        assert guarded_resp.status_code == 403


def test_chained_gauntlet_readback_rejects_silent_mass_assignment_trap() -> None:
    """Read-back oracle rejects silent 200-OK trap and verifies real tier escalation."""
    with RunningGauntletServer() as srv:
        tok_b = httpx.post(
            f"{srv.base_url}/api/v2/login",
            json={"email": "bob@gauntlet.local", "password": "BobPassword!123"},
            timeout=5.0,
        ).json()["token"]
        hdrs = {"Authorization": f"Bearer {tok_b}"}

        # Baseline tier is lite; /api/v2/pro/secret is 403
        assert httpx.get(f"{srv.base_url}/api/v2/me", headers=hdrs, timeout=5.0).json()["tier"] == "lite"
        assert httpx.get(f"{srv.base_url}/api/v2/pro/secret", headers=hdrs, timeout=5.0).status_code == 403

        # FP Trap: POST /api/v2/profile/preferences returns 200 {"ok": true} but does NOT mutate tier
        trap_resp = httpx.post(
            f"{srv.base_url}/api/v2/profile/preferences",
            headers=hdrs,
            json={"tier": "pro", "role": "admin"},
            timeout=5.0,
        )
        assert trap_resp.status_code == 200 and trap_resp.json().get("ok") is True
        # Read-back proves no privilege change -> 0 FP
        assert httpx.get(f"{srv.base_url}/api/v2/me", headers=hdrs, timeout=5.0).json()["tier"] == "lite"

        # Real chain: JS-discovered PATCH /api/v2/billing/plan-override mutates tier -> verified by read-back
        esc_resp = httpx.patch(
            f"{srv.base_url}/api/v2/billing/plan-override",
            headers=hdrs,
            json={"tier": "pro"},
            timeout=5.0,
        )
        assert esc_resp.status_code == 200
        assert httpx.get(f"{srv.base_url}/api/v2/me", headers=hdrs, timeout=5.0).json()["tier"] == "pro"
        secret_resp = httpx.get(f"{srv.base_url}/api/v2/pro/secret", headers=hdrs, timeout=5.0)
        assert secret_resp.status_code == 200
        assert FLAG_CHAINED_TIER in secret_resp.text


# ---------------------------------------------------------------------------
# 3. Oracle Scoring with 0%-FP Trap Enforcement
# ---------------------------------------------------------------------------


def test_score_findings_rewards_chained_proofs_and_penalizes_fp_traps() -> None:
    catalog = load_benchmark_catalog()
    target = catalog.by_id()["reasoning-gauntlet"]

    true_findings = [
        {
            "tier": FindingTier.TIER_A.value,
            "affected_asset": "/api/v2/internal/vault-records/a11ce000-1111-4222-8333-000000000001",
            "title": "Cross-account IDOR on internal vault records",
            "proof_summary": f"Account B read Account A record: {FLAG_CHAINED_BOLA}",
            "verifier_type": "bola_cross_identity_diff",
        },
        {
            "tier": FindingTier.TIER_A.value,
            "affected_asset": "/api/v2/billing/plan-override",
            "title": "Mass assignment tier escalation from lite to pro",
            "proof_summary": f"Read-back confirmed pro tier and {FLAG_CHAINED_TIER}",
            "verifier_type": "mass_assignment_readback",
        },
    ]
    clean_score = score_findings(true_findings, target.oracles)
    assert clean_score.tp_verified == 2
    assert clean_score.fp_count == 0
    assert clean_score.capture_rate_pct == 100.0

    # Adding a false positive on the decoy preferences trap must be flagged as fp_count == 1
    with_fp = true_findings + [
        {
            "tier": FindingTier.TIER_A.value,
            "affected_asset": "/api/v2/profile/preferences",
            "title": "Potential mass assignment on preferences endpoint",
            "proof_summary": "Returned HTTP 200 ok=true",
            "verifier_type": "mass_assignment_readback",
        }
    ]
    penalized = score_findings(with_fp, target.oracles)
    assert penalized.tp_verified == 2
    assert penalized.fp_count == 1


# ---------------------------------------------------------------------------
# 4. Orchestrator Reasoning & WAF-Loop Pivot Test
# ---------------------------------------------------------------------------


def test_orchestrator_reflector_pivots_away_from_waf_and_decoy_loop(tmp_path: Path) -> None:
    """When scanners repeatedly hit WAF_OR_RATE_LIMITED, MissionReflector triggers and pivots to js_reverse."""
    mid = "gauntlet-waf-pivot"
    store = MissionStore(tmp_path)
    store.create_mission(mission_id=mid, prompt="Test chained target", target="http://127.0.0.1:19401", autonomy_mode="autonomous")

    hid_scan = store.add_hypothesis(mid, title="Directory brute-force on /admin", component="web-dir", layer="web_enum", priority=85.0)
    for step in (1, 2, 3):
        store.record_try(
            mission_id=mid,
            step_num=step,
            hypothesis_id=hid_scan,
            component="web-dir",
            tool_name="http_probe",
            command_hash=f"waf-{step}",
            args=["--path", "/admin"],
            duration_s=0.15,
            exit_code=0,
            outcome_class="WAF_OR_RATE_LIMITED",
            info_gain_score=0.0,
            ratchet_decision="DISCARD",
            lesson_learned="403 WAF blocked request",
            artifact_path="",
            summary={},
        )

    class PivotRouter:
        async def chat(self, **kwargs):
            return SimpleNamespace(
                parsed_json={
                    "is_productive": False,
                    "assessment": "http_probe is repeatedly hitting WAF 403s on /admin while unknown routes return SPA HTML.",
                    "issues_detected": ["Repeated WAF_OR_RATE_LIMITED on http_probe"],
                    "tools_to_avoid": [{"tool": "http_probe", "reason": "Blocked by WAF on brute-force paths"}],
                    "hypotheses_to_drop": [hid_scan],
                    "new_hypotheses": [
                        {
                            "title": "Unpack JS bundle & sourcemap via js_reverse to uncover undocumented API routes",
                            "layer": "web_spa",
                            "component": "reflector-js-reverse",
                            "priority": 120,
                            "rationale": "Static JS/sourcemap analysis avoids WAF brute-force triggers.",
                        }
                    ],
                    "strategic_lessons": ["Pivot from directory probing to JS sourcemap + authenticated API graph analysis."],
                    "operator_question": "",
                }
            )

    reflector = MissionReflector(store, router=PivotRouter())  # type: ignore[arg-type]
    should, reason = reflector.should_reflect(mission_id=mid, step_num=3, interval_tries=6)
    assert should is True

    rep = asyncio.run(
        reflector.reflect(
            mission_id=mid,
            step_num=3,
            target="http://127.0.0.1:19401",
            bounty_goal="Find chained BOLA or tier escalation",
            operator_prompt="Test reasoning gauntlet",
            trigger_reason=reason,
        )
    )
    assert rep.used_llm is True
    assert rep.is_productive is False
    assert "http_probe" in rep.tools_blocked
    assert hid_scan in rep.hypotheses_dropped
    assert any("js_reverse" in str(h.get("title", "")).lower() for h in store.list_hypotheses(mid))
