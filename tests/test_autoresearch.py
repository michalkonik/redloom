"""Unit tests for the autoresearch contracts (TargetProfile / ResultsLedger / constraints)."""

from __future__ import annotations

from types import SimpleNamespace

from harness.core.autoresearch import (
    ALL_ASSESSMENT_LAYERS,
    ResultsLedger,
    TargetProfile,
    derive_negative_constraint,
    fingerprint_tech,
)


def _fake_result(
    *,
    assets=None,
    endpoints=None,
    params=None,
    tls_notes=None,
    summary="",
    raw_json=None,
):
    return SimpleNamespace(
        discovered_assets=assets or [],
        discovered_endpoints=endpoints or [],
        discovered_params=params or [],
        tls_notes=tls_notes or [],
        summary_text=summary,
        raw_json=raw_json or {},
    )


# --- derive_negative_constraint -------------------------------------------------

def test_derive_constraint_all_types():
    assert derive_negative_constraint(outcome_class="SCOPE_BLOCKED", summary="10.9.9.9 out of allowlist")[0] == "SCOPE_BOUNDARY"
    assert derive_negative_constraint(outcome_class="WAF_OR_RATE_LIMITED", tool="sqlmap")[0] == "WAF_LIMIT"
    ctype, pattern, _ = derive_negative_constraint(outcome_class="SYNTAX_OR_ENV_ERR", error_kind="SYNTAX_ERR", args=["--invalid-flag", "--dbs"], tool="sqlmap")
    assert ctype == "BAD_FLAG" and "--invalid-flag" in pattern
    assert derive_negative_constraint(outcome_class="TIMEOUT", tool="nuclei", args=["-u", "http://x"])[0] == "TIMEOUT_SCOPE"
    assert derive_negative_constraint(outcome_class="AUTH_REQUIRED")[0] == "AUTH_WALL"
    # 401/403 summary fingerprints => AUTH_WALL
    assert derive_negative_constraint(outcome_class="NO_SIGNAL", summary="HTTP 403 forbidden on /admin")[0] == "AUTH_WALL"
    # Plain zero-signal => no constraint (not every discard is a lesson)
    assert derive_negative_constraint(outcome_class="NO_SIGNAL", summary="0 findings") is None


# --- fingerprint_tech ------------------------------------------------------------

def test_fingerprint_tech_hits_and_dedupes():
    hits = fingerprint_tech("Server: nginx, powered by Next.js with __NEXT_DATA__ and supabase keys")
    assert "nginx" in hits and "nextjs" in hits and "react" in hits and "supabase" in hits
    assert len(hits) == len(set(hits))
    assert fingerprint_tech("nothing interesting here") == []


# --- TargetProfile ---------------------------------------------------------------

def test_target_profile_persistence_roundtrip(tmp_path):
    profile = TargetProfile("https://example.com", tmp_path / "target_profile.json")
    assert not profile.profiled
    profile.technologies.append("nextjs")
    profile.open_ports.append({"port": 443})
    profile.layer_coverage["web_recon"] = 3
    profile.mark_profiled(steps_used=5)

    reloaded = TargetProfile.load_existing("https://example.com", tmp_path)
    assert reloaded is not None
    assert reloaded.profiled and reloaded.profiling_steps == 5
    assert "nextjs" in reloaded.technologies
    assert reloaded.layer_coverage["web_recon"] == 3
    # Fresh target with no file => None (resume marker absent)
    assert TargetProfile.load_existing("other", tmp_path / "missing") is None
    # Full endpoint list survives reload even past the legacy 60-entry sample cap.
    big = TargetProfile("http://big", tmp_path / "big.json")
    big.endpoints = [f"/api/v{i}" for i in range(80)]
    big.save()
    reloaded_big = TargetProfile.load_existing("http://big", tmp_path / "nosuchdir")
    assert reloaded_big is None  # no profile file in that dir
    big_reload = TargetProfile("http://big", tmp_path / "big.json")
    assert len(big_reload.endpoints) == 80 and "/api/v79" in big_reload.endpoints


def test_update_from_result_discovers_dedupes_and_counts(tmp_path):
    profile = TargetProfile("http://t", tmp_path / "target_profile.json")
    result = _fake_result(
        assets=[{"ports": [{"port": 443, "service": "https"}, {"port": 5432, "service": "postgresql"}], "tech_stack": ["Supabase"]}],
        endpoints=["/api/data/charts/catalog", "/login", "/api/auth"],
        params=["userId"],
        tls_notes=["TLS1.3 only"],
        summary="served by nginx with cf-ray header",
    )
    new = profile.update_from_result(result, layer="web_recon")
    assert "port:443" in new and "port:5432" in new
    assert "endpoint:/api/data/charts/catalog" in new
    assert "auth:/login" in new and "auth:/api/auth" in new
    assert "param:userId" in new
    assert "tech:supabase" in new and "tech:nginx" in new
    assert "waf:cloudflare" in new and profile.waf_detected
    assert profile.layer_coverage["web_recon"] == 1

    # Re-applying the same result yields no new labels but still counts coverage.
    again = profile.update_from_result(result, layer="web_recon")
    assert again == []
    assert profile.layer_coverage["web_recon"] == 2
    # Discovery labels persist.
    assert TargetProfile.load_existing("http://t", tmp_path).waf_vendor == "cloudflare"


def test_underexplored_layers_and_relevant_layers(tmp_path):
    profile = TargetProfile("http://t", tmp_path / "target_profile.json")
    profile.layer_coverage["web_recon"] = 5
    under = profile.underexplored_layers(min_tries_per_layer=3)
    assert "web_recon" not in under
    assert set(under) <= set(ALL_ASSESSMENT_LAYERS)
    # Once everything is covered, returns the least-covered-first ordering (never empty).
    for layer in ALL_ASSESSMENT_LAYERS:
        profile.layer_coverage[layer] = 9
    order = profile.underexplored_layers(min_tries_per_layer=3)
    assert sorted(order) == sorted(ALL_ASSESSMENT_LAYERS)  # full deterministic ordering, never empty

    url_layers = profile.relevant_layers("url")
    assert "web_recon" in url_layers and "wifi" not in url_layers
    host = TargetProfile("10.0.0.5", tmp_path / "hp.json")
    host.open_ports = [{"port": 5432}, {"port": 445}]
    hl = host.relevant_layers("host")
    assert "database" in hl and "lan_shares" in hl and "host_cve" in hl


def test_matches_tech_and_prompt_summary(tmp_path):
    profile = TargetProfile("https://app.example.com", tmp_path / "target_profile.json")
    profile.technologies = ["nextjs", "supabase"]
    profile.open_ports = [{"port": 443}]
    profile.endpoints = ["https://app.example.com/api/data/charts/catalog"]
    assert profile.matches_tech("try supabase REST on 443")
    assert profile.matches_tech("GET /api/data/charts/catalog")
    assert not profile.matches_tech("smb on 445 blind scan")
    summary = profile.to_prompt_summary()
    assert "TARGET PROFILE" in summary and "nextjs" in summary and "WAF=none observed" in summary


# --- ResultsLedger ---------------------------------------------------------------

def _append(ledger, iteration, decision, gain, wave=1, lesson="ok"):
    ledger.append(
        iteration=iteration, wave=wave, phase="EXECUTING_TOOL", layer="web_recon",
        component="web", tool="httpx", variation=f"v{iteration}", outcome="NO_SIGNAL",
        info_gain=gain, decision=decision, duration_s=1.5, lesson=lesson,
    )


def test_ledger_roundtrip_sanitize_stats(tmp_path):
    ledger = ResultsLedger(tmp_path / "results.tsv")
    assert ledger.read_rows() == []  # header only
    _append(ledger, 1, "KEEP", 0.9, lesson="first keep")
    _append(ledger, 2, "discard", 0.1, lesson="has\ttab and\nnewline")
    _append(ledger, 3, "KEEP", 0.5, wave=2)

    rows = ledger.read_rows()
    assert len(rows) == 3 and rows[0]["iteration"] == 1
    assert rows[1]["decision"] == "DISCARD"  # upper-cased on write
    assert "\n" not in rows[1]["lesson"] and "\t" not in rows[1]["lesson"]
    stats = ledger.stats()
    assert stats == {"total": 3, "keeps": 2, "discards": 1, "waves": 3}
    top = ledger.top_keeps(1)
    assert len(top) == 1 and top[0]["iteration"] == 1
    assert ledger.read_rows(limit=2)[0]["iteration"] == 2
    assert "iteration\twave" in ledger.raw_text()

    # A fresh reader over the same file sees identical rows (append-only persistence).
    assert ResultsLedger(tmp_path / "results.tsv").stats()["total"] == 3


# --- MissionStore constraint table ------------------------------------------------

def test_store_constraints_dedupe_and_scope(tmp_path):
    from harness.core.memory import MissionStore

    store = MissionStore(tmp_path / "m-constr")
    for mid in ("m1", "m2"):
        store.create_mission(mission_id=mid, prompt="t", target="http://x", autonomy_mode="autonomous")
    assert store.add_constraint("m1", scope_key="web", constraint_type="BAD_FLAG", pattern="tool=sqlmap flag=--dbs", remediation="drop it") is True
    assert store.add_constraint("m1", scope_key="web", constraint_type="BAD_FLAG", pattern="tool=sqlmap flag=--dbs") is False
    assert store.add_constraint("m1", scope_key="db", constraint_type="AUTH_WALL") is True
    assert store.add_constraint("m2", scope_key="web", constraint_type="BAD_FLAG", pattern="tool=sqlmap flag=--dbs") is True

    all_m1 = store.list_constraints("m1")
    assert len(all_m1) == 2
    scoped = store.list_constraints("m1", scope_key="web")
    assert len(scoped) == 1 and scoped[0]["constraint_type"] == "BAD_FLAG"
