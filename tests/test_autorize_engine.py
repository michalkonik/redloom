"""TASK-14 autorize_engine: replay-matrix variants, zero-FP semantic oracle,
mass-assignment read-back, safety rails, memory/registry wiring, deterministic
verifier gates, and full-chain runs against the synthetic vulnerable lab app
(tests/lab_auth_app.py, loopback only, no live network)."""

from __future__ import annotations

import json
import uuid
from pathlib import Path

import httpx
import pytest

from harness.core.verifiers import DeterministicVerifier
from harness.models import FindingTier, StructuredToolResult
from harness.tools import autorize_engine as eng


def _args(target: str, *extra: str):
    return eng.build_parser().parse_args([target, "--rps", "50", "--state-file", "/nonexistent/az-state.json", *extra])


def _resp(status: int, body: str = "", location: str = "") -> dict:
    return {"status": status, "body": body, "headers": {}, "location": location, "error": ""}


# ------------------------------------------------------------------ unit: variants & templates


def test_path_mutations_families() -> None:
    muts = eng.apply_path_mutations("/api/notes/1")
    assert muts["path_dotdot"] == "/api/..;/notes/1"
    assert muts["path_slash"] == "/api/notes/1/"
    assert muts["path_dot"] == "/api/notes/1."
    assert "path_doubleenc" not in muts  # nothing to double-encode in a plain path

    enc = eng.apply_path_mutations("/api/search/hello%20world")
    assert "%2520" in enc["path_doubleenc"]


def test_endpoint_template_normalizes_object_ids() -> None:
    assert eng.endpoint_template_for({"method": "GET", "url": "https://x.test/api/notes/42"}) == "GET /api/notes/{id}"
    assert eng.endpoint_template_for(
        {"method": "post", "url": "https://x.test/u/2f1a4c88-77de-4a5c-9a6f-1cb9a1e5d333/edit"}
    ) == "POST /u/{id}/edit"


# ------------------------------------------------------------------ unit: zero-FP oracle


def test_oracle_confirms_cross_account_read() -> None:
    baseline = _resp(200, json.dumps({"id": 1, "text": "ALPHA-secret", "owner": "a"}))
    replay = _resp(200, json.dumps({"id": 1, "text": "ALPHA-secret", "owner": "a", "updated_at": "2026-01-01T00:00:00Z"}))
    verdict, confirmed, tokens, diff = eng.classify_variant("identity_b", baseline, replay, anon_protected=True, canary_value="")
    assert (verdict, confirmed) == ("ALLOW", True)
    assert "data_match" in tokens  # volatile key stripped before comparison


def test_oracle_canary_confirms_even_with_diff_body() -> None:
    baseline = _resp(200, json.dumps({"id": 1, "bio": "hello", "owner": "a"}))
    replay = _resp(200, json.dumps({"id": 1, "bio": "RLCANARY-deadbeef changed", "owner": "b"}))
    verdict, confirmed, tokens, _ = eng.classify_variant("identity_b", baseline, replay, anon_protected=True, canary_value="RLCANARY-deadbeef")
    assert (verdict, confirmed) == ("ALLOW", True)
    assert "canary" in tokens


def test_oracle_denies_enforcement_signals() -> None:
    baseline = _resp(200, json.dumps({"id": 1, "text": "x", "owner": "a"}))
    assert eng.classify_variant("identity_b", baseline, _resp(403), anon_protected=True, canary_value="")[0] == "DENY"
    assert eng.classify_variant("identity_b", baseline, _resp(401), anon_protected=True, canary_value="")[0] == "DENY"
    verdict, _, _, diff = eng.classify_variant("identity_b", baseline, _resp(302, location="/login"), anon_protected=True, canary_value="")
    assert (verdict, diff) == ("DENY", "login_redirect")
    assert eng.classify_variant("identity_b", baseline, _resp(404), anon_protected=True, canary_value="")[0] == "DENY"


def test_oracle_queues_ambiguous_and_transport() -> None:
    baseline = _resp(200, json.dumps({"id": 1, "text": "x", "owner": "a"}))
    # same skeleton, different values -> queued (never a confirmed finding)
    pending = eng.classify_variant("identity_b", baseline, _resp(200, json.dumps({"id": 7, "text": "y", "owner": "b"})), anon_protected=True, canary_value="")
    assert pending[0] == "ALLOW" and pending[1] is False
    assert eng.classify_variant("identity_b", baseline, _resp(500), anon_protected=True, canary_value="")[0] == "PENDING"
    assert eng.classify_variant("identity_b", baseline, {"status": 0, "error": "ConnectError", "body": "", "headers": {}, "location": ""}, anon_protected=True, canary_value="")[0] == "PENDING"


def test_oracle_public_control_is_never_a_finding() -> None:
    body = json.dumps({"theme": "dark", "flags": ["beta"]})
    baseline, replay = _resp(200, body), _resp(200, body)
    # anonymous sees the exact same data-bearing body -> public endpoint, unconfirmed
    verdict, confirmed, _, diff = eng.classify_variant("anon", baseline, replay, anon_protected=False, canary_value="")
    assert (verdict, confirmed) == ("ALLOW", False)
    assert "public" in diff
    # Account-B sees the same body but anonymous is NOT protected -> also not a BOLA
    verdict, confirmed, _, _ = eng.classify_variant("identity_b", baseline, replay, anon_protected=False, canary_value="")
    assert (verdict, confirmed) == ("ALLOW", False)


def test_envelope_ack_bodies_are_not_data_bearing() -> None:
    assert not eng._data_bearing(_resp(200, json.dumps({"ok": True})))
    assert not eng._data_bearing(_resp(200, json.dumps({"status": "ok"})))
    assert eng._data_bearing(_resp(200, json.dumps({"id": 1, "text": "x", "owner": "a"})))


# ------------------------------------------------------------------ unit: rails


def test_rate_budget_hard_cap() -> None:
    budget = eng.RateBudget(rps=1000.0, budget_s=0, max_requests=3)
    assert all(budget.allow() for _ in range(1))
    for _ in range(3):
        budget.pace()
    assert not budget.allow()


def test_storm_guard_trips_on_repeated_401_not_403() -> None:
    guard = eng.StormGuard(threshold=3)
    for _ in range(3):
        guard.record(403, "", True)
    assert not guard.tripped  # 403 is a legitimate authorization DENY
    for _ in range(3):
        guard.record(401, "", True)
    assert guard.tripped
    guard2 = eng.StormGuard(threshold=3)
    for _ in range(5):
        guard2.record(401, "", False)  # anonymous replays must never signal session death
    assert not guard2.tripped


# ------------------------------------------------------------------ memory + wiring


def test_authz_matrix_crud_roundtrip(tmp_path: Path) -> None:
    from harness.core.memory import MissionStore

    store = MissionStore(tmp_path)
    store.create_mission(mission_id="m1", prompt="p", target="https://x.test")
    store.upsert_authz_matrix_row("m1", endpoint_template="GET /api/notes/{id}", variant="identity_b",
                                  baseline_status=200, replay_status=200, verdict="ALLOW",
                                  diff_summary="data_match", evidence_ids=["artifact:artifacts/authz/a1.json"],
                                  cls="BOLA", confidence="confirmed")
    # upsert refreshes the same (template, variant) row instead of duplicating
    store.upsert_authz_matrix_row("m1", endpoint_template="GET /api/notes/{id}", variant="identity_b",
                                  baseline_status=200, replay_status=500, verdict="PENDING",
                                  diff_summary="server_error_500", evidence_ids=[], cls="BOLA", confidence="pending")
    store.upsert_authz_matrix_row("m1", endpoint_template="GET /api/notes/{id}", variant="anon",
                                  baseline_status=200, replay_status=401, verdict="DENY",
                                  diff_summary="auth_enforced_401", evidence_ids=[], cls="", confidence="deny")
    rows = store.list_authz_matrix("m1")
    assert len(rows) == 2
    row = next(r for r in rows if r["variant"] == "identity_b")
    assert row["verdict"] == "PENDING" and row["replay_status"] == 500
    assert row["evidence_ids"] == []  # refreshed row replaces evidence references
    assert store.list_authz_matrix("m1", verdict="DENY")[0]["variant"] == "anon"
    assert store.count_authz_matrix("m1") == {"PENDING": 1, "DENY": 1}
    with pytest.raises(ValueError):
        store.upsert_authz_matrix_row("m1", endpoint_template="X /x", variant="v", baseline_status=0,
                                      replay_status=0, verdict="MAYBE", diff_summary="", evidence_ids=[])
    assert store.delete_authz_matrix("m1") == 2


def test_registry_catalog_and_adapter_wiring() -> None:
    from harness.adapters.registry import AdapterRegistry
    from harness.core.attack_catalog import ATTACK_TYPE_SPECS, TOOL_SPECS

    reg = AdapterRegistry()
    adapter = reg.get("autorize_engine")
    assert adapter.module == "harness.tools.autorize_engine"
    assert reg.get("idor_matrix") is adapter  # planner alias resolves to the same adapter

    cmd, _env = adapter.build_command(
        "https://x.test", ["--mode", "matrix", "--allow-write", "--variants", "identity_b,anon", "--bogus", "x"]
    )
    assert cmd[1:3] == ["-m", "harness.tools.autorize_engine"]
    assert cmd[cmd.index("--mode") + 1] == "run"  # invented mode alias normalized
    assert "--allow-write" in cmd and "--variants" in cmd
    assert "--bogus" not in cmd
    assert cmd[-1] == "https://x.test"

    spec = next(t for t in TOOL_SPECS if t["tool"] == "autorize_engine")
    assert spec["always_builtin"] is True and spec["kind"] == "native_probe"
    for atk in ATTACK_TYPE_SPECS:
        if atk["id"] in ("auth_bola_idor", "business_logic_tier"):
            assert "autorize_engine" in atk["tools"]


# ------------------------------------------------------------------ verifier gates


def _tool_result(target: str = "https://x.test") -> StructuredToolResult:
    return StructuredToolResult(tool_name="autorize_engine", target=target, args=[], exit_code=0,
                                duration_s=1.0, raw_stdout="{}", raw_stderr="")


def test_verifier_gates_accept_engine_candidates() -> None:
    v = DeterministicVerifier()
    res = _tool_result()
    bola = {"verifier_type": "bola_cross_identity_diff", "title": "BOLA via matrix", "affected_asset": "https://x.test/api/notes/1",
            "owner_status": 200, "attacker_status": 200, "unauth_status": 401, "similarity": 1.0, "proof_summary": "data_match"}
    assert v.verify_candidate(bola, res).tier == FindingTier.TIER_A
    ma = {"verifier_type": "mass_assignment_readback", "title": "MA via matrix", "affected_asset": "https://x.test/api/me",
          "parameter": "role,tier", "readback_confirmed": True, "proof_summary": "state_change"}
    assert v.verify_candidate(ma, res).tier == FindingTier.TIER_A
    assert v.verify_candidate(dict(ma, readback_confirmed=False), res) is None
    auth = {"verifier_type": "http_auth_bypass_diff", "title": "missing auth", "affected_asset": "https://x.test/api/admin/users",
            "unauth_status": 200, "verified_access": True, "proof_summary": "anon allowed"}
    assert v.verify_candidate(auth, res).tier == FindingTier.TIER_A


# ------------------------------------------------------------------ integration: lab app


def _register(base: str, email: str) -> str:
    r = httpx.post(f"{base}/api/auth/register", json={"email": email, "password": "***"}, timeout=10)
    assert r.status_code in (201, 200), r.text
    return r.json()["token"]


@pytest.fixture()
def lab(monkeypatch):
    from tests import lab_auth_app

    srv = lab_auth_app.serve(0)
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    tag = uuid.uuid4().hex[:8]
    monkeypatch.setenv("BH_AUTH_TOKEN_A", _register(base, f"az-a-{tag}@lab.test"))
    monkeypatch.setenv("BH_AUTH_TOKEN_B", _register(base, f"az-b-{tag}@lab.test"))
    monkeypatch.delenv("BH_AUTH_TOKEN_SCHEME", raising=False)
    yield base
    srv.shutdown()


def _templates_file(tmp_path: Path, base: str, entries: list[dict]) -> str:
    path = tmp_path / "templates.json"
    path.write_text(json.dumps([dict(e, url=e["url"] if "://" in e["url"] else f"{base}{e['url']}") for e in entries]))
    return str(path)


def test_no_identity_and_no_templates_short_circuit(tmp_path, monkeypatch) -> None:
    for suffix in ("A", "B"):
        monkeypatch.delenv(f"BH_AUTH_TOKEN_{suffix}", raising=False)
        monkeypatch.delenv(f"BH_AUTH_USER_{suffix}", raising=False)
        monkeypatch.delenv(f"BH_AUTH_PASS_{suffix}", raising=False)
    out = eng.run_matrix(_args("https://no-identity.test"))
    assert out["signals"]["reason"] == "no_identity"
    assert out["candidate_findings"] == []

    monkeypatch.setenv("BH_AUTH_TOKEN_A", "tok-a")
    empty = tmp_path / "empty.json"
    empty.write_text("[]")
    out = eng.run_matrix(_args("https://no-identity.test", "--templates-file", str(empty)))
    assert out["signals"]["reason"] == "no_templates"


def test_full_matrix_against_vulnerable_lab(lab, tmp_path) -> None:
    base = lab
    tf = _templates_file(tmp_path, base, [
        {"method": "GET", "url": "/api/notes/1"},      # BOLA (owned by A)
        {"method": "GET", "url": "/api/public-config"},  # public control: never a finding
        {"method": "GET", "url": "/api/health"},         # ack envelope: never data-bearing
        {"method": "GET", "url": "/api/does-not-exist"},  # baseline not A-allowed -> excluded
    ])
    out = eng.run_matrix(_args(base, "--templates-file", tf))
    signals = out["signals"]

    findings = out["candidate_findings"]
    assert len(findings) == 1, (findings, signals["verdict_counts"])
    finding = findings[0]
    assert finding["verifier_type"] == "bola_cross_identity_diff"
    assert finding["endpoint_template"] == "GET /api/notes/{id}"
    assert "/api/notes/1" in finding["affected_asset"]
    assert finding["owner_status"] == 200 and finding["attacker_status"] == 200
    assert finding["similarity"] >= 0.92 and finding["unauth_status"] == 401
    assert "data_match" in finding["evidence_tokens"]

    # zero false positives: public + ack-envelope endpoints yield no candidates
    assert all("/public-config" not in c["affected_asset"] and "/health" not in c["affected_asset"] for c in findings)
    assert signals["baseline_not_allowed"] == ["GET /api/does-not-exist"]
    assert "identity_b" in signals["variants_run"] and "path_dotdot" in signals["variants_run"]
    assert signals["verdict_counts"]["DENY"] >= 6  # anon 401s + header-override 401s + path-mutation 404s
    assert signals["allow_write"] is False

    # tokens never leave the engine (fingerprints only)
    assert "tok-" not in json.dumps(out)
    # read-only default: no unsafe replays happened without --allow-write
    assert "ma_self" not in signals["variants_run"] and "method_swap" not in signals["variants_run"]


def test_mass_assignment_canary_and_readback(lab, tmp_path) -> None:
    base = lab
    tf = _templates_file(tmp_path, base, [
        {"method": "PATCH", "url": "/api/me", "body": json.dumps({"name": "orig-name"})},
    ])
    out = eng.run_matrix(_args(base, "--templates-file", tf, "--allow-write"))
    signals = out["signals"]

    assert signals["canary"]["seeded"] is True  # unique marker written into A's own profile first
    ma = [c for c in out["candidate_findings"] if c["verifier_type"] == "mass_assignment_readback"]
    assert len(ma) == 1, out["candidate_findings"]
    assert ma[0]["readback_confirmed"] is True
    assert "role" in ma[0]["parameter"] and "tier" in ma[0]["parameter"]
    assert ma[0]["evidence_tokens"] == ["state_change"]  # write status alone is never trusted
    assert out["candidate_findings"] == ma  # own-profile replays produce no other classes
    assert "ma_self" in signals["variants_run"] and "ma_b" in signals["variants_run"]
    assert "tok-" not in json.dumps(out)


def test_matrix_routes_through_shared_transport(lab, tmp_path, monkeypatch, capsys) -> None:
    """Spec §2/§11: with REDLOOM_HTTP_REPLAY_ENABLED=1 every matrix send must go through the
    TASK-15 shared transport (egress policy + broker + immutable evidence), never the direct client."""
    from harness.core.memory import MissionStore
    from harness.models import Allowlist

    base = lab
    md = tmp_path / "mission-t"
    MissionStore(md).create_mission(mission_id="m-t", prompt="p", target=base)
    (md / "allowlist.json").write_text(
        Allowlist(mission_id="m-t", urls=[base], hosts=["127.0.0.1"], max_rps=50).model_dump_json())
    tf = _templates_file(tmp_path, base, [{"method": "GET", "url": "/api/public-config"}])
    monkeypatch.setenv("REDLOOM_HTTP_REPLAY_ENABLED", "1")
    monkeypatch.setenv("REDLOOM_HTTP_PROGRAM_KEY", "test-program")
    rc = eng.main([base, "--mission-dir", str(md), "--mission-id", "m-t", "--templates-file", tf,
                   "--rps", "50", "--state-file", "/nonexistent/az-state.json"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["signals"]["transport"] == "http_replay"
    rows = MissionStore(md).list_http_replays("m-t")
    assert rows and all(r.get("source") == "autorize_engine" for r in rows)


def test_matrix_persistence_status_and_recheck(lab, tmp_path) -> None:
    from harness.core.memory import MissionStore

    base = lab
    md = tmp_path / "mission"
    store = MissionStore(md)
    store.create_mission(mission_id="m-az", prompt="p", target=base)
    tf = _templates_file(tmp_path, base, [
        {"method": "GET", "url": "/api/notes/1"},
        {"method": "GET", "url": "/api/public-config"},
    ])
    out = eng.run_matrix(_args(base, "--templates-file", tf, "--mission-dir", str(md), "--mission-id", "m-az"))

    rows = store.list_authz_matrix("m-az")
    assert len(rows) >= 12  # both templates fully replayed (8 variants each, dedupe by template)
    assert {r["verdict"] for r in rows} >= {"ALLOW", "DENY"}
    assert any(r["class"] == "BOLA" and r["verdict"] == "ALLOW" and r["confidence"] == "confirmed" for r in rows)
    assert any(r["variant"] == "anon" and r["verdict"] == "DENY" for r in rows)

    # confirmed candidates flow into the findings table
    assert any(f["verifier_type"] == "bola_cross_identity_diff" for f in store.list_findings("m-az"))

    # evidence artifacts exist and hold fingerprints, never live tokens
    arts = sorted((md / "artifacts" / "authz").glob("*.json"))
    assert arts
    blob = "\n".join(p.read_text() for p in arts)
    assert "fingerprint" in blob and "tok-" not in blob
    bola_rows = [r for r in rows if r["class"] == "BOLA" and r["verdict"] == "ALLOW"]
    assert any(any(str(e).startswith("artifact:") for e in r["evidence_ids"]) for r in bola_rows)

    # queue one PENDING row WITHOUT artifact (stays queued) and one WITH a usable
    # baseline excerpt (recheck resolves it to a confirmed ALLOW + finding).
    note1_body = json.dumps({"id": 1, "text": "ALPHA-secret-note-7f3c", "owner": "a", "created_at": "2025-05-05T10:00:00Z"})
    art = md / "artifacts" / "authz" / "recheck-seed.json"
    art.write_text(json.dumps({"format_version": 2, "request": {"method": "GET", "url": f"{base}/api/notes/1",
                                                                 "headers": {}, "body": None, "auth_slot": "account_b"},
                               "baseline": {"body_excerpt": note1_body}}))
    store.upsert_authz_matrix_row("m-az", endpoint_template="GET /api/notes/{id}", variant="path_dotdot",
                                  baseline_status=200, replay_status=0, verdict="PENDING", diff_summary="queued",
                                  evidence_ids=[], cls="BOLA", confidence="pending")
    store.upsert_authz_matrix_row("m-az", endpoint_template="GET /api/notes/{id}", variant="path_dot",
                                  baseline_status=200, replay_status=0, verdict="PENDING", diff_summary="queued",
                                  evidence_ids=[f"artifact:artifacts/authz/{art.name}"], cls="BOLA", confidence="pending")

    st = eng.mode_status(_args(base, "--mission-dir", str(md), "--mission-id", "m-az"))
    assert st["signals"]["pending_rows"] == 2

    rc = eng.mode_recheck(_args(base, "--mission-dir", str(md), "--mission-id", "m-az"))
    assert rc["signals"]["pending_rows"] == 2
    assert rc["signals"]["requests"] == 1  # only the artifact-backed row is replayable
    assert rc["signals"]["verdict_counts"]["ALLOW"] == 1
    assert rc["signals"]["verdict_counts"]["still_pending"] == 1
    assert rc["signals"]["verdict_counts"]["needs_recapture"] == 1  # artifact-less row is never re-sent blind
    assert len(rc["candidate_findings"]) == 1
    assert rc["candidate_findings"][0]["verifier_type"] == "bola_cross_identity_diff"

    after = {r["variant"]: r for r in store.list_authz_matrix("m-az") if r["verdict"] == "PENDING"}
    assert set(after) == {"path_dotdot"}  # only the unresolvable row stays in the pending queue
    resolved = next(r for r in store.list_authz_matrix("m-az") if r["variant"] == "path_dot")
    assert resolved["verdict"] == "ALLOW" and resolved["confidence"] == "confirmed"
    assert out["signals"]["verdict_counts"]["ALLOW"] >= 2


# ------------------------------------------------- regression: review fixes (PR #51 review lane)


def test_readonly_mode_never_sends_unsafe_methods(lab, tmp_path, monkeypatch) -> None:
    """H-1: a captured PATCH must not be re-sent as PATCH (or any unsafe verb)
    without --allow-write; the baseline degrades to the GET-derived variant."""
    base = lab
    tf = _templates_file(tmp_path, base, [
        {"method": "PATCH", "url": "/api/me", "body": json.dumps({"name": "x"})},
    ])
    sent: list[str] = []
    real_send = eng._send

    def spy(client, method, url, headers, body, budget):
        sent.append(str(method).upper())
        return real_send(client, method, url, headers, body, budget)

    monkeypatch.setattr(eng, "_send", spy)
    out = eng.run_matrix(_args(base, "--templates-file", tf))
    assert not ({'POST', 'PUT', 'PATCH', 'DELETE'} & set(sent)), sent
    assert "GET" in sent  # baseline still exercised, as a safe GET
    assert out["signals"]["allow_write"] is False


def test_templates_outside_target_origin_are_skipped(lab, tmp_path, monkeypatch) -> None:
    """M-3: replay scope rail — templates whose host is not the target origin
    are never replayed (full scope allowlist lands with TASK-15)."""
    base = lab
    tf = tmp_path / "templates.json"
    tf.write_text(json.dumps([
        {"method": "GET", "url": f"{base}/api/notes/1"},
        {"method": "GET", "url": "https://third-party-analytics.example/collect/42"},
    ]))
    urls: list[str] = []
    real_send = eng._send

    def spy(client, method, url, headers, body, budget):
        urls.append(str(url))
        return real_send(client, method, url, headers, body, budget)

    monkeypatch.setattr(eng, "_send", spy)
    out = eng.run_matrix(_args(base, "--templates-file", str(tf)))
    assert out["signals"]["templates_out_of_scope"] == 1
    assert all("third-party-analytics.example" not in u for u in urls)
    assert all("third-party-analytics.example" not in c["affected_asset"] for c in out["candidate_findings"])
