"""Tier-1 2026 AI-agent attack capability: adapters, planner wiring, probes, verifier mapping,
and the binary-availability efficiency gate (no iteration burned on missing tools)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from harness.adapters.registry import AdapterRegistry
from harness.models import FindingTier, RiskLevel


def test_tier1_layers_areas_and_adapters_registered() -> None:
    from harness.core.autoresearch import ALL_ASSESSMENT_LAYERS
    from harness.core.coverage import AREA_CATALOG
    from harness.core.planner import TECHNIQUE_TIERS

    reg = AdapterRegistry()
    for tool in ("surface_intel", "side_door_probe", "api_exhaustion", "http_probe"):
        assert reg.get(tool).binary_available(), f"{tool} must always be available"
    for mode in ("ct_logs", "origin_exposure", "baas_mining", "subdomain_sweep", "side_door", "exhaustion"):
        assert reg.get(mode) is not None  # aliases expose probe modes as selectable tools

    for layer in ("surface_exposure", "side_door", "api_exhaustion"):
        assert layer in ALL_ASSESSMENT_LAYERS
        assert layer in TECHNIQUE_TIERS and len(TECHNIQUE_TIERS[layer]) >= 3

    areas = {a.area_key: a for a in AREA_CATALOG}
    for key, layer in (("subdomain-exposure", "surface_exposure"), ("side-door-portals", "side_door"),
                       ("api-exhaustion", "api_exhaustion")):
        assert key in areas and areas[key].layer == layer


def test_pen_test_app_seed_includes_tier1_hypotheses(tmp_path: Path) -> None:
    from harness.core.coverage import CoverageMatrix
    from harness.core.memory import MissionStore
    from harness.core.planner import HypothesisPlanner

    store = MissionStore(tmp_path)
    store.create_mission(mission_id="m-t1", prompt="/pen-test-app", target="https://app.example.com",
                         command_type="pen-test-app")
    CoverageMatrix(store).initialize("m-t1", target_kind="url", command_type="pen-test-app")
    planner = HypothesisPlanner(store, AdapterRegistry())
    created = planner.seed_initial_hypotheses("m-t1", command_type="pen-test-app", target="https://app.example.com")
    assert len(created) >= 5
    layers = {h["layer"] for h in store.list_hypotheses("m-t1")}
    assert {"surface_exposure", "side_door", "api_exhaustion"} <= layers


def test_parent_domain_guessing() -> None:
    from harness.tools.tier1_surface import _parent_domain

    assert _parent_domain("https://app.intothecryptoverse.com/path?x=1") == "intothecryptoverse.com"
    assert _parent_domain("grafana.intothecryptoverse.com") == "intothecryptoverse.com"
    assert _parent_domain("www.gov.uk") == "www.gov.uk"  # gov.uk is the suffix; www is the registrable label
    assert _parent_domain("api.team.bhs.gov.uk") == "bhs.gov.uk"
    assert _parent_domain("http://localhost:8080") == "localhost"


class FakeResponse:
    def __init__(self, status_code=200, text="", headers=None, url="http://fake/"):
        self.status_code = status_code
        self.text = text
        self.headers = headers or {}
        self.url = url

    def json(self):
        return json.loads(self.text)


class FakeClient:
    def __init__(self, routes=None, posts=None):
        self.routes = routes or {}
        self.posts = posts or {}
        self.gets: list[str] = []

    def get(self, url, **kwargs):
        self.gets.append(url)
        for pat, resp in self.routes.items():
            if pat in url:
                return resp if isinstance(resp, FakeResponse) else FakeResponse(*resp)
        return FakeResponse(404, "not found")

    def post(self, url, **kwargs):
        for pat, resp in self.posts.items():
            if pat in url:
                return resp if isinstance(resp, FakeResponse) else FakeResponse(*resp)
        return FakeResponse(404, "not found")


def test_ct_logs_finds_shadow_subdomains() -> None:
    from harness.tools import tier1_surface

    rows = json.dumps([
        {"name_value": "*.dev.intothecryptoverse.com"},
        {"name_value": "admin.intothecryptoverse.com\napi.intothecryptoverse.com"},
        {"name_value": "www.intothecryptoverse.com"},
    ])
    client = FakeClient({"/crt.sh": (200, rows)})
    out = tier1_surface.mode_ct_logs("https://app.intothecryptoverse.com", client, timeout_s=5)
    assert out["signals"]["subdomains_total"] >= 3
    assert any("dev" in s or "admin" in s for s in out["signals"]["subdomains_suspect"])
    assert out["candidate_findings"] and out["candidate_findings"][0]["verifier_type"] == "exposed_port_or_service"


def test_origin_exposure_flags_true_bypass_but_not_edge_platform(monkeypatch) -> None:
    from harness.tools import tier1_surface

    class StubIpClient:
        def __init__(self, resp):
            self.resp = resp

        def get(self, url, **kwargs):
            return self.resp

        def close(self):
            pass

    monkeypatch.setattr(tier1_surface, "_fetch_cdn_cidrs", lambda client: ["1.2.3.0/24"])
    edge = FakeResponse(200, "", {"server": "cloudflare", "cf-ray": "abc"})

    # Case 1: IP inside CDN ranges -> no finding.
    monkeypatch.setattr(tier1_surface, "_resolve", lambda host: ["1.2.3.4"])
    monkeypatch.setattr("httpx.Client", lambda **kw: StubIpClient(edge))
    out = tier1_surface.mode_origin_exposure("https://app.example.com", FakeClient({"app.example": edge}), timeout_s=5)
    assert out["candidate_findings"] == []

    # Case 2: IP outside ranges answering without CDN identity behind a CDN-fronted edge -> HIGH.
    direct = FakeResponse(200, "origin", {"server": "nginx"})
    monkeypatch.setattr(tier1_surface, "_resolve", lambda host: ["9.9.9.9"])
    monkeypatch.setattr("httpx.Client", lambda **kw: StubIpClient(direct))

    class HostAwareClient(FakeClient):
        def get(self, url, **kwargs):
            self.gets.append(url)
            return direct if "9.9.9.9" in url else edge

    out = tier1_surface.mode_origin_exposure("https://app.example.com", HostAwareClient(), timeout_s=5)
    assert len(out["candidate_findings"]) == 1
    assert out["candidate_findings"][0]["severity"] == "HIGH"

    # Case 3: Vercel-style edge identity -> NOT flagged (guards the false positive seen live).
    monkeypatch.setattr(tier1_surface, "_resolve", lambda host: ["216.150.16.129"])
    monkeypatch.setattr(tier1_surface, "_fetch_cdn_cidrs", lambda client: ["216.150.16.0/24"])
    vercel = FakeResponse(200, "", {"server": "Vercel"})
    monkeypatch.setattr("httpx.Client", lambda **kw: StubIpClient(vercel))
    out = tier1_surface.mode_origin_exposure("https://app.example.com", FakeClient({"x": vercel}), timeout_s=5)
    assert out["candidate_findings"] == []


def test_baas_mining_produces_tier_a_verifiable_candidate() -> None:
    from harness.core.verifiers import DeterministicVerifier
    from harness.models import StructuredToolResult
    from harness.tools import tier1_surface

    anon = "eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoiYW5vbiJ9.signaturesegmentaaaaaaaaaaaaaaaaaaaaaaa"
    html = '<script src="/assets/app.js"></script><title>App</title>'
    js = f"const url='https://projref12345.supabase.co'; const key='{anon}';"
    client = FakeClient({
        "app.example.com/assets/app.js": (200, js),
        "app.example.com": (200, html),
        "projref12345.supabase.co/rest/v1/": (200, '{"data":[]}'),
    })
    out = tier1_surface.mode_baas_mining("https://app.example.com", client, timeout_s=5)
    assert "projref12345" in out["signals"]["supabase_projects"]
    cand = next(f for f in out["candidate_findings"] if f["verifier_type"] == "http_auth_bypass_diff")
    result = StructuredToolResult(tool_name="surface_intel", target="https://app.example.com", args=[],
                                  exit_code=0, duration_s=1.0)
    finding = DeterministicVerifier().verify_candidate(cand, result, hypothesis_id=1, try_id=1)
    assert finding is not None and finding.tier == FindingTier.TIER_A


def test_exhaustion_detects_unbounded_and_enforced(monkeypatch) -> None:
    from harness.tools import tier1_surface

    monkeypatch.setattr(tier1_surface.time, "sleep", lambda s: None)
    client = FakeClient({"slow.example": (200, "{}")})
    out = tier1_surface.mode_exhaustion("https://slow.example.com", client, timeout_s=5,
                                        endpoints=["https://slow.example.com/api/generate"])
    assert any("no visible quota" in f["title"] for f in out["candidate_findings"])

    limited = FakeClient({"busy.example": (429, "", {"retry-after": "30"})})
    out2 = tier1_surface.mode_exhaustion("https://busy.example.com", limited, timeout_s=5,
                                         endpoints=["https://busy.example.com/api/chat"])
    assert any("Rate limit enforced" in f["title"] for f in out2["candidate_findings"])


def test_side_door_flags_panel_and_open_registration() -> None:
    from harness.tools import tier1_surface

    panel = FakeResponse(200, "<html><title>Grafana</title>grafana login</html>")
    reg = FakeResponse(200, "<form>password Create account</form>")

    class PanelClient(FakeClient):
        def get(self, url, **kwargs):
            self.gets.append(url)
            if url.endswith("/login") and "grafana.example" in url:
                return panel
            if url.endswith("/register"):
                return reg
            return FakeResponse(404, "")

    out = tier1_surface.mode_side_door("https://app.example.com", PanelClient(), timeout_s=5,
                                       extra_hosts=["grafana.example.com"])
    titles = [f["title"] for f in out["candidate_findings"]]
    assert any("Grafana" in t for t in titles)
    assert any("self-registration" in t for t in titles)


def test_planner_skips_missing_binaries_and_fallbacks_stay_unique(tmp_path: Path) -> None:
    from harness.adapters.base import ToolAdapter
    from harness.core.memory import MissionStore
    from harness.core.planner import HypothesisPlanner, TECHNIQUE_TIERS
    from harness.core.runner import compute_command_hash

    class GhostAdapter(ToolAdapter):
        name = "ghost_tool"
        aliases = ("ghost_layer_tool",)
        layer = "ghost_layer"
        default_risk = RiskLevel.LOW
        binary_name = "definitely-not-installed-xyz"

        def build_command(self, target, args, *, tools_root=None, env_overrides=None):
            return ["definitely-not-installed-xyz", *args], {}

        def parse_output(self, **kwargs):
            raise NotImplementedError

    class PresentAdapter(GhostAdapter):
        name = "real_tool"
        aliases = ()
        binary_name = "python3"

    reg = AdapterRegistry()
    reg.register(GhostAdapter())
    reg.register(PresentAdapter())
    # Route the ghost layer through the variation machinery deterministically.
    TECHNIQUE_TIERS["ghost_layer"] = [("ghost_tool", ["--fast"], RiskLevel.LOW, "ghost probe")]
    try:
        store = MissionStore(tmp_path)
        planner = HypothesisPlanner(store, reg, check_tool_availability=True)
        assert planner._tool_available("real_tool") is True
        assert planner._tool_available("ghost_tool") is False
        planner_off = HypothesisPlanner(store, reg, check_tool_availability=False)
        assert planner_off._tool_available("ghost_tool") is True  # lab executors emulate installs

        hyp = {"id": 1, "layer": "ghost_layer", "component": "area-ghost", "title": "t", "tier": 1, "rationale": ""}
        variation = planner._variation_candidates(hypothesis=hyp, target="http://x", past_tries=[],
                                                  lessons=[], mission_id="m-x", limit=5)
        assert variation == []  # ghost binary missing -> zero candidates, no wasted iteration
        action = planner._deterministic_plan(hyp, "http://x", [], [])
        assert action.tool == "http_probe"  # always-available fallback

        # Fallback uniqueness across components (novelty-gate collision guard).
        hyp_a = {"id": 2, "layer": "ghost_layer", "component": "area-ghost-a", "title": "t", "tier": 1, "rationale": ""}
        hyp_b = {"id": 3, "layer": "ghost_layer", "component": "area-ghost-b", "title": "t", "tier": 1, "rationale": ""}
        a = planner._deterministic_plan(hyp_a, "http://x", [], [])
        b = planner._deterministic_plan(hyp_b, "http://x", [], [])
        assert compute_command_hash(a.tool, a.target, a.args) != compute_command_hash(b.tool, b.target, b.args)
    finally:
        TECHNIQUE_TIERS.pop("ghost_layer", None)


def test_origin_exposure_requires_cdn_edge_baseline(monkeypatch) -> None:
    """Reviewer M3 regression: without CDN markers at the edge, direct answers must NOT
    flag HIGH (plain hosting answers directly), and IPv6 literals must be bracketed."""
    from harness.tools import tier1_surface

    monkeypatch.setattr(tier1_surface, "_fetch_cdn_cidrs", lambda client: ["1.2.3.0/24"])
    monkeypatch.setattr(tier1_surface, "_resolve", lambda host: ["2001:db8::1"])

    seen_urls: list[str] = []

    class SpyIpClient:
        def get(self, url, **kwargs):
            seen_urls.append(url)
            return FakeResponse(200, "", {"server": "nginx"})

        def close(self):
            pass

    monkeypatch.setattr("httpx.Client", lambda **kw: SpyIpClient())
    nginx_edge = FakeResponse(200, "", {"server": "nginx"})  # no CDN markers at all
    out = tier1_surface.mode_origin_exposure("https://app.example.com", FakeClient({"app.example": nginx_edge}),
                                             timeout_s=5)
    assert out["candidate_findings"] == []  # no false-positive HIGH without CDN evidence
    assert "inconclusive" in out["signals"].get("note", "")
    assert any("[2001:db8::1]" in u for u in seen_urls)  # IPv6 bracketed


def test_ct_logs_suffix_boundary() -> None:
    from harness.tools import tier1_surface

    rows = json.dumps([
        {"name_value": "admin.intothecryptoverse.com"},
        {"name_value": "evilintothecryptoverse.com"},  # suffix without dot boundary -> excluded
    ])
    out = tier1_surface.mode_ct_logs("https://app.intothecryptoverse.com", FakeClient({"/crt.sh": (200, rows)}),
                                     timeout_s=5)
    assert "evilintothecryptoverse.com" not in out["signals"]["subdomains_exposed_names"]
    assert out["signals"]["subdomains_total"] == 1


def test_ct_logs_and_sweep_skip_paas_suffix_targets() -> None:
    """Reviewer M4: *.github.io-style targets must not trigger third-party fan-out."""
    from harness.tools import tier1_surface

    probe = FakeClient()
    out = tier1_surface.mode_ct_logs("https://user.github.io/app", probe, timeout_s=5)
    assert out["signals"].get("skipped") is True
    assert out["candidate_findings"] == [] and probe.gets == []

    probe = FakeClient()
    out = tier1_surface.mode_subdomain_sweep("https://user.github.io/app", probe, timeout_s=5)
    assert out["signals"].get("skipped") is True
    assert probe.gets == []  # no HTTP requests burned


def test_side_door_and_sweep_filter_out_of_scope_extra_hosts() -> None:
    from harness.tools import tier1_surface

    out = tier1_surface.mode_side_door("https://app.example.com", FakeClient(), timeout_s=5,
                                       extra_hosts=["cdn.evilthirdparty.com"])
    assert out["signals"]["skipped_out_of_scope_hosts"] == ["cdn.evilthirdparty.com"]
    assert all("evilthirdparty" not in h for h in out["signals"]["hosts"])


def test_exhaustion_respects_deadline_and_emits_partial_results(monkeypatch) -> None:
    """Reviewer M1: a burst that hits the work budget still returns findings, not a killed run."""
    from harness.tools import tier1_surface

    monkeypatch.setattr(tier1_surface.time, "sleep", lambda s: None)
    monkeypatch.setattr(tier1_surface.time, "monotonic", lambda: 1_000.0)
    client = FakeClient({"slow.example": (200, "{}")})
    out = tier1_surface.mode_exhaustion("https://slow.example.com", client, timeout_s=5,
                                        endpoints=["https://slow.example.com/api/generate",
                                                   "https://slow.example.com/api/chat"],
                                        deadline=999.0)  # already expired
    assert out["signals"].get("deadline_partial") is True
    assert out["signals"]["burst_results"] == {}  # clean partial output, not a crash
