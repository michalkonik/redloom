from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from harness.config import HarnessConfig
from harness.server.app import create_app


STATIC_DIR = Path(__file__).resolve().parent.parent / "harness" / "server" / "static"


def test_ui_consolidated_four_tabs_and_composer_settings() -> None:
    html = (STATIC_DIR / "index.html").read_text(encoding="utf-8")

    # Consolidated 4-tab navigation (Overview, Findings, Activity, Workspace)
    for tab in ('data-tab="overview"', 'data-tab="findings"', 'data-tab="activity"', 'data-tab="workspace"'):
        assert tab in html

    # Modern chat composer with model, context window, autonomy mode, and limits below the input
    assert '<textarea' in html and 'id="prompt-input"' in html
    assert 'id="composer-model-select"' in html
    assert 'id="composer-context-select"' in html
    assert 'id="ctx-bar-fill"' in html
    assert 'id="mode-slider"' in html
    assert 'id="limit-max-hours"' in html
    assert 'id="limit-max-iters"' in html

    # Persistent activity feed & thought ticker (anti-vanishing text)
    assert 'id="thought-ticker"' in html
    assert 'id="btn-freeze-chat"' in html
    assert 'id="btn-pause-feed"' in html
    assert 'id="activity-feed-list"' in html

    # Overview KPI strip & NodeZero/Pentera-inspired telemetry panels
    assert 'id="kpi-verified"' in html
    assert 'id="overview-sev-strip"' in html
    assert 'id="overview-coverage-bars"' in html
    assert 'id="overview-approvals-wrap"' in html

    # Assisted Session Broker (i) info button & popup modal
    assert 'id="btn-sessions-info"' in html
    assert 'id="sessions-info-modal"' in html


def test_ui_css_enforces_overflow_containment() -> None:
    css = (STATIC_DIR / "styles.css").read_text(encoding="utf-8")
    assert ".tool-block-badges" in css
    assert "overflow-wrap: anywhere" in css
    assert "minmax(min(200px, 100%), 1fr)" in css
    assert "minmax(min(260px, 100%), 1fr)" in css
    assert ".msg .chat-md" in css
    assert "flex-shrink: 0;" in css


def test_context_window_api_endpoint(tmp_path: Path) -> None:
    cfg = HarnessConfig()
    cfg.paths.tools_root = str(tmp_path / "tools")
    cfg.paths.missions_dir = str(tmp_path / "missions")
    app = create_app(cfg)

    with TestClient(app) as client:
        resp = client.get("/api/models")
        assert resp.status_code == 200
        data = resp.json()
        assert data["context_window_tokens"] == 65536

        upd = client.post("/api/models/context", json={"context_window_tokens": 131072})
        assert upd.status_code == 200
        assert upd.json()["context_window_tokens"] == 131072

        resp2 = client.get("/api/models")
        assert resp2.json()["context_window_tokens"] == 131072

        bad = client.post("/api/models/context", json={"context_window_tokens": 512})
        assert bad.status_code == 422


def test_ui_chat_activity_findings_separation_of_concerns() -> None:
    """Chat window stays clean (LLM conversation + critical events + settings);
    routine tries/tool runs live exclusively in Activity; Findings focuses on actionable findings."""
    html = (STATIC_DIR / "index.html").read_text(encoding="utf-8")
    js = (STATIC_DIR / "app.js").read_text(encoding="utf-8")

    # Findings toolbar has Low/Info toggle and drops redundant Tools Run counter
    assert 'id="btn-toggle-low-info"' in html
    assert 'id="stat-low-info"' in html
    assert 'id="stat-tools"' not in html

    # renderTryCard and renderChatToolStart/Result push to Activity Feed only, never chat-stream
    try_fn = js.split("function renderTryCard(t)", 1)[1].split("async function openArtifact", 1)[0]
    assert "pushActivityFeedItem" in try_fn
    assert "chat-stream" not in try_fn

    tool_start_fn = js.split("function renderChatToolStart(p)", 1)[1].split("function renderApprovalCard", 1)[0]
    assert "pushActivityFeedItem" in tool_start_fn
    assert "chat-stream" not in tool_start_fn

    # Findings tab no longer renders redundant "Tools Used" log and filters Low/Info by default
    findings_fn = js.split("function renderFindingsDossier()", 1)[1].split("async function loadArchitecture", 1)[0]
    assert "Tools Used (" not in findings_fn
    assert "isActionableSeverity" in findings_fn

    # Chat settings changes (model, context, autonomy mode) and self_reflection questions surface in Chat
    assert "Chat setting updated:" in js
    assert 'msg.type === "self_reflection"' in js
    assert "p.operator_question" in js

