from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest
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


def test_live_reflections_warnings_and_mission_outcome() -> None:
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node.js is required to exercise the chat WebSocket handler")
    script = r"""
const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const vm = require("node:vm");
const app = readFileSync(process.argv[1], "utf8").split("\ninitWorkspaceResizer();")[0];
const chat = [];
const stream = {
  appendChild(element) { chat.push(element); },
  scrollTop: 0,
  scrollHeight: 0,
  clientHeight: 0,
};
let ws;
const context = vm.createContext({
  chat,
  assert,
  document: {
    getElementById: (id) => id === "chat-stream" ? stream : null,
    createElement() {
      const body = {};
      return { querySelector: () => body };
    },
  },
  location: { protocol: "http:", host: "localhost" },
  WebSocket: class { constructor() { ws = this; } },
});
vm.runInContext(app + `
  updateActivityBadges = renderThoughtTicker = renderActivityFeed = () => {};
  connectWS();
`, context);
function reflection(mission, step, question) {
  ws.onmessage({ data: JSON.stringify({
    type: "self_reflection",
    payload: {
      mission_id: mission,
      step_num: step,
      trigger: "review",
      assessment: "Progress reviewed.",
      issues_detected: ["Awaiting confirmation"],
      operator_question: question,
    },
  }) });
}
reflection("mission-a", 9, "Have you finished reviewing?");
reflection("mission-a", 15, "Is your review complete?");
reflection("mission-a", 18, "Is your review complete?");
reflection("mission-a", 9, "Have you finished reviewing?");
reflection("mission-a", 21, "");
assert.equal(chat.length, 1);
assert.match(chat[0].querySelector(".chat-md").innerHTML, /Is your review complete/);
reflection("mission-b", 9, "Is your review complete?");
assert.equal(chat.length, 2);
vm.runInContext(`
  assert.equal(activityFeedItems.length, 5);
  assert.match(activityFeedItems[0].title, /review/);
  assert.match(activityFeedItems[0].details, /Progress reviewed/);
  assert.match(activityFeedItems[0].details, /Awaiting confirmation/);
  assert.ok(activityFeedItems.some(item => item.details.includes("Have you finished reviewing?")));
`, context);
const warning = {
  event_id: "warning-1",
  severity: "WARNING",
  event_code: "RAM_YELLOW_PRESSURE",
  message: "Memory is under pressure.",
};
ws.onmessage({ data: JSON.stringify({ type: "event_log", payload: warning }) });
context.warning = warning;
vm.runInContext(`
  renderLoggedEvent(warning);
  assert.equal(activityFeedItems.filter(item => item.title.includes("RAM_YELLOW_PRESSURE")).length, 1);
`, context);
assert.equal(chat.length, 2);
ws.onmessage({ data: JSON.stringify({
  type: "mission_complete",
  payload: { status: "STOPPED", findings_count: 0, tries_count: 34, termination_reason: "operator_stop" },
}) });
assert.equal(chat.length, 3);
assert.match(chat[2].innerHTML, /Operator requested a stop/);
"""
    result = subprocess.run(
        [node, "-e", script, str(STATIC_DIR / "app.js")],
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert result.returncode == 0, result.stderr

