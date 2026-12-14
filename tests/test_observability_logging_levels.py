"""Tests for adjustable DEBUG/INFO logging levels and dual-level LLM decision logging."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from harness.config import HarnessConfig
from harness.core.event_log import EventCategory, EventSeverity, EventLogger, normalize_log_level


def _read(path) -> list[dict[str, Any]]:
    if not Path(path).exists():
        return []
    rows = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


class TestLevelFiltering:
    def test_info_level_drops_debug_records(self, tmp_path):
        path = tmp_path / "events.jsonl"
        ev = EventLogger(path, min_level="INFO")
        ev.debug(EventCategory.TOOL, "TOOL_RESULT_DETAIL", "hidden detail")
        ev.info(EventCategory.TOOL, "TOOL_RESULT", "kept result")
        rows = _read(path)
        codes = [r["event_code"] for r in rows]
        assert "TOOL_RESULT_DETAIL" not in codes
        assert "TOOL_RESULT" in codes
        assert ev.is_debug is False

    def test_debug_level_writes_debug_records(self, tmp_path):
        path = tmp_path / "events.jsonl"
        ev = EventLogger(path, min_level="DEBUG")
        ev.debug(EventCategory.TOOL, "TOOL_RESULT_DETAIL", "visible detail")
        rows = _read(path)
        assert any(r["event_code"] == "TOOL_RESULT_DETAIL" and r["severity"] == "DEBUG" for r in rows)
        assert ev.is_debug is True

    def test_dropped_record_gets_zero_seq_and_no_subscriber_fanout(self, tmp_path):
        ev = EventLogger(tmp_path / "events.jsonl", min_level="INFO")
        seen: list[dict[str, Any]] = []
        ev.subscribe(lambda p: seen.append(p))
        rec = ev.debug(EventCategory.TOOL, "X", "dropped")
        assert rec.seq == 0
        assert seen == []
        info_rec = ev.info(EventCategory.TOOL, "Y", "kept")
        assert info_rec.seq > 0
        assert len(seen) == 1

    def test_invalid_level_rejected(self, tmp_path):
        with pytest.raises(ValueError):
            EventLogger(tmp_path / "events.jsonl", min_level="TRACE")
        with pytest.raises(ValueError):
            HarnessConfig.model_validate({"logging": {"level": "WARN"}})
        assert normalize_log_level(" debug ") == "DEBUG"


class TestConfig:
    def test_default_is_info(self):
        cfg = HarnessConfig()
        assert cfg.logging.level == "INFO"
        assert cfg.logging.console is True
        assert cfg.logging.debug_detail_max_chars == 4000

    def test_debug_level_accepted(self):
        cfg = HarnessConfig.model_validate({"logging": {"level": "DEBUG"}})
        assert cfg.logging.level == "DEBUG"


class TestDecisionDualLogging:
    def test_decision_writes_info_summary_always(self, tmp_path):
        ev = EventLogger(tmp_path / "events.jsonl", min_level="INFO")
        ev.decision(
            EventCategory.LLM,
            "LLM_DECISION",
            "LLM decision [orchestrator]",
            concise={"role": "orchestrator", "decision_excerpt": "run nmap"},
            detailed={"messages": [{"role": "user", "content": "x" * 10}], "content": "full"},
        )
        rows = _read(tmp_path / "events.jsonl")
        assert len(rows) == 1
        assert rows[0]["severity"] == "INFO"
        assert rows[0]["details"]["decision_excerpt"] == "run nmap"

    def test_decision_adds_debug_detail_record_at_debug_level(self, tmp_path):
        ev = EventLogger(tmp_path / "events.jsonl", min_level="DEBUG", detail_max_chars=200)
        ev.decision(
            EventCategory.LLM,
            "LLM_DECISION",
            "LLM decision [orchestrator]",
            concise={"role": "orchestrator"},
            detailed={"content": "y" * 500, "nested": {"deep": "z" * 500}},
        )
        rows = _read(tmp_path / "events.jsonl")
        assert len(rows) == 2
        info_row, debug_row = rows
        assert info_row["severity"] == "INFO"
        assert debug_row["severity"] == "DEBUG"
        assert debug_row["event_code"] == "LLM_DECISION"
        assert "truncated" in debug_row["details"]["content"]
        assert "truncated" in debug_row["details"]["nested"]["deep"]

    def test_clip_helper(self, tmp_path):
        ev = EventLogger(tmp_path / "events.jsonl", min_level="DEBUG", detail_max_chars=200)
        clipped = ev.clip("a" * 500)
        assert clipped.startswith("a" * 200)
        assert "truncated 300" in clipped
        assert ev.clip("short") == "short"


def _mock_transport(payload: dict[str, Any]) -> httpx.AsyncClient:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=payload)

    return httpx.AsyncClient(transport=httpx.MockTransport(handler), base_url="http://127.0.0.1:8080/v1")


class TestRouterDecisionLogging:
    def _router(self, tmp_path, level: str):
        from harness.llm.router import LlamaSwapRouter
        from harness.config import LLMConfig

        ev = EventLogger(tmp_path / "events.jsonl", min_level=level)
        client = _mock_transport({
            "choices": [{"message": {"content": '{"next_tool":"nmap"}'}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 10, "completion_tokens": 5},
        })
        return LlamaSwapRouter(LLMConfig(), http_client=client, event_logger=ev), ev

    def test_chat_logs_decision_info_summary_at_info_level(self, tmp_path):
        router, ev = self._router(tmp_path, "INFO")
        resp = asyncio.run(router.chat(
            role="orchestrator",
            messages=[{"role": "user", "content": "choose tool"}],
            json_schema={"title": "plan", "type": "object", "properties": {}},
        ))
        assert resp.parsed_json == {"next_tool": "nmap"}
        rows = [r for r in _read(tmp_path / "events.jsonl") if r["event_code"] == "LLM_DECISION"]
        assert len(rows) == 1
        assert rows[0]["severity"] == "INFO"
        assert rows[0]["details"]["json"] == "parsed"
        assert rows[0]["details"]["decision_excerpt"] == '{"next_tool":"nmap"}'

    def test_chat_logs_paired_debug_detail_at_debug_level(self, tmp_path):
        router, ev = self._router(tmp_path, "DEBUG")
        asyncio.run(router.chat(
            role="orchestrator",
            messages=[{"role": "user", "content": "choose tool"}],
            json_schema={"title": "plan", "type": "object", "properties": {}},
        ))
        rows = [r for r in _read(tmp_path / "events.jsonl") if r["event_code"] == "LLM_DECISION"]
        assert len(rows) == 2
        severities = {r["severity"] for r in rows}
        assert severities == {"INFO", "DEBUG"}
        detail = next(r for r in rows if r["severity"] == "DEBUG")
        assert detail["details"]["messages"][0]["content"] == "choose tool"
        assert detail["details"]["parsed_json"] == {"next_tool": "nmap"}

    def test_chat_without_event_logger_still_works(self, tmp_path):
        from harness.llm.router import LlamaSwapRouter
        from harness.config import LLMConfig

        client = _mock_transport({
            "choices": [{"message": {"content": "hello"}, "finish_reason": "stop"}],
            "usage": {},
        })
        router = LlamaSwapRouter(LLMConfig(), http_client=client, event_logger=None)
        resp = asyncio.run(router.chat(role="orchestrator", messages=[{"role": "user", "content": "hi"}]))
        assert resp.content == "hello"


class TestRunnerToolEvents:
    """Every tool/attack execution must produce TOOL_START + TOOL_RESULT records with results."""

    def _runner(self, tmp_path, level: str):
        from harness.adapters.registry import AdapterRegistry
        from harness.config import HarnessConfig
        from harness.core.memory import MissionStore
        from harness.core.resource_guard import ResourceGuard
        from harness.core.runner import ToolRunner
        from harness.core.verifiers import EvidenceStore
        from harness.models import Allowlist
        from harness.policy.audit import AuditLogger
        from harness.policy.scope_guard import ScopeGuard

        cfg = HarnessConfig()
        store = MissionStore(tmp_path / "mission.db")
        store.create_mission(
            mission_id="m-log", target="https://example.com",
            command_type="pen-test-app", autonomy_mode="autonomous", prompt="t",
        )
        allowlist = Allowlist(
            mission_id="m-log", owner_type="own_environment", offensive_mode="aggressive",
            written_authorization_ref="test", urls=["https://example.com"],
        )

        async def _fake_exec(adapter, target, args, timeout_s):
            return (0, "Found: 1 open port 80", "", False)

        ev = EventLogger(tmp_path / "events.jsonl", min_level=level)
        runner = ToolRunner(
            config=cfg.runner,
            store=store,
            scope_guard=ScopeGuard(allowlist, AuditLogger(tmp_path / "audit.jsonl")),
            adapters=AdapterRegistry(auto_discover=False),
            evidence_store=EvidenceStore(tmp_path / "evidence"),
            resource_guard=ResourceGuard(cfg.resource_guard, memory_reader=lambda: (128.0, 64.0, 50.0)),
            custom_executor=_fake_exec,
            event_logger=ev,
        )
        return runner, store, ev

    def test_tool_start_and_result_logged_at_info(self, tmp_path):
        from harness.models import PlannedAction

        runner, store, ev = self._runner(tmp_path, "INFO")
        action = PlannedAction(hypothesis_id=1, component="recon", tool="httpx", target="https://example.com", args=["-u"])
        result, _h, special = asyncio.run(runner.execute("m-log", 1, action))
        assert special is None
        codes = [(r["event_code"], r["severity"]) for r in _read(tmp_path / "events.jsonl")]
        assert ("TOOL_START", "INFO") in codes
        assert ("TOOL_RESULT", "INFO") in codes
        # Detail record is dropped at INFO level
        assert "TOOL_RESULT_DETAIL" not in {c for c, _ in codes}
        rows = _read(tmp_path / "events.jsonl")
        result_row = next(r for r in rows if r["event_code"] == "TOOL_RESULT")
        assert result_row["details"]["exit_code"] == result.exit_code
        assert result_row["details"]["error_kind"] == ""

    def test_tool_result_detail_logged_at_debug(self, tmp_path):
        from harness.models import PlannedAction

        runner, store, ev = self._runner(tmp_path, "DEBUG")
        action = PlannedAction(hypothesis_id=1, component="recon", tool="httpx", target="https://example.com", args=["-u"])
        asyncio.run(runner.execute("m-log", 1, action))
        rows = [r for r in _read(tmp_path / "events.jsonl") if r["event_code"] == "TOOL_RESULT_DETAIL"]
        assert len(rows) == 1
        assert rows[0]["severity"] == "DEBUG"
        assert rows[0]["details"]["stdout_tail"] == "Found: 1 open port 80"
        assert rows[0]["details"]["artifact"].endswith("httpx.log")


class TestConsoleMirror:
    """Console mirroring (logging.console=true is the shipped default) must not break emits."""

    def test_console_true_keeps_records_and_mirrors_without_error(self, tmp_path, caplog):
        import logging

        ev = EventLogger(tmp_path / "events.jsonl", min_level="INFO", console=True)
        with caplog.at_level(logging.DEBUG, logger="redloom"):
            rec = ev.info(EventCategory.TOOL, "X_CONSOLE", "hello console")
        assert rec.seq == 1
        rows = _read(tmp_path / "events.jsonl")
        assert len(rows) == 1
        assert rows[0]["event_code"] == "X_CONSOLE"
        assert any("X_CONSOLE" in r.getMessage() for r in caplog.records)

    def test_console_true_drops_below_level_without_error(self, tmp_path, caplog):
        import logging

        ev = EventLogger(tmp_path / "events.jsonl", min_level="INFO", console=True)
        with caplog.at_level(logging.DEBUG, logger="redloom"):
            ev.debug(EventCategory.TOOL, "X_CONSOLE_DROP", "should vanish")
        assert _read(tmp_path / "events.jsonl") == []
        assert not any("X_CONSOLE_DROP" in r.getMessage() for r in caplog.records)
