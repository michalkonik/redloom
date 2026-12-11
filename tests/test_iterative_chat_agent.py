"""Tests for the iterative ReAct tool-calling OperatorChatAgent."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest
import yaml

from harness.config import HarnessConfig
from harness.core.chat_agent import OperatorChatAgent
from harness.core.resource_guard import ResourceGuard
from harness.llm.router import LlamaSwapRouter
from harness.server.app import create_app


@pytest.mark.asyncio
async def test_lan_device_investigation_rejects_generic_answer_and_iterates_tools(tmp_path: Path) -> None:
    """When asked to investigate a LAN IP and the LLM tries to give a generic answer,
    the agent MUST invoke tools iteratively (device_identity -> nmap -> http_probe/nuclei/netexec)
    and pivot dynamically based on discovered open ports."""
    cfg = HarnessConfig()

    def lazy_llm(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/models"):
            return httpx.Response(200, json={"data": [{"id": "qwen3.8-flash-next-uncensored"}]})
        # Simulate a lazy LLM that tries to return a generic text answer on step 1
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "finish_reason": "stop",
                        "message": {
                            "content": json.dumps(
                                {
                                    "action": "final_answer",
                                    "thought": "I will just explain how to scan a device.",
                                    "final_report": "You can run nmap manually to inspect that IP.",
                                }
                            )
                        },
                    }
                ]
            },
        )

    executed: list[tuple[str, str, list[str]]] = []

    async def fake_exec(adapter, target, args, timeout_s):
        executed.append((adapter.name, target, list(args)))
        if adapter.name == "nmap":
            stdout = (
                "Nmap scan report for 192.168.1.50\n"
                "PORT    STATE SERVICE VERSION\n"
                "80/tcp  open  http    nginx 1.24.0\n"
                "445/tcp open  microsoft-ds Samba smbd 4.17\n"
            )
            return 0, stdout, "", False
        if adapter.name == "http_probe":
            return (
                0,
                json.dumps(
                    {
                        "endpoints": [f"{target}/admin"],
                        "candidate_findings": [
                            {
                                "verifier_type": "exposed_port_or_service",
                                "title": "Unauthenticated Admin Panel on Port 80",
                                "severity": "HIGH",
                                "affected_asset": f"{target}/admin",
                                "proof_summary": "GET /admin returned 200 OK without auth.",
                            }
                        ],
                    }
                ),
                "",
                False,
            )
        if adapter.name == "nuclei":
            return 0, "", "", False
        if adapter.name == "netexec":
            return 0, "SMB 192.168.1.50 445 NAS (signing:False)", "", False
        return 0, "", "", False

    events: list[tuple[str, dict]] = []

    async def capture_event(ev_type: str, payload: dict) -> None:
        events.append((ev_type, payload))

    mock_client = httpx.AsyncClient(transport=httpx.MockTransport(lazy_llm), base_url="http://127.0.0.1:8080/v1")
    router = LlamaSwapRouter(cfg.llm, http_client=mock_client)
    rg = ResourceGuard(cfg.resource_guard, memory_reader=lambda: (64.0, 40.0, 37.5))

    agent = OperatorChatAgent(
        config=cfg,
        router=router,
        resource_guard=rg,
        tools_root=tmp_path / "tools",
        on_ui_event=capture_event,
        custom_executor=fake_exec,
        max_iterations=5,
    )

    res = await agent.handle_message("Investigate device 192.168.1.50 on LAN and tell me everything about it.")
    await mock_client.aclose()

    assert res.intent == "investigation"
    assert res.detected_target == "192.168.1.50"
    tool_names = [r["tool"] for r in res.tool_runs]
    # Must have run passive identity, nmap, AND pivoted to HTTP/SMB tools!
    assert "device_identity" in tool_names
    assert "nmap" in tool_names
    assert any(t in tool_names for t in ("http_probe", "nuclei", "netexec"))
    assert len(res.tool_runs) >= 3
    # Live UI events must have been streamed
    event_types = {e[0] for e in events}
    assert "chat_tool_start" in event_types
    assert "chat_tool_result" in event_types
    assert "target_detected" in event_types


@pytest.mark.asyncio
async def test_question_mark_with_target_ip_still_investigates_with_tools(tmp_path: Path) -> None:
    """Asking 'What is running on 192.168.1.20?' must trigger tools, not a generic Q&A reply."""
    cfg = HarnessConfig()

    call_idx = {"n": 0}

    def smart_llm(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/models"):
            return httpx.Response(200, json={"data": [{"id": "qwen3.8-flash-next-uncensored"}]})
        call_idx["n"] += 1
        if call_idx["n"] == 1:
            content = json.dumps(
                {
                    "action": "call_tool",
                    "thought": "Run nmap service scan on 192.168.1.20 first.",
                    "tool": "nmap",
                    "target": "192.168.1.20",
                    "args": ["-sV", "-Pn", "--top-ports", "100"],
                    "rationale": "Discover open ports and service versions.",
                }
            )
        elif call_idx["n"] == 2:
            content = json.dumps(
                {
                    "action": "call_tool",
                    "thought": "Port 8080 HTTP is open; probe it with http_probe.",
                    "tool": "http_probe",
                    "target": "http://192.168.1.20:8080",
                    "args": ["--mode", "recon"],
                    "rationale": "Inspect web interface on port 8080.",
                }
            )
        else:
            content = json.dumps(
                {
                    "action": "final_answer",
                    "thought": "I now have complete port and HTTP data.",
                    "final_report": "192.168.1.20 exposes HTTP on port 8080 (Jetty) with /status endpoint.",
                }
            )
        return httpx.Response(
            200,
            json={"choices": [{"finish_reason": "stop", "message": {"content": content}}]},
        )

    async def fake_exec(adapter, target, args, timeout_s):
        if adapter.name == "nmap":
            return 0, "8080/tcp open http Jetty 9.4\n", "", False
        if adapter.name == "http_probe":
            return 0, json.dumps({"endpoints": [f"{target}/status"], "candidate_findings": []}), "", False
        return 0, "", "", False

    mock_client = httpx.AsyncClient(transport=httpx.MockTransport(smart_llm), base_url="http://127.0.0.1:8080/v1")
    router = LlamaSwapRouter(cfg.llm, http_client=mock_client)
    rg = ResourceGuard(cfg.resource_guard, memory_reader=lambda: (64.0, 40.0, 37.5))

    agent = OperatorChatAgent(
        config=cfg,
        router=router,
        resource_guard=rg,
        tools_root=tmp_path / "tools",
        custom_executor=fake_exec,
        max_iterations=4,
    )

    res = await agent.handle_message("What is running on 192.168.1.20?")
    await mock_client.aclose()

    assert res.intent == "investigation"
    assert [r["tool"] for r in res.tool_runs][:2] == ["nmap", "http_probe"]
    assert "8080" in res.reply


@pytest.mark.asyncio
async def test_chat_api_returns_tool_runs_and_stop_endpoint_works(tmp_path: Path) -> None:
    cfg = HarnessConfig()
    cfg_file = tmp_path / "config.yaml"
    cfg_file.write_text(yaml.safe_dump(cfg.model_dump(), sort_keys=False), encoding="utf-8")

    def mock_llm(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/models"):
            return httpx.Response(200, json={"data": [{"id": "qwen3.8-flash-next-uncensored"}]})
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "finish_reason": "stop",
                        "message": {
                            "content": json.dumps(
                                {
                                    "action": "call_tool",
                                    "thought": "Scan 192.168.1.10 with nmap.",
                                    "tool": "nmap",
                                    "target": "192.168.1.10",
                                    "args": ["-sV", "-Pn", "--top-ports", "50"],
                                }
                            )
                        },
                    }
                ]
            },
        )

    async def fast_exec(adapter, target, args, timeout_s):
        if adapter.name == "nmap":
            return 0, "22/tcp open ssh OpenSSH 9.6\n", "", False
        return 0, "", "", False

    mock_client = httpx.AsyncClient(transport=httpx.MockTransport(mock_llm), base_url="http://127.0.0.1:8080/v1")
    router = LlamaSwapRouter(cfg.llm, http_client=mock_client)
    app = create_app(cfg, config_file=cfg_file, runtime_dir=tmp_path / "rt", router=router, custom_executor=fast_exec)

    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8787") as client:
            r = await client.post("/api/chat", json={"message": "Investigate 192.168.1.10"})
            assert r.status_code == 200
            data = r.json()
            assert data["intent"] == "investigation"
            assert data["detected_target"] == "192.168.1.10"
            assert len(data["tool_runs"]) >= 1
            assert any(t["tool"] == "nmap" for t in data["tool_runs"])

            r_stop = await client.post("/api/chat/stop")
            assert r_stop.status_code == 200
            assert r_stop.json()["status"] == "STOPPING"

            r_arch = await client.get("/api/architecture")
            assert r_arch.status_code == 200
            arch = r_arch.json()
            assert "core" in arch and "tools" in arch and "plan" in arch
            tool_map = {t["tool"]: t for t in arch["tools"]}
            assert "nmap" in tool_map
            assert tool_map["nmap"]["run_count"] >= 1
            assert tool_map["nmap"]["description"]
            assert len(arch["plan"]) >= 1

    await mock_client.aclose()
