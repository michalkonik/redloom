"""Tests for HostDoctor, AI-orchestrated OnboardingOrchestrator, and FastAPI localhost server."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest
import yaml

from harness.config import HarnessConfig, LLMConfig, ServerConfig, load_config
from harness.core.event_log import EventCategory, EventLogger
from harness.core.host_doctor import HostDoctor
from harness.core.onboarding import OnboardingOrchestrator
from harness.llm.router import LlamaSwapRouter
from harness.server.app import create_app


def test_server_config_refuses_non_loopback_bind() -> None:
    assert ServerConfig(host="127.0.0.1").host == "127.0.0.1"
    with pytest.raises(ValueError, match="must be loopback"):
        ServerConfig(host="0.0.0.0")


def test_host_doctor_diagnoses_and_calibrates_for_different_ram_sizes(tmp_path: Path) -> None:
    doc = HostDoctor(tools_root=tmp_path / "tools")
    diag = doc.diagnose(extra_llm_endpoints=[])
    assert diag.ram_total_gb > 0
    assert diag.installed_count + diag.missing_count > 20

    # Calibration check: 16 GB host gets tighter caps than 64 GB host
    cal_16 = HostDoctor.calibrate_config_for_host(16.0, [])
    cal_64 = HostDoctor.calibrate_config_for_host(64.0, [])
    assert cal_16["resource_guard"]["green_max_concurrency"] == 1
    assert cal_64["resource_guard"]["green_max_concurrency"] == 2
    assert cal_16["runner"]["docker_mem_limit"] == "2g"
    assert cal_64["runner"]["docker_mem_limit"] == "4g"


@pytest.mark.asyncio
async def test_ai_orchestrated_first_run_onboarding_and_failure_recovery(tmp_path: Path) -> None:
    cfg_file = tmp_path / "config.yaml"
    cfg_file.write_text(yaml.safe_dump(HarnessConfig().model_dump(), sort_keys=False), encoding="utf-8")
    ev = EventLogger(tmp_path / "events.jsonl")

    def llm_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/models"):
            return httpx.Response(200, json={"data": [{"id": "qwen3.8-flash-next-uncensored"}]})
        body = json.loads(request.content.decode("utf-8"))
        # Plan request vs troubleshooting request
        if "response_format" in body:
            return httpx.Response(
                200,
                json={
                    "choices": [
                        {
                            "message": {
                                "content": json.dumps(
                                    {
                                        "summary": "AI-orchestrated plan tailored for host machine.",
                                        "warnings": ["Ensure Go is in PATH"],
                                        "steps": [],
                                    }
                                )
                            }
                        }
                    ]
                },
            )
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "message": {
                            "content": "Install Go 1.22+ via apt or tarball and retry GOBIN install."
                        }
                    }
                ]
            },
        )

    async def fake_shell(command: str, timeout_s: float):
        if "go install" in command:
            return 127, "", "bash: go: command not found"
        return 0, "ok", ""

    transport = httpx.MockTransport(llm_handler)
    async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8080/v1") as client:
        router = LlamaSwapRouter(LLMConfig(), http_client=client, event_logger=ev)
        onb = OnboardingOrchestrator(
            config_file=cfg_file,
            state_file=tmp_path / "setup_state.json",
            tools_root=tmp_path / "tools",
            event_logger=ev,
            shell_executor=fake_shell,
        )
        assert onb.is_first_run() is True
        plan = await onb.build_setup_plan(
            llm_base_url="http://127.0.0.1:8080/v1",
            primary_model="qwen3.8-flash-next-uncensored",
            utility_model="gemma-4-26b-a4b-pool",
            router=router,
        )
        assert plan.ai_generated is True
        assert "AI-orchestrated" in plan.summary

        # Execute config calibration step
        s_cfg = await onb.execute_step(plan, "apply-host-config", router=router)
        assert s_cfg.status == "DONE"
        reloaded = load_config(cfg_file)
        assert reloaded.llm.roles.orchestrator == "qwen3.8-flash-next-uncensored"

        # Execute failing go step -> verifies AI recovery advice is populated!
        if any(s.id == "install-go-tools" for s in plan.steps):
            s_go = await onb.execute_step(plan, "install-go-tools", router=router)
            assert s_go.status == "FAILED"
            assert "Go 1.22+" in s_go.ai_recovery_advice

        diag = onb.doctor.diagnose(extra_llm_endpoints=[])
        onb.mark_setup_complete(diag, "http://127.0.0.1:8080/v1", "qwen3.8-flash-next-uncensored", "gemma-4-26b-a4b-pool")
        assert onb.is_first_run() is False


@pytest.mark.asyncio
async def test_fastapi_endpoints_diagnostics_models_onboarding_and_missions(tmp_path: Path) -> None:
    # Seed a previous crashed run with LLM timeout + RAM RED OOM before server starts!
    logs_dir = tmp_path / "runtime" / "logs"
    logs_dir.mkdir(parents=True)
    prev = EventLogger(logs_dir / "events.jsonl", run_id="run-old-crash")
    prev.mark_run_started()
    prev.critical(EventCategory.RAM, "RAM_RED_OOM_PAUSE", "Emergency OOM pause in old run")
    prev.error(EventCategory.LLM, "LLM_TIMEOUT", "Local llama-swap timeout")

    cfg_file = tmp_path / "config.yaml"
    cfg = HarnessConfig()
    cfg_file.write_text(yaml.safe_dump(cfg.model_dump(), sort_keys=False), encoding="utf-8")

    def mock_llm(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/models"):
            return httpx.Response(
                200,
                json={
                    "data": [
                        {"id": "qwen3.8-flash-next-uncensored", "status": {"value": "loaded"}},
                        {"id": "gemma-4-26b-a4b-pool", "status": {"value": "unloaded"}},
                    ]
                },
            )
        return httpx.Response(200, json={"choices": [{"message": {"content": "{}"}}]})

    async def fast_exec(adapter, target, args, timeout_s):
        return 0, json.dumps({"endpoints": [f"{target}/health"], "candidate_findings": []}), "", False

    mock_client = httpx.AsyncClient(transport=httpx.MockTransport(mock_llm), base_url="http://127.0.0.1:8080/v1")
    router = LlamaSwapRouter(cfg.llm, http_client=mock_client)
    app = create_app(
        cfg,
        config_file=cfg_file,
        runtime_dir=tmp_path / "runtime",
        router=router,
        custom_executor=fast_exec,
    )

    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8787") as client:
            # 1. Index HTML serves cleanly
            r_idx = await client.get("/")
            assert r_idx.status_code == 200
            assert "Bounties Hunter" in r_idx.text

            # 2. Startup diagnostics detected previous crash & proposed config changes!
            r_diag = await client.get("/api/diagnostics/startup")
            assert r_diag.status_code == 200
            diag_data = r_diag.json()
            assert diag_data["previous_run_id"] == "run-old-crash"
            assert diag_data["needs_attention"] is True
            assert len(diag_data["proposals"]) >= 2

            # Apply first proposed config change via API
            first_prop = diag_data["proposals"][0]
            r_apply = await client.post(
                "/api/diagnostics/apply",
                json={
                    "proposal_id": first_prop["proposal_id"],
                    "config_path": first_prop["config_path"],
                    "proposed_value": first_prop["proposed_value"],
                },
            )
            assert r_apply.status_code == 200
            assert r_apply.json()["applied"] is True

            # 3. Models & per-role assignment
            r_models = await client.get("/api/models")
            assert r_models.status_code == 200
            assert len(r_models.json()["models"]) == 2
            r_assign = await client.post("/api/models/assign", json={"role": "strix", "model_id": "gemma-4-26b-a4b-pool"})
            assert r_assign.status_code == 200
            assert r_assign.json()["roles"]["strix"] == "gemma-4-26b-a4b-pool"

            # 4. Event log endpoint
            r_ev = await client.get("/api/events?min_severity=WARNING")
            assert r_ev.status_code == 200
            assert len(r_ev.json()["events"]) >= 2

            # 5. Start mission, steer, switch mode, inspect
            r_start = await client.post(
                "/api/missions",
                json={
                    "prompt": "/pen-test-app http://127.0.0.1:8081",
                    "target": "http://127.0.0.1:8081",
                    "autonomy_mode": "autonomous",
                    "max_steps": 2,
                },
            )
            assert r_start.status_code == 200
            mid = r_start.json()["mission_id"]

            assert (await client.post(f"/api/missions/{mid}/steer", json={"message": "Focus on /api"})).status_code == 200
            assert (await client.post(f"/api/missions/{mid}/mode", json={"autonomy_mode": "semi-autonomous"})).status_code == 200
            r_m = await client.get(f"/api/missions/{mid}")
            assert r_m.status_code == 200
            assert r_m.json()["autonomy_mode"] == "semi-autonomous"

    await mock_client.aclose()
