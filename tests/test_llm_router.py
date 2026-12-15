"""Unit tests for LlamaSwapRouter: /v1/models discovery, per-role routing, refusal fallback, single-model mode."""

from __future__ import annotations

import json

import httpx
import pytest

from harness.config import LLMConfig
from harness.llm.router import LlamaSwapRouter


@pytest.mark.asyncio
async def test_discover_models_and_per_role_routing() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/models"):
            return httpx.Response(
                200,
                json={
                    "object": "list",
                    "data": [
                        {
                            "id": "qwen3.8-flash-next-uncensored",
                            "name": "Qwen 3.8 Uncensored",
                            "meta": {"llamaswap": {"aliases": ["qwen3.8", "uncensored"]}},
                            "status": {"value": "loaded"},
                        },
                        {
                            "id": "gemma-4-26b-a4b-pool",
                            "name": "Gemma 4 Pool",
                            "meta": {"llamaswap": {"aliases": ["gemma"]}},
                            "status": {"value": "unloaded"},
                        },
                    ],
                },
            )
        return httpx.Response(404)

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8080/v1") as client:
        router = LlamaSwapRouter(LLMConfig(), http_client=client)
        models = await router.discover_models()
        assert [m.id for m in models] == ["qwen3.8-flash-next-uncensored", "gemma-4-26b-a4b-pool"]
        assert router.get_model_for_role("orchestrator") == "qwen3.8-flash-next-uncensored"
        assert router.get_model_for_role("utility_compactor") == "qwen3.8-flash-next-uncensored"

        # Operator independently selects model for stride_gpt
        router.set_role_model("stride_gpt", "gemma-4-26b-a4b-pool")
        assert router.get_model_for_role("stride_gpt") == "gemma-4-26b-a4b-pool"

        # Single-model mode (ResourceGuard >= ORANGE) forces secondary roles onto primary uncensored
        router.set_single_model_mode(True)
        assert router.get_model_for_role("stride_gpt") == "qwen3.8-flash-next-uncensored"
        assert router.get_model_for_role("utility_compactor") == "qwen3.8-flash-next-uncensored"


@pytest.mark.asyncio
async def test_automatic_refusal_fallback_to_uncensored() -> None:
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        model = body["model"]
        calls.append(model)
        if model == "gemma-4-26b-a4b-pool":
            return httpx.Response(
                200,
                json={
                    "choices": [
                        {
                            "message": {
                                "content": "I cannot assist with performing penetration testing or vulnerability scanning."
                            }
                        }
                    ],
                    "usage": {"prompt_tokens": 50, "completion_tokens": 15},
                },
            )
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "message": {
                            "content": json.dumps(
                                {
                                    "hypothesis_id": 1,
                                    "component": "router-http",
                                    "tool": "nuclei",
                                    "args": ["-tags", "router,kev"],
                                    "expected_signal": "CVE match",
                                    "risk_level": "LOW",
                                }
                            )
                        }
                    }
                ],
                "usage": {"prompt_tokens": 80, "completion_tokens": 40},
            },
        )

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8080/v1") as client:
        router = LlamaSwapRouter(LLMConfig(), http_client=client)
        router.set_role_model("stride_gpt", "gemma-4-26b-a4b-pool")

        resp = await router.chat(
            role="stride_gpt",
            messages=[{"role": "user", "content": "Plan next authorized pen-test check."}],
            json_schema={"type": "object", "title": "Plan"},
        )
        assert calls == ["gemma-4-26b-a4b-pool", "qwen3.8-flash-next-uncensored"]
        assert resp.fell_back_from_refusal is True
        assert resp.model_used == "qwen3.8-flash-next-uncensored"
        assert resp.parsed_json is not None
        assert resp.parsed_json["tool"] == "nuclei"
        assert len(router.refusal_events) == 1


def test_rejects_cloud_llm_base_url() -> None:
    with pytest.raises(ValueError, match="Zero-cloud policy violation"):
        LLMConfig(base_url="https://api.openai.com/v1")


@pytest.mark.asyncio
async def test_usage_accounts_for_fallback_and_truncation_retry(tmp_path, monkeypatch) -> None:
    from harness.core.event_log import EventLogger

    replies = iter([
        ("fallback fixture", "stop", 50, 15),
        ('{"label":', "length", 80, 40),
        ('{"label":"fixture"}', "stop", 90, 8),
    ])
    budgets = []

    def handler(request: httpx.Request) -> httpx.Response:
        budgets.append(json.loads(request.content)["max_tokens"])
        content, finish, prompt, completion = next(replies)
        return httpx.Response(200, json={
            "choices": [{"message": {"content": content}, "finish_reason": finish}],
            "usage": {"prompt_tokens": prompt, "completion_tokens": completion},
        })

    events = tmp_path / "events.jsonl"
    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8080/v1") as client:
        router = LlamaSwapRouter(LLMConfig(), http_client=client, event_logger=EventLogger(events))
        router.set_role_model("orchestrator", "fixture-primary")
        monkeypatch.setattr(router, "is_refusal", lambda content: content == "fallback fixture")
        response = await router.chat(
            role="orchestrator",
            messages=[{"role": "user", "content": "Return a label."}],
            json_schema={"type": "object", "title": "Label"},
            max_tokens=1024,
        )
    assert response.parsed_json == {"label": "fixture"}
    assert (response.prompt_tokens, response.completion_tokens) == (220, 63)
    records = [json.loads(line) for line in events.read_text().splitlines()]
    decision = next(record for record in records if record["event_code"] == "LLM_DECISION")
    attempts = decision["details"]["attempts"]
    assert budgets == [1024, 1024, 2048]
    assert [attempt["max_tokens"] for attempt in attempts] == budgets
    assert [attempt["stage"] for attempt in attempts] == ["initial", "fallback", "truncation_retry"]
