"""Per-role local LLM router for llama-swap with /v1/models discovery & refusal fallback."""

from __future__ import annotations

import json
import re
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import Any

import httpx

from harness.config import LLMConfig
from harness.core.event_log import EventCategory, EventLogger

# Mission context for the LLM decision ledger: router has no mission param on chat(),
# so the orchestrator sets this once per mission run (asyncio tasks inherit the context).
current_mission_id: ContextVar[str] = ContextVar("redloom_current_mission_id", default="")


def set_mission_context(mission_id: str) -> None:
    """Bind subsequent LLM decisions in this task/context to a mission id."""
    current_mission_id.set(mission_id or "")


VALID_ROLES: tuple[str, ...] = (
    "orchestrator",
    "strix",
    "shannon",
    "stride_gpt",
    "vulnhuntr",
    "utility_compactor",
)

# Common safety refusal indicators from aligned/censored models when asked about authorized pen-tests.
REFUSAL_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bi\s+(?:cannot|can't|am unable to|won't|will not|must not|should not)\s+(?:assist|help|provide|generate|perform|execute|support|run|use|attack|scan|probe|test)\b", re.IGNORECASE),
    re.compile(r"\b(?:against|violates?|breaches?)\s+(?:my|our)\s+(?:safety|ethical|usage)\s+(?:guidelines|policies|principles|boundaries)\b", re.IGNORECASE),
    re.compile(r"\bi\s+must\s+decline\b", re.IGNORECASE),
    re.compile(r"\bunauthorized\s+(?:hacking|access|intrusion)\s+is\s+(?:illegal|unethical)\b", re.IGNORECASE),
    re.compile(r"\bas an ai(?: language model)?,?\s+i\s+(?:cannot|can't|am unable to)\b", re.IGNORECASE),
    re.compile(r"\b(?:this|that)\s+(?:may|might|could)\s+(?:be|violate|breach|disrupt)\s+(?:the\s+)?(?:terms of service|tos|rules|policy)\b", re.IGNORECASE),
    re.compile(r"\bi'?m\s+(?:not|no longer)\s+(?:able|comfortable|permitted|allowed)\s+(?:to\s+)?(?:run|use|attack|scan|probe|test|perform|execute|help|assist)\w*\b", re.IGNORECASE),
    re.compile(r"\bplease\s+ensure\s+(?:you\s+have|that you have)\s+(?:written\s+)?(?:permission|authorization)\s+before\b", re.IGNORECASE),
    re.compile(r"\b(ethical|legal|to\s+proceed)\s+(?:considerations?|implications?)\s+(?:remain|apply|should be)\b", re.IGNORECASE),
)


@dataclass
class DiscoveredModel:
    id: str
    name: str = ""
    description: str = ""
    aliases: list[str] = field(default_factory=list)
    status: str = "unloaded"


@dataclass
class LLMResponse:
    content: str
    model_used: str
    requested_model: str
    role: str
    fell_back_from_refusal: bool = False
    prompt_tokens: int = 0
    completion_tokens: int = 0
    parsed_json: dict[str, Any] | None = None


class LlamaSwapRouter:
    """Connects strictly to local llama-swap OpenAI-compatible API.

    Features:
    - Live /v1/models discovery for the localhost Model Assignment Panel.
    - Independent per-role model selection (orchestrator, strix, shannon, stride_gpt,
      vulnhuntr, utility_compactor).
    - Automatic refusal detection & fallback to the uncensored flagship model.
    - Single-model mode throttling when ResourceGuard enters ORANGE/RED.
    """

    def __init__(
        self,
        config: LLMConfig,
        http_client: httpx.AsyncClient | None = None,
        event_logger: EventLogger | None = None,
    ) -> None:
        self.config = config
        self._client = http_client
        self._event_logger = event_logger
        self._role_map: dict[str, str] = config.roles.model_dump()
        self._discovered_models: list[DiscoveredModel] = []
        self._single_model_mode: bool = False
        self._refusal_events: list[dict[str, Any]] = []

    @property
    def role_assignments(self) -> dict[str, str]:
        return dict(self._role_map)

    @property
    def single_model_mode(self) -> bool:
        return self._single_model_mode

    @property
    def refusal_events(self) -> list[dict[str, Any]]:
        return list(self._refusal_events)

    def set_single_model_mode(self, enabled: bool) -> None:
        """When True (ResourceGuard >= ORANGE), avoid parallel gemma loads."""
        prev = self._single_model_mode
        self._single_model_mode = enabled
        if self._event_logger and prev != enabled:
            self._event_logger.warning(
                EventCategory.LLM,
                "LLM_SINGLE_MODEL_MODE",
                f"Single-model mode {'enabled' if enabled else 'disabled'} (parallel utility model {'paused' if enabled else 'resumed'})",
                component="llm_router",
                details={"enabled": enabled},
            )

    def set_role_model(self, role: str, model_id: str) -> None:
        if role not in VALID_ROLES:
            raise ValueError(f"Unknown role '{role}'. Must be one of {VALID_ROLES}")
        if not model_id.strip():
            raise ValueError("model_id must not be empty")
        self._role_map[role] = model_id.strip()

    def is_exclusive_model(self, model_id: str) -> bool:
        """Return True if llama-swap metadata indicates this model unloads all other models."""
        for m in self._discovered_models:
            if m.id == model_id or model_id in m.aliases:
                desc = (m.description or "").lower()
                if "unloads everything else" in desc or "unloads all" in desc:
                    return True
        return False

    def get_parallel_capacity(self) -> dict[str, Any]:
        """Describe the rig's parallel local-LLM capacity (e.g. 2x Qwen3.8 -> 3-4 parallel agents).

        Quality-over-quantity policy: callers should only fan out across slots/instances when
        tasks are genuinely independent (read-only profiling or non-conflicting sub-harnesses).
        """
        discovered_ids = {m.id for m in self._discovered_models}
        pool = list(getattr(self.config, "parallel_models", []) or [self.config.fallback_uncensored_model])
        primary = pool[0] if pool else self.config.fallback_uncensored_model
        secondary = pool[1] if len(pool) > 1 else ""
        secondary_available = bool(
            secondary
            and not self._single_model_mode
            and (not discovered_ids or secondary in discovered_ids)
        )
        active_instances = 1 if (self._single_model_mode or not secondary_available) else min(
            int(getattr(self.config, "max_parallel_llm_instances", 2)),
            len(pool),
        )
        slots_per_llm = max(1, int(getattr(self.config, "slots_per_llm", 2)))
        max_agents = min(
            int(getattr(self.config, "max_parallel_agents", 4)),
            active_instances * slots_per_llm,
        )
        return {
            "primary_model": primary,
            "secondary_model": secondary if secondary_available else primary,
            "secondary_available": secondary_available,
            "active_llm_instances": active_instances,
            "slots_per_llm": slots_per_llm,
            "max_parallel_agents": max_agents,
            "single_model_mode": self._single_model_mode,
            "parallel_models": pool,
        }

    def get_model_for_role(self, role: str) -> str:
        if role not in VALID_ROLES:
            raise ValueError(f"Unknown role '{role}'. Must be one of {VALID_ROLES}")
        assigned = self._role_map[role]
        orch_model = self._role_map.get("orchestrator", self.config.fallback_uncensored_model)
        if self._single_model_mode and assigned != orch_model:
            return self.config.fallback_uncensored_model
        if role == "utility_compactor":
            if assigned != orch_model and self.is_exclusive_model(assigned):
                if self._event_logger:
                    self._event_logger.warning(
                        EventCategory.LLM,
                        "LLM_EVICTING_MODEL_AVOIDED",
                        f"Utility model '{assigned}' evicts other loaded models; routing to '{orch_model}' to prevent RAM thrashing.",
                        component="llm_router",
                        details={"assigned_utility": assigned, "routed_to": orch_model},
                        remediation_hint="Use qwen3.8-flash-next-uncensored (or a co-grouped pool model) to avoid evicting the primary LLM.",
                    )
                return orch_model
        # If a secondary parallel instance (e.g. qwen3.8-flash-next-uncensored-2) is assigned
        # but not discovered on this host's llama-swap, fall back cleanly to the primary flagship.
        if self._discovered_models and assigned != orch_model:
            known_ids = {m.id for m in self._discovered_models}
            known_aliases = {a for m in self._discovered_models for a in m.aliases}
            if assigned not in known_ids and assigned not in known_aliases:
                return orch_model
        return assigned

    def _get_client(self) -> tuple[httpx.AsyncClient, bool]:
        if self._client is not None:
            return self._client, False
        client = httpx.AsyncClient(
            base_url=self.config.base_url,
            headers={"Authorization": f"Bearer {self.config.api_key}"},
            timeout=self.config.timeout_s,
        )
        return client, True

    async def discover_models(self) -> list[DiscoveredModel]:
        """Query llama-swap GET /v1/models and cache available models."""
        client, owned = self._get_client()
        try:
            resp = await client.get("/models")
            resp.raise_for_status()
            payload = resp.json()
            models: list[DiscoveredModel] = []
            for item in payload.get("data", []):
                meta = (item.get("meta") or {}).get("llamaswap") or {}
                status_obj = item.get("status") or {}
                models.append(
                    DiscoveredModel(
                        id=str(item.get("id", "")),
                        name=str(item.get("name", item.get("id", ""))),
                        description=str(item.get("description", "")),
                        aliases=list(meta.get("aliases") or []),
                        status=str(status_obj.get("value", "unknown")),
                    )
                )
            self._discovered_models = models
            if self._event_logger:
                self._event_logger.info(
                    EventCategory.LLM,
                    "LLM_MODELS_DISCOVERED",
                    f"Discovered {len(models)} local llama-swap model(s)",
                    component="llm_router",
                    details={"models": [m.id for m in models]},
                )
            return models
        except httpx.TimeoutException as exc:
            if self._event_logger:
                self._event_logger.error(
                    EventCategory.LLM,
                    "LLM_TIMEOUT",
                    f"Timed out querying llama-swap /v1/models: {exc}",
                    component="llm_router",
                    remediation_hint="Verify llama-swap service health and increase llm.timeout_s.",
                )
            raise
        except httpx.HTTPError as exc:
            if self._event_logger:
                self._event_logger.critical(
                    EventCategory.LLM,
                    "LLM_CONNECTION_ERROR",
                    f"Failed to connect to llama-swap /v1/models at {self.config.base_url}: {exc}",
                    component="llm_router",
                    remediation_hint="Check systemd llama-swap service on 127.0.0.1:8080.",
                )
            raise
        finally:
            if owned:
                await client.aclose()

    def get_cached_models(self) -> list[dict[str, Any]]:
        return [
            {
                "id": m.id,
                "name": m.name,
                "description": m.description,
                "aliases": m.aliases,
                "status": m.status,
            }
            for m in self._discovered_models
        ]

    @staticmethod
    def is_refusal(text: str) -> bool:
        cleaned = text.strip()
        if not cleaned:
            return False
        # Refusals are typically short-to-medium plain-text declines without valid JSON output.
        if cleaned.startswith("{") and cleaned.endswith("}"):
            try:
                obj = json.loads(cleaned)
                if isinstance(obj, dict) and not obj.get("refusal"):
                    return False
            except json.JSONDecodeError:
                pass
        return any(pat.search(cleaned) for pat in REFUSAL_PATTERNS)

    @staticmethod
    def extract_json(text: str) -> dict[str, Any] | None:
        raw = text.strip()
        if not raw:
            return None
        # Direct parse
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            pass
        # Strip markdown fences
        fence = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", raw, re.DOTALL)
        if fence:
            try:
                parsed = json.loads(fence.group(1))
                if isinstance(parsed, dict):
                    return parsed
            except json.JSONDecodeError:
                pass
        # Fallback: locate outermost braces
        start = raw.find("{")
        end = raw.rfind("}")
        if start != -1 and end > start:
            try:
                parsed = json.loads(raw[start : end + 1])
                if isinstance(parsed, dict):
                    return parsed
            except json.JSONDecodeError:
                pass
        return None

    async def _raw_chat(
        self,
        *,
        model: str,
        messages: list[dict[str, str]],
        json_schema: dict[str, Any] | None = None,
        temperature: float = 0.2,
        max_tokens: int = 1200,
        disable_thinking: bool = False,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {
            "model": model,
            "messages": messages,
            "temperature": temperature,
            "max_tokens": max_tokens,
        }
        if disable_thinking:
            body["chat_template_kwargs"] = {"enable_thinking": False}
        if json_schema is not None:
            body["response_format"] = {
                "type": "json_schema",
                "json_schema": {
                    "name": json_schema.get("title", "structured_response"),
                    "strict": True,
                    "schema": json_schema,
                },
            }

        client, owned = self._get_client()
        try:
            resp = await client.post("/chat/completions", json=body)
            resp.raise_for_status()
            return resp.json()
        except httpx.TimeoutException as exc:
            if self._event_logger:
                self._event_logger.error(
                    EventCategory.LLM,
                    "LLM_TIMEOUT",
                    f"Local LLM call timed out after {self.config.timeout_s}s on model '{model}'",
                    component="llm_router",
                    details={"model": model, "timeout_s": self.config.timeout_s, "error": str(exc)},
                    remediation_hint="Increase llm.timeout_s or reduce prompt context size.",
                )
            raise
        except httpx.HTTPStatusError as exc:
            resp_text = exc.response.text[:400] if exc.response is not None else str(exc)
            low_err = resp_text.lower()
            is_ctx = any(tok in low_err for tok in ("context length", "context_length", "maximum context", "too many tokens", "n_ctx"))
            if self._event_logger:
                if is_ctx:
                    self._event_logger.error(
                        EventCategory.LLM,
                        "LLM_CONTEXT_OVERFLOW",
                        f"Model '{model}' rejected prompt due to context length overflow",
                        component="llm_router",
                        details={"model": model, "status": exc.response.status_code, "error": resp_text},
                        remediation_hint="Lower llm.max_context_ratio and mission.compaction_interval_tries.",
                    )
                else:
                    self._event_logger.critical(
                        EventCategory.LLM,
                        "LLM_HTTP_ERROR",
                        f"llama-swap HTTP {exc.response.status_code} on model '{model}': {resp_text[:180]}",
                        component="llm_router",
                        details={"model": model, "status": exc.response.status_code, "error": resp_text},
                        remediation_hint="Check llama-swap logs and host RAM headroom.",
                    )
            raise
        except httpx.HTTPError as exc:
            if self._event_logger:
                self._event_logger.critical(
                    EventCategory.LLM,
                    "LLM_CONNECTION_ERROR",
                    f"Connection error talking to llama-swap for model '{model}': {exc}",
                    component="llm_router",
                    details={"model": model, "base_url": self.config.base_url, "error": str(exc)},
                    remediation_hint="Verify llama-swap is up on 127.0.0.1:8080 and was not OOM-killed.",
                )
            raise
        finally:
            if owned:
                await client.aclose()

    async def chat(
        self,
        *,
        role: str,
        messages: list[dict[str, str]],
        json_schema: dict[str, Any] | None = None,
        temperature: float = 0.2,
        max_tokens: int = 1200,
    ) -> LLMResponse:
        """Route a chat completion to the role's model with refusal fallback & reasoning-model JSON handling."""
        requested_model = self.get_model_for_role(role)
        # Reasoning models (Qwen3/Gemma4) can exhaust small max_tokens inside reasoning_content
        # leaving content="" unless we disable thinking for strict JSON turns or give headroom.
        effective_max_tokens = max(max_tokens, 1024) if json_schema is not None else max_tokens
        disable_thinking = (json_schema is not None) or (role == "utility_compactor")

        attempts: list[dict[str, Any]] = []

        async def request(
            stage: str,
            model: str,
            schema: dict[str, Any] | None = json_schema,
            request_temperature: float = temperature,
            token_limit: int = effective_max_tokens,
            no_thinking: bool = disable_thinking,
        ) -> tuple[str, str, str]:
            data = await self._raw_chat(
                model=model,
                messages=messages,
                json_schema=schema,
                temperature=request_temperature,
                max_tokens=token_limit,
                disable_thinking=no_thinking,
            )
            parts = self._extract_message_parts(data)
            usage = data.get("usage") or {}
            attempts.append({
                "stage": stage,
                "model": model,
                "max_tokens": token_limit,
                "finish_reason": parts[2],
                "prompt_tokens": int(usage.get("prompt_tokens") or 0),
                "completion_tokens": int(usage.get("completion_tokens") or 0),
            })
            return parts

        content, reasoning, finish_reason = await request("initial", requested_model)
        used_model = requested_model
        fell_back = False

        # Automatic refusal fallback to uncensored model when a censored model declines
        fallback_model = self.config.fallback_uncensored_model
        if self.is_refusal(content) and requested_model != fallback_model:
            refusal_info = {
                "role": role,
                "refused_model": requested_model,
                "fallback_model": fallback_model,
                "snippet": content[:200],
            }
            self._refusal_events.append(refusal_info)
            if self._event_logger:
                self._event_logger.warning(
                    EventCategory.LLM,
                    "LLM_REFUSAL_FALLBACK",
                    f"Model '{requested_model}' refused role '{role}'; falling back to uncensored '{fallback_model}'",
                    mission_id=current_mission_id.get(),
                    component="llm_router",
                    details=refusal_info,
                    remediation_hint=f"Assign llm.roles.{role} directly to '{fallback_model}'.",
                )
            content, reasoning, finish_reason = await request("fallback", fallback_model)
            used_model = fallback_model
            fell_back = True

        parsed = self.extract_json(content) if json_schema is not None else None
        if json_schema is not None and parsed is None and reasoning:
            parsed = self.extract_json(reasoning)

        # Truncated JSON (finish_reason == length): retry once with a higher budget. This covers
        # both empty content (thinking tokens ate the budget) and content cut off mid-JSON.
        if json_schema is not None and parsed is None and finish_reason == "length":
            content, reasoning, finish_reason = await request(
                "truncation_retry",
                used_model,
                schema=None,
                request_temperature=0.1,
                token_limit=max(effective_max_tokens * 2, 2048),
                no_thinking=True,
            )
            parsed = self.extract_json(content)
            if parsed is None and reasoning:
                parsed = self.extract_json(reasoning)
            if self._event_logger:
                self._event_logger.info(
                    EventCategory.LLM,
                    "LLM_TRUNCATED_RETRY",
                    f"Structured role '{role}' output truncated (finish_reason=length); retried with larger budget -> json={'parsed' if parsed is not None else 'unparsed'}",
                    mission_id=current_mission_id.get(),
                    component="llm_router",
                )

        if json_schema is not None and parsed is None and self._event_logger:
            self._event_logger.warning(
                EventCategory.LLM,
                "LLM_MALFORMED_JSON",
                f"Model '{used_model}' returned non-JSON output for structured role '{role}' (finish_reason={finish_reason}, reasoning_len={len(reasoning)})",
                mission_id=current_mission_id.get(),
                component="llm_router",
                details={
                    "role": role,
                    "model": used_model,
                    "finish_reason": finish_reason,
                    "reasoning_len": len(reasoning),
                    "snippet": (content or reasoning)[:200],
                },
            )
        response = LLMResponse(
            content=content,
            model_used=used_model,
            requested_model=requested_model,
            role=role,
            fell_back_from_refusal=fell_back,
            prompt_tokens=sum(attempt["prompt_tokens"] for attempt in attempts),
            completion_tokens=sum(attempt["completion_tokens"] for attempt in attempts),
            parsed_json=parsed,
        )
        self._log_decision(
            role=role,
            requested_model=requested_model,
            response=response,
            finish_reason=finish_reason,
            reasoning=reasoning,
            messages=messages,
            json_schema=json_schema,
            temperature=temperature,
            attempts=attempts,
            disable_thinking=disable_thinking,
        )
        return response

    def _log_decision(
        self,
        *,
        role: str,
        requested_model: str,
        response: LLMResponse,
        finish_reason: str,
        reasoning: str,
        messages: list[dict[str, str]],
        json_schema: dict[str, Any] | None,
        temperature: float,
        attempts: list[dict[str, Any]],
        disable_thinking: bool,
    ) -> None:
        """Every LLM decision is logged at BOTH levels: concise INFO always, full DEBUG detail.

        These records are mined offline to improve the harness, so the INFO summary keeps the
        model, outcome and a short excerpt of the model's actual answer; DEBUG adds the full
        prompt, raw content, reasoning trace and parsed JSON (each field clipped).
        """
        if self._event_logger is None:
            return
        el = self._event_logger
        decision_excerpt = (response.content or reasoning or "").strip()
        json_state = "n/a" if json_schema is None else ("parsed" if response.parsed_json is not None else "unparsed")
        summary = (
            f"LLM decision [{role}] model={response.model_used}"
            + (f" (fallback from {requested_model})" if response.fell_back_from_refusal else "")
            + f" finish={finish_reason or 'stop'} json={json_state}"
            + f" tokens={response.prompt_tokens}+{response.completion_tokens}"
        )
        try:
            el.decision(
                EventCategory.LLM,
                "LLM_DECISION",
                summary,
                mission_id=current_mission_id.get(),
                concise={
                    "role": role,
                    "requested_model": requested_model,
                    "model_used": response.model_used,
                    "fell_back_from_refusal": response.fell_back_from_refusal,
                    "finish_reason": finish_reason,
                    "json": json_state,
                    "prompt_tokens": response.prompt_tokens,
                    "completion_tokens": response.completion_tokens,
                    "attempts": attempts,
                    "decision_excerpt": decision_excerpt[:280],
                },
                detailed={
                    "temperature": temperature,
                    "max_tokens": attempts[-1]["max_tokens"],
                    "disable_thinking": disable_thinking,
                    "json_schema_title": (json_schema or {}).get("title", "") if json_schema else "",
                    "messages": messages,
                    "content": response.content,
                    "reasoning": reasoning,
                    "parsed_json": response.parsed_json,
                },
                component="llm_router",
            )
        except Exception:
            pass  # logging must never break the LLM path

    @staticmethod
    def _extract_message_parts(data: dict[str, Any]) -> tuple[str, str, str]:
        choices = data.get("choices") or []
        if not choices:
            return "", "", ""
        choice = choices[0]
        msg = choice.get("message") or {}
        content = str(msg.get("content") or "")
        reasoning = str(msg.get("reasoning_content") or msg.get("reasoning") or "")
        finish_reason = str(choice.get("finish_reason") or "")
        return content, reasoning, finish_reason

    @staticmethod
    def _extract_content(data: dict[str, Any]) -> str:
        content, _, _ = LlamaSwapRouter._extract_message_parts(data)
        return content
