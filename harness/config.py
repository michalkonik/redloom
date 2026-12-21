"""Configuration loader for redloom."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field, field_validator, model_validator

from harness.models import OFFENSIVE_MODE_POLICY


REPO_ROOT = Path(__file__).resolve().parent.parent


class ServerConfig(BaseModel):
    host: str = "127.0.0.1"
    port: int = 8787
    heartbeat_interval_s: int = 15

    @field_validator("host")
    @classmethod
    def _enforce_loopback(cls, v: str) -> str:
        allowed = {"127.0.0.1", "localhost", "::1"}
        if v.strip() not in allowed:
            raise ValueError(
                f"Security policy violation: server host must be loopback ({allowed}), got '{v}'"
            )
        return "127.0.0.1" if v.strip() == "localhost" else v.strip()


class PathsConfig(BaseModel):
    tools_root: str = "~/.tools"
    missions_dir: str = "~/.tools/missions"
    playbook_memory_db: str = "~/.tools/playbook_memory.db"
    profiles_repo_dir: str = "~/.tools/redloom-vault"
    profiles_repo_url: str = "git@github.com:michalkonik/redloom-vault.git"
    profiles_auto_sync: bool = True
    program_md: str = "program.md"
    kali_image: str = "cybersec-kali"

    def resolve_tools_root(self) -> Path:
        return Path(self.tools_root).expanduser()

    def resolve_missions_dir(self) -> Path:
        return Path(self.missions_dir).expanduser()

    def resolve_playbook_db(self) -> Path:
        return Path(self.playbook_memory_db).expanduser()

    def resolve_profiles_repo_dir(self) -> Path:
        return Path(self.profiles_repo_dir).expanduser()

    def resolve_program_md(self) -> Path:
        p = Path(self.program_md)
        if not p.is_absolute():
            p = REPO_ROOT / p
        return p


class LLMRolesConfig(BaseModel):
    orchestrator: str = "deepseek-v4.1-flash-tp4"
    strix: str = "deepseek-v4.1-flash-tp4"
    shannon: str = "deepseek-v4.1-flash-tp4"
    stride_gpt: str = "deepseek-v4.1-flash-tp4"
    vulnhuntr: str = "deepseek-v4.1-flash-tp4"
    utility_compactor: str = "deepseek-v4.1-flash-tp4"


class LLMConfig(BaseModel):
    base_url: str = "http://127.0.0.1:8080/v1"
    api_key: str = "local-llama-swap"
    timeout_s: float = 300.0
    fallback_uncensored_model: str = "deepseek-v4.1-flash-tp4"
    parallel_models: list[str] = Field(
        default_factory=lambda: [
            "deepseek-v4.1-flash-tp4",
        ]
    )
    max_parallel_llm_instances: int = 1
    max_parallel_agents: int = 2
    slots_per_llm: int = 2
    roles: LLMRolesConfig = Field(default_factory=LLMRolesConfig)
    context_window_tokens: int = 65536
    max_context_ratio: float = 0.60
    yellow_context_ratio: float = 0.30

    @field_validator("base_url")
    @classmethod
    def _enforce_local_llm(cls, v: str) -> str:
        low = v.lower().strip()
        if not (
            low.startswith("http://127.0.0.1")
            or low.startswith("http://localhost")
            or low.startswith("http://[::1]")
        ):
            raise ValueError(
                f"Zero-cloud policy violation: LLM base_url must be local (127.0.0.1/localhost), got '{v}'"
            )
        return v.rstrip("/")


class MissionConfig(BaseModel):
    default_autonomy_mode: str = "autonomous"
    # None means unlimited: keep testing until a bounty is earned or the operator stops.
    # Operators may explicitly set max_hours / max_iterations per mission or in config.yaml.
    default_max_hours: float | None = None
    compaction_interval_tries: int = 8
    reflection_interval_tries: int = 6
    # Deterministic-first planning runs each curated layer genealogy to completion so every
    # relevant READY tool/harness (katana, ffuf, arjun, sqlmap, dalfox, commix, subfinder,
    # nuclei, strix, hexstrike, schemathesis, ...) is actually exercised instead of the LLM
    # looping curl/http_probe. 11 attempts covers every curated table row (up to 11 entries)
    # so each relevant READY tool/harness is actually exercised per seeded area.
    max_hypothesis_attempts: int = 11
    max_synthesis_rounds: int = 15
    global_stagnation_tries: int = 25
    # Livelock guard: cap on global-stagnation wave escalations. The escalate->
    # reset->stagnate cycle must not spin forever below the iteration floor when
    # tool/LLM output is degenerate (e.g. a broken model returning the same text).
    max_stagnation_escalations: int = 3
    stop_on_objective_proof: bool = False
    stop_on_bounty_earned: bool = True
    # Deep iterative campaign loop (Karpathy-style research loop):
    # keep iterating and escalating waves until a bounty is earned unless the
    # operator explicitly sets a time (max_hours) or iteration (max_iterations) limit.
    min_iterations: int = 50
    max_iterations: int | None = None
    min_tries_per_area: int = 3
    max_technique_tiers: int = 4
    layer_stagnation_pivot_tries: int = 4
    profiling_enabled: bool = True
    profiling_iterations: int = 5
    planning_iterations: int = 3
    chat_max_iterations: int = 30

    @model_validator(mode="after")
    def _check_iteration_bounds(self):
        if self.min_iterations < 1:
            raise ValueError("mission.min_iterations must be >= 1")
        if self.max_iterations is not None and self.max_iterations < 1:
            raise ValueError(
                f"mission.max_iterations ({self.max_iterations}) must be >= 1 when set"
            )
        if self.default_max_hours is not None and self.default_max_hours <= 0:
            raise ValueError(
                f"mission.default_max_hours ({self.default_max_hours}) must be > 0 when set"
            )
        if self.profiling_iterations < 0:
            raise ValueError("mission.profiling_iterations must be >= 0")
        if self.planning_iterations < 1:
            raise ValueError("mission.planning_iterations must be >= 1")
        return self


class OffensiveConfig(BaseModel):
    """Operator-wide defaults for the offensive capability policy (program.md Section 2.6).

    The harness itself never refuses an offensive tool: posture/aggressive/full-spectrum
    only encode how far the operator pre-authorized active and destructive actions.
    """

    default_mode: str = "aggressive"  # posture | aggressive | full-spectrum
    # When True the harness additionally registers every installed security tool it can
    # discover on the host (PATH + ~/.tools) as a callable adapter for the planners.
    auto_discover_installed_tools: bool = True

    @field_validator("default_mode")
    @classmethod
    def _validate_mode(cls, v: str) -> str:
        mode = v.strip().lower()
        if mode not in OFFENSIVE_MODE_POLICY:
            raise ValueError(f"offensive.default_mode must be one of {sorted(OFFENSIVE_MODE_POLICY)}, got '{v}'")
        return mode


class RunnerConfig(BaseModel):
    http_replay_enabled: bool = False
    poc_sandbox_enabled: bool = False
    http_program_writes: bool = False
    http_mission_writes: bool = False
    http_program_key: str = "default"
    http_required_headers: dict[str, str] = Field(default_factory=dict)
    poc_sandbox_image: str = "redloom-poc:task15"
    max_retries: int = 3
    quick_timeout_s: int = 120
    heavy_timeout_s: int = 1800
    default_rate_limit_rps: float = 5.0
    stealth_rate_limit_rps: float = 0.5
    docker_mem_limit: str = "4g"
    docker_pids_limit: int = 256
    heavy_docker_mem_limit: str = "6g"


class ResourceGuardConfig(BaseModel):
    poll_interval_s: float = 5.0
    green_min_available_gb: float = 4.0
    yellow_min_available_gb: float = 2.0
    orange_min_available_gb: float = 0.45
    yellow_used_pct: float = 97.0
    orange_used_pct: float = 98.5
    red_used_pct: float = 99.6
    sigterm_grace_s: float = 5.0
    green_max_concurrency: int = 3
    yellow_max_concurrency: int = 1
    recovery_cooldown_s: float = 120.0
    recovery_hysteresis_gb: float = 2.0


class LoggingConfig(BaseModel):
    """Observability levels: INFO for normal runs, DEBUG during development/tuning/troubleshooting.

    DEBUG adds verbose per-step detail records (tool argv/stdout excerpts, full LLM prompts and
    raw responses). LLM decisions are ALWAYS written at INFO (concise) regardless of level so
    the run log stays mineable for harness improvement; their detail records appear at DEBUG.
    """

    level: str = "INFO"
    console: bool = True
    debug_detail_max_chars: int = 4000

    @field_validator("level")
    @classmethod
    def _validate_level(cls, v: str) -> str:
        lvl = v.strip().upper()
        if lvl not in ("DEBUG", "INFO"):
            raise ValueError(f"logging.level must be DEBUG or INFO, got '{v}'")
        return lvl

    @field_validator("debug_detail_max_chars")
    @classmethod
    def _validate_detail_chars(cls, v: int) -> int:
        if v < 200:
            raise ValueError("logging.debug_detail_max_chars must be >= 200")
        return v


class HarnessConfig(BaseModel):
    logging: LoggingConfig = Field(default_factory=LoggingConfig)
    server: ServerConfig = Field(default_factory=ServerConfig)
    paths: PathsConfig = Field(default_factory=PathsConfig)
    llm: LLMConfig = Field(default_factory=LLMConfig)
    mission: MissionConfig = Field(default_factory=MissionConfig)
    offensive: OffensiveConfig = Field(default_factory=OffensiveConfig)
    runner: RunnerConfig = Field(default_factory=RunnerConfig)
    resource_guard: ResourceGuardConfig = Field(default_factory=ResourceGuardConfig)


def load_config(config_path: str | Path | None = None) -> HarnessConfig:
    path = Path(config_path) if config_path else (REPO_ROOT / "config.yaml")
    if not path.exists():
        return HarnessConfig()
    data: dict[str, Any] = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    return HarnessConfig.model_validate(data)
