"""AI-Orchestrated First-Run Onboarding & End-to-End Host Setup Wizard.

Inspired by OpenClaw / Hermes onboarding:
1. Operator provides their AI model endpoint & model ID right at the start.
2. HostDoctor diagnoses the new machine (OS, RAM, disk, Docker, toolchains, installed/missing tools).
3. The operator's AI model generates a host-tailored Setup Plan (config calibration + missing tool installs).
4. The wizard walks the operator through each step (interactive approval or --yes), runs installs,
   and uses the AI model to diagnose & propose fixes if any install step fails.
5. Marks setup state complete so subsequent launches go straight to the mission workspace.
"""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Awaitable, Callable

import yaml

from harness.config import HarnessConfig, LLMConfig, REPO_ROOT
from harness.core.event_log import EventCategory, EventLogger
from harness.core.host_doctor import HostDiagnosis, HostDoctor
from harness.llm.router import LlamaSwapRouter
from harness.models import utc_now_iso


SETUP_PLAN_SCHEMA: dict[str, Any] = {
    "title": "HostSetupPlan",
    "type": "object",
    "required": ["summary", "steps"],
    "properties": {
        "summary": {"type": "string"},
        "warnings": {"type": "array", "items": {"type": "string"}},
        "steps": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["id", "title", "category", "command", "rationale"],
                "properties": {
                    "id": {"type": "string"},
                    "title": {"type": "string"},
                    "category": {"type": "string"},
                    "command": {"type": "string"},
                    "rationale": {"type": "string"},
                    "optional": {"type": "boolean"},
                },
            },
        },
    },
}


@dataclass
class SetupStep:
    id: str
    title: str
    category: str  # config | dirs | go_tools | venv_tools | git_tools | docker_kali | verify
    command: str
    rationale: str
    optional: bool = False
    status: str = "PENDING"  # PENDING | RUNNING | DONE | SKIPPED | FAILED
    output_tail: str = ""
    ai_recovery_advice: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "category": self.category,
            "command": self.command,
            "rationale": self.rationale,
            "optional": self.optional,
            "status": self.status,
            "output_tail": self.output_tail,
            "ai_recovery_advice": self.ai_recovery_advice,
        }


@dataclass
class SetupPlan:
    summary: str
    host_diagnosis: dict[str, Any]
    llm_base_url: str
    primary_model: str
    utility_model: str
    ai_generated: bool
    warnings: list[str] = field(default_factory=list)
    steps: list[SetupStep] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "summary": self.summary,
            "host_diagnosis": self.host_diagnosis,
            "llm_base_url": self.llm_base_url,
            "primary_model": self.primary_model,
            "utility_model": self.utility_model,
            "ai_generated": self.ai_generated,
            "warnings": self.warnings,
            "steps": [s.to_dict() for s in self.steps],
        }


ShellExecutor = Callable[[str, float], Awaitable[tuple[int, str, str]]]


async def default_shell_executor(command: str, timeout_s: float = 600.0) -> tuple[int, str, str]:
    env = dict(os.environ)
    home = Path.home()
    extra_paths = [str(home / ".local/go/bin"), str(home / ".local/bin"), str(home / ".tools/bin")]
    cur_path = env.get("PATH", "")
    env["PATH"] = os.pathsep.join([p for p in extra_paths if p not in cur_path.split(os.pathsep)] + ([cur_path] if cur_path else []))
    proc = await asyncio.create_subprocess_shell(
        command,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env=env,
    )
    try:
        out_b, err_b = await asyncio.wait_for(proc.communicate(), timeout=timeout_s)
        return int(proc.returncode or 0), out_b.decode("utf-8", errors="replace"), err_b.decode("utf-8", errors="replace")
    except asyncio.TimeoutError:
        proc.kill()
        return 124, "", f"Command timed out after {timeout_s}s"


class OnboardingOrchestrator:
    """AI-assisted first-run setup & host provisioning orchestrator."""

    def __init__(
        self,
        *,
        config_file: Path,
        state_file: Path,
        tools_root: Path,
        event_logger: EventLogger | None = None,
        shell_executor: ShellExecutor | None = None,
    ) -> None:
        self.config_file = config_file
        self.state_file = state_file
        self.tools_root = tools_root
        self.event_logger = event_logger
        self.shell_executor = shell_executor or default_shell_executor
        self.doctor = HostDoctor(tools_root=tools_root)
        self.current_plan: SetupPlan | None = None

    def is_first_run(self) -> bool:
        if not self.state_file.exists():
            return True
        try:
            data = json.loads(self.state_file.read_text(encoding="utf-8"))
            return not bool(data.get("setup_completed"))
        except (json.JSONDecodeError, OSError):
            return True

    def load_setup_state(self) -> dict[str, Any]:
        if not self.state_file.exists():
            return {"setup_completed": False}
        try:
            return json.loads(self.state_file.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            return {"setup_completed": False}

    def mark_setup_complete(self, diagnosis: HostDiagnosis, llm_base_url: str, primary_model: str, utility_model: str) -> None:
        self.state_file.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "setup_completed": True,
            "completed_at": utc_now_iso(),
            "llm_base_url": llm_base_url,
            "primary_model": primary_model,
            "utility_model": utility_model,
            "installed_count": diagnosis.installed_count,
            "missing_count": diagnosis.missing_count,
            "host": {
                "os": diagnosis.os_name,
                "arch": diagnosis.architecture,
                "ram_total_gb": round(diagnosis.ram_total_gb, 2),
                "docker_ready": diagnosis.docker_daemon_ready,
                "kali_image_present": diagnosis.kali_image_present,
            },
        }
        self.state_file.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        if self.event_logger:
            self.event_logger.info(
                EventCategory.STARTUP,
                "SETUP_COMPLETE",
                f"First-run onboarding complete using model '{primary_model}' ({diagnosis.installed_count} tools ready).",
                component="onboarding",
                details=payload,
            )

    def _build_deterministic_steps(self, diag: HostDiagnosis) -> tuple[list[SetupStep], list[str]]:
        steps: list[SetupStep] = []
        warnings: list[str] = []
        tools_dir = str(self.tools_root)
        repo_str = str(REPO_ROOT)

        steps.append(
            SetupStep(
                id="apply-host-config",
                title="Calibrate config.yaml for host RAM and operator AI model",
                category="config",
                command="__INTERNAL_WRITE_CONFIG__",
                rationale=(
                    f"Write operator's AI model endpoint, per-role defaults, and RAM watermarks "
                    f"calibrated for {diag.ram_total_gb:.1f} GB host RAM."
                ),
            )
        )

        steps.append(
            SetupStep(
                id="init-tools-dirs",
                title="Create ~/.tools runtime directory layout",
                category="dirs",
                command=f"mkdir -p {tools_dir}/bin {tools_dir}/venvs {tools_dir}/src {tools_dir}/wordlists {tools_dir}/privesc {tools_dir}/missions {tools_dir}/logs",
                rationale="Prepare isolated local runtime directories for binaries, venvs, and mission artifacts.",
            )
        )

        missing_go = [t for t in diag.tools if not t["installed"] and t["install_kind"] == "go"]
        if missing_go:
            if not diag.prereqs.get("go", {}).get("installed"):
                warnings.append("Go toolchain not found on host; Go-based tools (nuclei, subfinder, httpx, katana, ffuf, dalfox, gitleaks) require installing Go first.")
            go_cmds = " && ".join(
                f"GOBIN={tools_dir}/bin go install {t['install_source']}" for t in missing_go
            )
            steps.append(
                SetupStep(
                    id="install-go-tools",
                    title=f"Install {len(missing_go)} missing Go security tools",
                    category="go_tools",
                    command=go_cmds,
                    rationale="Install ProjectDiscovery suite, ffuf, dalfox, and gitleaks directly into ~/.tools/bin.",
                )
            )

        # TASK-18: out-of-band (OAST) canary platform for blind-injection proof. Shipped as a
        # release *zip* (ProjectDiscovery assets are not .tar.gz), installed straight into
        # ~/.tools/bin so harness/tools/oast_daemon.py resolves it without a Go toolchain.
        oast_client = next((t for t in diag.tools if t["name"] == "interactsh-client"), None)
        if oast_client and not oast_client["installed"]:
            oast_ver = "1.4.1"
            oast_base = "https://github.com/projectdiscovery/interactsh/releases/download"
            oast_cmd = (
                f"mkdir -p {tools_dir}/bin && oast_tmp=$(mktemp -d) && "
                f'case "$(uname -m)" in x86_64) pa=amd64;; aarch64|arm64) pa=arm64;; '
                f'armv7l|armhf) pa=arm;; i386|i586|i686) pa=386;; *) pa=amd64;; esac && '
                f"curl -fsSL --retry 3 --max-time 300 -o \"$oast_tmp/ish.zip\" "
                f"\"{oast_base}/v{oast_ver}/interactsh-client_{oast_ver}_linux_${{pa}}.zip\" && "
                f"( command -v unzip >/dev/null 2>&1 && unzip -o -q \"$oast_tmp/ish.zip\" -d \"$oast_tmp/x\" "
                f"|| python3 -m zipfile -e \"$oast_tmp/ish.zip\" \"$oast_tmp/x\" ) && "
                f"install -m 0755 \"$oast_tmp/x/interactsh-client\" {tools_dir}/bin/interactsh-client && "
                f"{tools_dir}/bin/interactsh-client -version >/dev/null 2>&1 || "
                f"GOBIN={tools_dir}/bin go install github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest"
            )
            steps.append(
                SetupStep(
                    id="install-oast-client",
                    title="Install interactsh-client OOB callback platform (blind-injection proof)",
                    category="binary_tools",
                    command=oast_cmd,
                    rationale=(
                        "harness/tools/oast_daemon.py mints mission-tagged canaries and correlates "
                        "target-initiated DNS/HTTP callbacks to prove blind SSRF, XXE, SSTI, command "
                        "and SQLi without any response evidence. The release asset is a .zip; the Go "
                        "install is the fallback for architectures without a published asset."
                    ),
                )
            )

        oast_server = next((t for t in diag.tools if t["name"] == "interactsh-server"), None)
        if oast_server and not oast_server["installed"]:
            steps.append(
                SetupStep(
                    id="install-oast-server",
                    title="Install self-hosted interactsh-server (optional OAST platform)",
                    category="binary_tools",
                    command=(
                        f"mkdir -p {tools_dir}/bin && oast_tmp=$(mktemp -d) && "
                        f'case "$(uname -m)" in x86_64) pa=amd64;; aarch64|arm64) pa=arm64;; '
                        f'armv7l|armhf) pa=arm;; i386|i586|i686) pa=386;; *) pa=amd64;; esac && '
                        f"curl -fsSL --retry 3 --max-time 300 -o \"$oast_tmp/isrv.zip\" "
                        f"\"{oast_base}/v{oast_ver}/interactsh-server_{oast_ver}_linux_${{pa}}.zip\" && "
                        f"( command -v unzip >/dev/null 2>&1 && unzip -o -q \"$oast_tmp/isrv.zip\" -d \"$oast_tmp/x\" "
                        f"|| python3 -m zipfile -e \"$oast_tmp/isrv.zip\" \"$oast_tmp/x\" ) && "
                        f"install -m 0755 \"$oast_tmp/x/interactsh-server\" {tools_dir}/bin/interactsh-server && "
                        f"{tools_dir}/bin/interactsh-server -version >/dev/null 2>&1"
                    ),
                    rationale=(
                        "oast_daemon prefers REDLOOM_OAST_SERVERS and only then the shared public "
                        "fallbacks (oast.fun/oast.pro). A self-hosted server keeps callbacks private; "
                        "it stays optional because it is a resident listener and low-RAM hosts are "
                        "better served by the public fallback."
                    ),
                    optional=True,
                )
            )

        missing_venv = [t for t in diag.tools if not t["installed"] and t["install_kind"] == "venv"]
        if missing_venv:
            steps.append(
                SetupStep(
                    id="install-python-tools",
                    title=f"Install {len(missing_venv)} missing Python security tools in isolated venvs",
                    category="venv_tools",
                    command=f"bash {repo_str}/scripts/provision_tools.sh",
                    rationale="Provision isolated Python venv tools and git/binary utilities idempotently into ~/.tools/.",
                )
            )

        strix_entry = next((t for t in diag.tools if t["name"] == "strix"), None)
        if strix_entry and not strix_entry["installed"]:
            strix_venv = f"{tools_dir}/venvs/strix"
            strix_cmd = (
                f"rm -rf {strix_venv} && "
                f"(command -v uv >/dev/null 2>&1 && uv venv --python 3.12 {strix_venv} && "
                f"uv pip install --python {strix_venv}/bin/python strix-agent || "
                f"(python3.12 -m venv {strix_venv} 2>/dev/null || python3 -m venv {strix_venv}) && "
                f"{strix_venv}/bin/pip install --upgrade pip strix-agent) && "
                f"{strix_venv}/bin/strix --help >/dev/null"
            )
            if diag.docker_daemon_ready:
                strix_cmd += " && docker pull ghcr.io/usestrix/strix-sandbox:1.4.2"
            steps.append(
                SetupStep(
                    id="install-strix-subharness",
                    title="Install Strix multi-agent sub-harness (strix-agent + Docker sandbox)",
                    category="venv_tools",
                    command=strix_cmd,
                    rationale=(
                        "Install strix-agent in a Python 3.12 virtualenv and pre-pull its Docker sandbox "
                        "image so Strix can run local multi-agent pentest scans routed to local llama-swap."
                    ),
                    optional=True,
                )
            )

        shannon_entry = next((t for t in diag.tools if t["name"] == "shannon"), None)
        if shannon_entry and not shannon_entry["installed"]:
            shannon_src = f"{tools_dir}/src/shannon"
            shannon_cmd = (
                f"(test -d {shannon_src}/.git || git clone --depth 1 https://github.com/KeygraphHQ/shannon.git {shannon_src}) && "
                f"cd {shannon_src} && "
                f"(command -v pnpm >/dev/null 2>&1 && PNPM=pnpm || PNPM='npx --yes pnpm@10.33.0') && "
                f"$PNPM install --frozen-lockfile && $PNPM build && ./shannon --help >/dev/null"
            )
            if diag.docker_daemon_ready:
                shannon_cmd += " && ./shannon build && docker pull temporalio/temporal:1.10.1"
            steps.append(
                SetupStep(
                    id="install-shannon-subharness",
                    title="Build Shannon white-box sub-harness (CLI + Docker/Temporal worker)",
                    category="git_tools",
                    command=shannon_cmd,
                    rationale=(
                        "Install Node/pnpm dependencies, build Shannon CLI and worker image, and pull Temporal "
                        "so Shannon can run white-box source-to-live-exploit scans routed to local llama-swap."
                    ),
                    optional=True,
                )
            )

        hexstrike_entry = next((t for t in diag.tools if t["name"] == "hexstrike-ai"), None)
        if hexstrike_entry and not hexstrike_entry["installed"]:
            hex_src = f"{tools_dir}/src/hexstrike-ai"
            hex_cmd = (
                f"(test -d {hex_src}/.git || git clone --depth 1 https://github.com/0x4m4/hexstrike-ai.git {hex_src}) && "
                f"cd {hex_src} && "
                f"uv venv --python 3.12 --clear .venv && "
                f"uv pip install --python .venv/bin/python "
                f"'flask>=2.3.0,<4.0.0' 'requests>=2.31.0,<3.0.0' 'psutil>=5.9.0,<6.0.0' "
                f"'fastmcp>=0.2.0,<1.0.0' 'beautifulsoup4>=4.12.0,<5.0.0' 'selenium>=4.15.0,<5.0.0' "
                f"'webdriver-manager>=4.0.0,<5.0.0' 'aiohttp>=3.8.0,<4.0.0' 'mitmproxy>=9.0.0,<11.0.0' && "
                f".venv/bin/python hexstrike_server.py --help >/dev/null"
            )
            steps.append(
                SetupStep(
                    id="install-hexstrike-subharness",
                    title="Install HexStrike AI loopback sub-harness (.venv + core dependencies)",
                    category="git_tools",
                    command=hex_cmd,
                    rationale=(
                        "Populate HexStrike AI's Python 3.12 virtualenv so hexstrikectl can serve curated "
                        "specialist workflows strictly on 127.0.0.1 with ScopeGuard and idle auto-shutdown."
                    ),
                    optional=True,
                )
            )

        if diag.docker_daemon_ready and not diag.kali_image_present:
            steps.append(
                SetupStep(
                    id="build-cybersec-kali",
                    title="Build cgroup-capped cybersec-kali Docker toolbox image",
                    category="docker_kali",
                    command=f"docker build -t cybersec-kali -f {repo_str}/docker/cybersec-kali/Dockerfile {repo_str}/docker/cybersec-kali",
                    rationale="Provides isolated nmap, testssl.sh, smbmap, hashcat, binwalk, lynis, and DB clients.",
                )
            )
        elif not diag.docker_daemon_ready:
            warnings.append("Docker daemon is not accessible; root/raw-socket Kali container tools will be unavailable until Docker is installed/started.")

        if not diag.wifi_monitor_capable:
            warnings.append("No monitor-mode WiFi adapter detected via `iw list`; wireless capture assessments require a compatible USB adapter.")

        steps.append(
            SetupStep(
                id="solo-test-tools",
                title="Verify installed tools and generate ~/.tools/versions.txt",
                category="verify",
                command=f"{sys.executable} {repo_str}/scripts/solo_test_tools.py --tools-root {tools_dir} --out {tools_dir}/versions.txt",
                rationale="Solo-test every installed tool before running real security assessments.",
            )
        )
        return steps, warnings

    async def build_setup_plan(
        self,
        *,
        llm_base_url: str,
        primary_model: str,
        utility_model: str | None = None,
        router: LlamaSwapRouter | None = None,
    ) -> SetupPlan:
        """Diagnose host and ask the operator's AI model to orchestrate the setup plan."""
        diag = self.doctor.diagnose(extra_llm_endpoints=[llm_base_url])
        util_model = utility_model or primary_model
        det_steps, warnings = self._build_deterministic_steps(diag)

        # Build a router bound to the operator's chosen AI model if not passed in
        active_router = router
        if active_router is None:
            llm_cfg = LLMConfig(base_url=llm_base_url, fallback_uncensored_model=primary_model)
            active_router = LlamaSwapRouter(llm_cfg, event_logger=self.event_logger)
            active_router.set_role_model("orchestrator", primary_model)

        ai_summary = (
            f"Host diagnosed: {diag.os_name} ({diag.architecture}), {diag.ram_total_gb:.1f} GB RAM "
            f"({diag.ram_available_gb:.1f} GB free), {diag.installed_count} tools present, "
            f"{diag.missing_count} missing. Ready to calibrate config.yaml and provision missing tools."
        )
        ai_generated = False

        try:
            resp = await active_router.chat(
                role="orchestrator",
                messages=[
                    {
                        "role": "system",
                        "content": (
                            "You are the onboarding setup orchestrator for the redloom local security assessment harness. "
                            "Given the host machine diagnosis and default provisioning steps, return concise JSON with a clear "
                            "operator summary, any host-specific warnings (RAM, Docker, Go, WiFi), and the ordered setup steps."
                        ),
                    },
                    {
                        "role": "user",
                        "content": json.dumps(
                            {
                                "host_diagnosis": {
                                    "os": diag.os_name,
                                    "arch": diag.architecture,
                                    "ram_total_gb": round(diag.ram_total_gb, 1),
                                    "ram_available_gb": round(diag.ram_available_gb, 1),
                                    "disk_free_gb": round(diag.disk_free_gb, 1),
                                    "docker_ready": diag.docker_daemon_ready,
                                    "kali_image_present": diag.kali_image_present,
                                    "prereqs": diag.prereqs,
                                    "installed_count": diag.installed_count,
                                    "missing_tools": [t["name"] for t in diag.tools if not t["installed"]],
                                },
                                "default_steps": [s.to_dict() for s in det_steps],
                            }
                        ),
                    },
                ],
                json_schema=SETUP_PLAN_SCHEMA,
                temperature=0.1,
                max_tokens=900,
            )
            if resp.parsed_json:
                ai_summary = str(resp.parsed_json.get("summary") or ai_summary)
                extra_warns = resp.parsed_json.get("warnings") or []
                for w in extra_warns:
                    if str(w) not in warnings:
                        warnings.append(str(w))
                ai_generated = True
        except Exception as exc:
            if self.event_logger:
                self.event_logger.warning(
                    EventCategory.STARTUP,
                    "SETUP_AI_PLAN_FALLBACK",
                    f"AI setup plan fell back to deterministic host plan: {exc}",
                    component="onboarding",
                )

        plan = SetupPlan(
            summary=ai_summary,
            host_diagnosis=diag.to_dict(),
            llm_base_url=llm_base_url,
            primary_model=primary_model,
            utility_model=util_model,
            ai_generated=ai_generated,
            warnings=warnings,
            steps=det_steps,
        )
        self.current_plan = plan
        return plan

    def apply_calibrated_config(
        self,
        *,
        llm_base_url: str,
        primary_model: str,
        utility_model: str,
        diag_dict: dict[str, Any],
    ) -> Path:
        """Back up config.yaml and write operator model + host-calibrated RAM settings."""
        if self.config_file.exists():
            backup = self.config_file.with_suffix(f".yaml.bak.{utc_now_iso().replace(':', '-')}")
            shutil.copy2(self.config_file, backup)
            raw = yaml.safe_load(self.config_file.read_text(encoding="utf-8")) or {}
        else:
            raw = HarnessConfig().model_dump()

        rec = diag_dict.get("recommended_config") or {}
        raw.setdefault("llm", {})
        raw["llm"]["base_url"] = llm_base_url.rstrip("/")
        raw["llm"]["fallback_uncensored_model"] = primary_model
        raw["llm"].setdefault("roles", {})
        for role in ("orchestrator", "strix", "shannon", "stride_gpt", "vulnhuntr"):
            raw["llm"]["roles"][role] = primary_model
        raw["llm"]["roles"]["utility_compactor"] = utility_model

        if "resource_guard" in rec:
            raw.setdefault("resource_guard", {}).update(rec["resource_guard"])
        if "runner" in rec:
            raw.setdefault("runner", {}).update(rec["runner"])

        # Validate schema strictly before writing
        HarnessConfig.model_validate(raw)
        self.config_file.write_text(yaml.safe_dump(raw, sort_keys=False), encoding="utf-8")
        return self.config_file

    async def diagnose_step_failure_with_ai(
        self,
        step: SetupStep,
        stdout: str,
        stderr: str,
        router: LlamaSwapRouter | None,
    ) -> str:
        fallback = f"Step '{step.title}' failed. Inspect stderr output and verify toolchain prerequisites (go/python3/docker/network)."
        if router is None:
            return fallback
        try:
            resp = await router.chat(
                role="orchestrator",
                messages=[
                    {
                        "role": "system",
                        "content": "You are a Linux setup troubleshooter. Explain concisely why this install step failed and give the exact fix command.",
                    },
                    {
                        "role": "user",
                        "content": f"Step: {step.title}\nCommand: {step.command}\nSTDERR:\n{stderr[-800:]}\nSTDOUT:\n{stdout[-400:]}",
                    },
                ],
                temperature=0.1,
                max_tokens=200,
            )
            return resp.content.strip() or fallback
        except Exception:
            return fallback

    async def execute_step(
        self,
        plan: SetupPlan,
        step_id: str,
        *,
        router: LlamaSwapRouter | None = None,
        dry_run: bool = False,
    ) -> SetupStep:
        step = next((s for s in plan.steps if s.id == step_id), None)
        if step is None:
            raise ValueError(f"Unknown setup step_id '{step_id}'")

        step.status = "RUNNING"
        if step.command == "__INTERNAL_WRITE_CONFIG__":
            if not dry_run:
                self.apply_calibrated_config(
                    llm_base_url=plan.llm_base_url,
                    primary_model=plan.primary_model,
                    utility_model=plan.utility_model,
                    diag_dict=plan.host_diagnosis,
                )
            step.status = "DONE"
            step.output_tail = f"Calibrated {self.config_file} for {plan.primary_model} (dry_run={dry_run})."
            return step

        if dry_run:
            step.status = "DONE"
            step.output_tail = f"[DRY-RUN] Would run: {step.command}"
            return step

        rc, out, err = await self.shell_executor(step.command, 600.0)
        tail = (out + "\n" + err).strip()[-800:]
        step.output_tail = tail
        if rc == 0:
            step.status = "DONE"
            if self.event_logger:
                self.event_logger.info(
                    EventCategory.STARTUP,
                    "SETUP_STEP_DONE",
                    f"Setup step '{step.id}' completed cleanly.",
                    component="onboarding",
                )
        else:
            step.status = "FAILED"
            step.ai_recovery_advice = await self.diagnose_step_failure_with_ai(step, out, err, router)
            if self.event_logger:
                self.event_logger.error(
                    EventCategory.STARTUP,
                    "SETUP_STEP_FAILED",
                    f"Setup step '{step.id}' failed (rc={rc}): {tail[:200]}",
                    component="onboarding",
                    details={"step_id": step.id, "rc": rc, "ai_advice": step.ai_recovery_advice},
                    remediation_hint=step.ai_recovery_advice,
                )
        return step
