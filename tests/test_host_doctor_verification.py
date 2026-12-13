"""Tests for TASK-03: hardened HostDoctor executable health verification, caching, discovery, CLI, and API."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path

import httpx
import pytest
import yaml

from harness.adapters.registry import AdapterRegistry
from harness.cli import main as cli_main
from harness.config import HarnessConfig
from harness.core.attack_catalog import build_enriched_tool_catalog
from harness.core.host_doctor import (
    TOOL_STATE_BROKEN,
    TOOL_STATE_MISSING,
    TOOL_STATE_READY,
    HostDoctor,
    ToolSpec,
    clear_probe_cache,
    probe_executable,
)
from harness.core.tool_discovery import (
    discover_installed_security_tools,
    discover_security_tools_health,
    register_discovered_tools,
)
from harness.llm.router import LlamaSwapRouter
from harness.server.app import create_app


@pytest.fixture(autouse=True)
def _reset_probe_cache():
    clear_probe_cache()
    yield
    clear_probe_cache()


def _write_script(path: Path, body: str, *, executable: bool = True) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body, encoding="utf-8")
    mode = 0o755 if executable else 0o644
    path.chmod(mode)
    return path


def test_empty_venv_is_broken_never_ready(tmp_path: Path) -> None:
    """An empty virtualenv (bin/python only, no target binary) MUST be BROKEN, never READY."""
    tools_root = tmp_path / "tools"
    venv_bin = tools_root / "venvs" / "strix" / "bin"
    _write_script(venv_bin / "python", "#!/bin/sh\necho Python 3.12.0\n")

    doctor = HostDoctor(tools_root=tools_root)
    spec = ToolSpec("strix", "sub_harness", "venv", "strix", "strix")
    res = doctor.check_tool_health(spec, kali_present=False)

    assert res.status == TOOL_STATE_BROKEN
    assert res.installed is False
    assert "strix" in res.error
    assert "missing" in res.error.lower()

    # Also verify attack_catalog never marks an empty venv_dir as READY.
    catalog = build_enriched_tool_catalog(
        tools_root=tools_root,
        installed_set=set(),
        tool_health={"strix": {"status": res.status, "error": res.error}},
    )
    strix_entry = next(item for item in catalog if item["tool"] == "strix")
    assert strix_entry["ready"] is False
    assert strix_entry["health_status"] == TOOL_STATE_BROKEN
    assert strix_entry["status"] == TOOL_STATE_BROKEN
    assert "strix" in strix_entry["health_error"]


def test_working_and_broken_binaries_distinguished(tmp_path: Path) -> None:
    tools_root = tmp_path / "tools"

    # 1. Working binary (--version exits 0)
    _write_script(tools_root / "bin" / "subfinder", "#!/bin/sh\necho 'subfinder v2.17.0'\n")
    # 2. Binary that fails --version but succeeds on --help
    _write_script(
        tools_root / "bin" / "ffuf",
        "#!/bin/sh\nif [ \"$1\" = \"-h\" ]; then echo 'usage: ffuf -u URL'; exit 0; fi\nexit 2\n",
    )
    # 3. Non-executable file (missing +x)
    _write_script(tools_root / "bin" / "nuclei", "#!/bin/sh\necho ok\n", executable=False)
    # 4. Broken symlink
    broken_link = tools_root / "bin" / "katana"
    broken_link.parent.mkdir(parents=True, exist_ok=True)
    broken_link.symlink_to(tmp_path / "does-not-exist")
    # 5. Venv binary that crashes with ModuleNotFoundError
    _write_script(
        tools_root / "venvs" / "vulnhuntr" / "bin" / "vulnhuntr",
        "#!/bin/sh\necho 'Traceback (most recent call last):' >&2\n"
        "echo \"ModuleNotFoundError: No module named 'requests'\" >&2\nexit 1\n",
    )

    doctor = HostDoctor(tools_root=tools_root)

    r_ok = doctor.check_tool_health(ToolSpec("subfinder", "web_recon", "go", "subfinder", "src"), False)
    assert r_ok.status == TOOL_STATE_READY
    assert r_ok.installed is True
    assert "v2.17.0" in r_ok.probe_output

    r_help = doctor.check_tool_health(
        ToolSpec("ffuf", "web_recon", "go", "ffuf", "src", probe_args=("-V", "-h")), False
    )
    assert r_help.status == TOOL_STATE_READY
    assert "usage: ffuf" in r_help.probe_output

    r_noexec = doctor.check_tool_health(ToolSpec("nuclei", "web_cve", "go", "nuclei", "src"), False)
    assert r_noexec.status == TOOL_STATE_BROKEN
    assert "not executable" in r_noexec.error.lower()

    r_symlink = doctor.check_tool_health(ToolSpec("katana", "web_recon", "go", "katana", "src"), False)
    assert r_symlink.status == TOOL_STATE_BROKEN
    assert "symlink" in r_symlink.error.lower()

    r_crash = doctor.check_tool_health(ToolSpec("vulnhuntr", "sast", "venv", "vulnhuntr", "src"), False)
    assert r_crash.status == TOOL_STATE_BROKEN
    assert "ModuleNotFoundError" in r_crash.error

    r_missing = doctor.check_tool_health(ToolSpec("nonexistent_xyz_tool", "web_recon", "go", "nonexistent_xyz_tool", "src"), False)
    assert r_missing.status == TOOL_STATE_MISSING
    assert r_missing.installed is False


def test_git_tools_require_runnable_entrypoint(tmp_path: Path) -> None:
    tools_root = tmp_path / "tools"
    # Repo exists, entrypoint missing -> BROKEN
    (tools_root / "src" / "pskracker").mkdir(parents=True)
    # Repo exists, Python entrypoint crashes -> BROKEN
    _write_script(
        tools_root / "src" / "jwt_tool" / "jwt_tool.py",
        "import nonexistent_pkg_for_test_03\n",
        executable=True,
    )
    # Repo exists under alias dir with working shell script -> READY
    _write_script(
        tools_root / "src" / "testssl" / "testssl.sh",
        "#!/bin/sh\necho 'testssl.sh version 3.3dev'\n",
        executable=True,
    )

    doctor = HostDoctor(tools_root=tools_root)

    r_psk = doctor.check_tool_health(
        ToolSpec("pskracker", "wifi", "git", "pskracker", "src", src_entry="src/pskracker"), False
    )
    assert r_psk.status == TOOL_STATE_BROKEN
    assert "missing" in r_psk.error.lower()

    r_jwt = doctor.check_tool_health(
        ToolSpec("jwt_tool", "http_proxy", "git", "jwt_tool.py", "src", probe_args=("--help",), src_entry="jwt_tool.py"),
        False,
    )
    assert r_jwt.status == TOOL_STATE_BROKEN
    assert "ModuleNotFoundError" in r_jwt.error

    r_tls = doctor.check_tool_health(
        ToolSpec("testssl.sh", "tls", "git", "testssl.sh", "src", src_entry="testssl.sh", src_dir_aliases=("testssl",)),
        False,
    )
    assert r_tls.status == TOOL_STATE_READY
    assert "3.3dev" in r_tls.probe_output


def test_probe_timeout_reports_broken(tmp_path: Path) -> None:
    slow = _write_script(tmp_path / "slow_tool", "#!/bin/sh\nsleep 3\n")
    ok, _cmd, _out, err = probe_executable([str(slow)], probe_flags=("--version",), timeout_s=0.15)
    assert ok is False
    assert "timed out" in err.lower()


def test_probe_cache_and_explicit_refresh(tmp_path: Path) -> None:
    tool = _write_script(tmp_path / "flaky_tool", "#!/bin/sh\necho 'broken' >&2\nexit 1\n")

    ok1, _, _, err1 = probe_executable([str(tool)], probe_flags=("--version",))
    assert ok1 is False
    assert err1

    # Repair the binary on disk — cached probe still returns False until refresh=True.
    _write_script(tool, "#!/bin/sh\necho 'fixed v1.0'\n")
    ok_cached, _, _, _ = probe_executable([str(tool)], probe_flags=("--version",), refresh=False)
    assert ok_cached is False

    ok_refreshed, _, out_refreshed, err_refreshed = probe_executable(
        [str(tool)], probe_flags=("--version",), refresh=True
    )
    assert ok_refreshed is True
    assert "fixed v1.0" in out_refreshed
    assert err_refreshed == ""


def test_tool_discovery_excludes_broken_binaries_from_registry(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    tools_root = tmp_path / "tools"
    _write_script(tools_root / "bin" / "subfinder", "#!/bin/sh\necho 'subfinder v2.17.0'\n")
    _write_script(
        tools_root / "venvs" / "sqlmap" / "bin" / "sqlmap",
        "#!/bin/sh\necho 'ModuleNotFoundError: No module named foo' >&2\nexit 1\n",
    )
    # Isolate PATH so host binaries don't interfere
    monkeypatch.setenv("PATH", "")

    health = discover_security_tools_health(tools_root)
    assert health["subfinder"]["status"] == TOOL_STATE_READY
    assert health["sqlmap"]["status"] == TOOL_STATE_BROKEN

    ready_only = discover_installed_security_tools(tools_root, verify=True)
    assert "subfinder" in ready_only
    assert "sqlmap" not in ready_only

    reg = AdapterRegistry()
    registered = register_discovered_tools(reg, tools_root=tools_root)
    assert "subfinder" in registered
    assert "sqlmap" not in registered


def test_cli_doctor_json_and_text_surface_broken_tools(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    tools_root = tmp_path / "tools"
    _write_script(tools_root / "venvs" / "strix" / "bin" / "python", "#!/bin/sh\necho Python 3.12\n")
    _write_script(tools_root / "bin" / "subfinder", "#!/bin/sh\necho 'subfinder v2.17.0'\n")

    cfg = HarnessConfig()
    cfg.paths.tools_root = str(tools_root)
    cfg_file = tmp_path / "config.yaml"
    cfg_file.write_text(yaml.safe_dump(cfg.model_dump(), sort_keys=False), encoding="utf-8")

    monkeypatch.setenv("PATH", "")
    monkeypatch.setattr(HostDoctor, "_check_docker", staticmethod(lambda: (False, False)))
    monkeypatch.setattr(HostDoctor, "_probe_llm_endpoints", staticmethod(lambda extra=None: []))

    rc_json = cli_main(["--config", str(cfg_file), "doctor", "--json", "--refresh"])
    assert rc_json == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["broken_count"] >= 1
    strix_row = next(t for t in payload["tools"] if t["name"] == "strix")
    assert strix_row["status"] == TOOL_STATE_BROKEN
    assert strix_row["installed"] is False
    assert "missing" in strix_row["error"].lower()

    sub_row = next(t for t in payload["tools"] if t["name"] == "subfinder")
    assert sub_row["status"] == TOOL_STATE_READY
    assert sub_row["installed"] is True

    rc_txt = cli_main(["--config", str(cfg_file), "doctor"])
    assert rc_txt == 0
    out_txt = capsys.readouterr().out
    assert "broken" in out_txt.lower()
    assert "strix" in out_txt


@pytest.mark.asyncio
async def test_api_doctor_refresh_and_architecture_surface_broken_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    tools_root = tmp_path / "tools"
    _write_script(tools_root / "venvs" / "strix" / "bin" / "python", "#!/bin/sh\necho Python 3.12\n")

    cfg = HarnessConfig()
    cfg.paths.tools_root = str(tools_root)
    cfg_file = tmp_path / "config.yaml"
    cfg_file.write_text(yaml.safe_dump(cfg.model_dump(), sort_keys=False), encoding="utf-8")

    monkeypatch.setenv("PATH", "")
    monkeypatch.setattr(HostDoctor, "_check_docker", staticmethod(lambda: (False, False)))
    monkeypatch.setattr(HostDoctor, "_probe_llm_endpoints", staticmethod(lambda extra=None: []))

    def mock_llm(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/models"):
            return httpx.Response(200, json={"data": [{"id": "qwen3.8-flash-next-uncensored"}]})
        return httpx.Response(200, json={"choices": [{"message": {"content": "ok"}}]})

    mock_client = httpx.AsyncClient(transport=httpx.MockTransport(mock_llm), base_url="http://127.0.0.1:8080/v1")
    router = LlamaSwapRouter(cfg.llm, http_client=mock_client)
    app = create_app(cfg, config_file=cfg_file, runtime_dir=tools_root, router=router)

    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8787") as client:
            r_doc = await client.get("/api/doctor")
            assert r_doc.status_code == 200
            doc_data = r_doc.json()
            assert doc_data["broken_count"] >= 1
            strix_doc = next(t for t in doc_data["tools"] if t["name"] == "strix")
            assert strix_doc["status"] == TOOL_STATE_BROKEN

            r_arch = await client.get("/api/architecture")
            assert r_arch.status_code == 200
            arch_data = r_arch.json()
            strix_arch = next(t for t in arch_data["tools"] if t["tool"] == "strix")
            assert strix_arch["status"] == TOOL_STATE_BROKEN
            assert strix_arch["health_status"] == TOOL_STATE_BROKEN
            assert strix_arch["ready"] is False
            assert strix_arch["health_error"]

            # Repair strix binary and call POST /api/doctor/refresh
            _write_script(tools_root / "venvs" / "strix" / "bin" / "strix", "#!/bin/sh\necho 'strix 1.0.0'\n")
            r_ref = await client.post("/api/doctor/refresh")
            assert r_ref.status_code == 200
            ref_data = r_ref.json()
            strix_after = next(t for t in ref_data["tools"] if t["name"] == "strix")
            assert strix_after["status"] == TOOL_STATE_READY
            assert strix_after["installed"] is True

            r_arch2 = await client.get("/api/architecture?refresh=true")
            assert r_arch2.status_code == 200
            strix_arch2 = next(t for t in r_arch2.json()["tools"] if t["tool"] == "strix")
            assert strix_arch2["status"] == TOOL_STATE_READY
            assert strix_arch2["ready"] is True
