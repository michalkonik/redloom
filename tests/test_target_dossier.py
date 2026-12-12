"""Tests for the incremental TargetDossierStore and /api/findings endpoints + UI stability."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from harness.config import HarnessConfig
from harness.core.dossier import TargetDossierStore
from harness.server.app import create_app


def test_dossier_incremental_device_and_tool_merge(tmp_path: Path) -> None:
    store_path = tmp_path / "target_dossier.json"
    dossier = TargetDossierStore(store_path)

    # 1. LAN discovery registers devices
    dossier.record_lan_devices(
        [
            {"ip": "192.168.0.244", "hostname": "nas.lan", "mac": "AA:BB:CC:DD:EE:FF", "state": "REACHABLE"},
            {"ip": "192.168.0.1", "hostname": "router.lan", "mac": "11:22:33:44:55:66", "state": "UP"},
        ],
        subnet="192.168.0.0/24",
        wifi_ssid="LabWiFi",
    )

    # 2. device_identity enriches identity fields
    dossier.record_tool_run(
        {
            "tool": "device_identity",
            "target": "192.168.0.244",
            "args": [],
            "exit_code": 0,
            "duration_s": 0.4,
            "summary": "device_identity completed",
            "stdout_excerpt": (
                "Target host: 192.168.0.244\n"
                "Reverse DNS (PTR): nas.lan (aliases: none)\n"
                "ARP Neighbor: MAC=AA:BB:CC:DD:EE:FF iface=wlan0 state=REACHABLE\n"
                "mDNS (avahi-resolve): 192.168.0.244 nas.local\n"
                "ICMP Ping: reachable (ttl=64 -> likely Linux/Android/IoT/macOS, rtt=1.2 ms)\n"
            ),
        }
    )

    # 3. nmap discovers ports
    dossier.record_tool_run(
        {
            "tool": "nmap",
            "target": "192.168.0.244",
            "args": ["-sV", "--top-ports", "200"],
            "exit_code": 0,
            "duration_s": 8.3,
            "summary": "Found 2 open ports",
            "discovered_ports": [
                {"port": 22, "proto": "tcp", "service": "ssh", "version": "OpenSSH 9.6"},
                {"port": 8080, "proto": "tcp", "service": "http", "version": "nginx 1.24"},
            ],
        }
    )

    # 4. http_probe targeting URL on the same IP merges into the existing device dossier
    dossier.record_tool_run(
        {
            "tool": "http_probe",
            "target": "http://192.168.0.244:8080",
            "args": ["--mode", "recon"],
            "exit_code": 0,
            "duration_s": 1.1,
            "summary": "HTTP 200 Admin Console",
            "discovered_endpoints": ["http://192.168.0.244:8080/api/status"],
            "candidate_findings": [
                {"title": "Unauthenticated status endpoint", "severity": "MEDIUM", "evidence": "200 OK /api/status"}
            ],
        }
    )

    # Reload from disk to verify persistence
    reloaded = TargetDossierStore(store_path)
    snap = reloaded.build_snapshot()
    assert snap["total_targets"] == 2
    assert snap["total_candidate_findings"] == 1
    assert snap["total_tools_run"] == 3

    nas = next(t for t in snap["targets"] if t["target"] == "192.168.0.244")
    assert nas["kind"] == "device"
    assert nas["identity"]["os_hint"] == "Linux/Android/IoT/macOS"
    assert nas["identity"]["mdns"] == "192.168.0.244 nas.local"
    assert len(nas["ports"]) == 2
    assert "http://192.168.0.244:8080" in nas["endpoints"]
    assert "http://192.168.0.244:8080/api/status" in nas["endpoints"]
    assert [tr["tool"] for tr in nas["tools_used"]] == ["device_identity", "nmap", "http_probe"]

    md = reloaded.export_markdown()
    assert "## 192.168.0.244" in md
    assert "OpenSSH 9.6" in md
    assert "Unauthenticated status endpoint" in md
    assert "`nmap -sV --top-ports 200`" in md

    reloaded.clear()
    assert reloaded.build_snapshot()["total_targets"] == 0


def test_findings_api_endpoints_and_ui_markup(tmp_path: Path) -> None:
    cfg = HarnessConfig()
    app = create_app(cfg, runtime_dir=tmp_path)
    rt = app.state.runtime
    rt.dossier.record_tool_run(
        {
            "tool": "httpx",
            "target": "https://demo.local",
            "args": ["-title", "-tech-detect"],
            "exit_code": 0,
            "duration_s": 1.5,
            "summary": "200 OK [Demo App]",
            "candidate_findings": [{"title": "Missing HSTS", "severity": "LOW", "evidence": "No Strict-Transport-Security"}],
        }
    )

    with TestClient(app) as client:
        r = client.get("/api/findings")
        assert r.status_code == 200
        body = r.json()
        assert body["total_targets"] == 1
        assert body["targets"][0]["target"] == "https://demo.local"
        assert body["targets"][0]["kind"] == "web_app"
        assert body["targets"][0]["tools_used"][0]["tool"] == "httpx"

        r_md = client.get("/api/findings/export")
        assert r_md.status_code == 200
        assert "https://demo.local" in r_md.text
        assert "Missing HSTS" in r_md.text

        r_html = client.get("/")
        assert r_html.status_code == 200
        assert "workspace-resizer" in r_html.text
        assert "btn-jump-latest" in r_html.text
        assert "dossier-toolbar" in r_html.text
        assert "fixed-table" in r_html.text

        r_clear = client.post("/api/findings/clear")
        assert r_clear.status_code == 200
        assert r_clear.json()["total_targets"] == 0
