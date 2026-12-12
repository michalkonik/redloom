"""Incremental Target Dossier store for the Findings tab.

Documents every target app, web URL, LAN device, or subnet investigated by either
the conversational OperatorChatAgent or background MissionOrchestrator runs, including:
  - Target identity (IP, hostname, MAC, OS hint, WiFi/subnet)
  - Open ports & services (deduplicated)
  - Discovered endpoints / URLs
  - Verified Tier A/B findings & observed candidate findings
  - Complete chronological log of every tool used against each target
"""

from __future__ import annotations

import ipaddress
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def classify_target_kind(target: str) -> str:
    t = (target or "").strip()
    if t.startswith(("http://", "https://")):
        return "web_app"
    if "/" in t and not t.startswith("/"):
        return "network"
    if t.lower() in ("local-lan", "lan", "wifi"):
        return "network"
    try:
        ipaddress.ip_address(t)
        return "device"
    except ValueError:
        pass
    return "host"


def normalize_target_key(target: str) -> str:
    t = (target or "").strip()
    if not t:
        return "unknown"
    if t.startswith(("http://", "https://")):
        parsed = urlparse(t)
        scheme = (parsed.scheme or "http").lower()
        netloc = (parsed.netloc or "").lower()
        if netloc:
            return f"{scheme}://{netloc}"
    return t.rstrip("/")


class TargetDossierStore:
    """Incrementally documents target apps/devices, discovered details, findings, and tools used."""

    def __init__(self, persist_path: Path | None = None) -> None:
        self.persist_path = Path(persist_path) if persist_path is not None else None
        self._targets: dict[str, dict[str, Any]] = {}
        self._load()

    def _load(self) -> None:
        if self.persist_path is None or not self.persist_path.exists():
            return
        try:
            raw = json.loads(self.persist_path.read_text(encoding="utf-8"))
            if isinstance(raw, dict) and isinstance(raw.get("targets"), dict):
                self._targets = raw["targets"]
        except Exception:
            self._targets = {}

    def _save(self) -> None:
        if self.persist_path is None:
            return
        try:
            self.persist_path.parent.mkdir(parents=True, exist_ok=True)
            self.persist_path.write_text(
                json.dumps({"targets": self._targets}, indent=2, ensure_ascii=False),
                encoding="utf-8",
            )
        except Exception:
            pass

    def clear(self) -> None:
        self._targets = {}
        self._save()

    def _resolve_key(self, target: str) -> str:
        """Resolve a tool target to an existing device/host dossier if it's a URL pointing to a known IP."""
        key = normalize_target_key(target)
        if key.startswith(("http://", "https://")):
            host = (urlparse(key).hostname or "").strip()
            if host and host in self._targets:
                return host
        return key

    def ensure_target(self, target: str, *, kind: str | None = None) -> dict[str, Any]:
        key = self._resolve_key(target)
        now = _utc_now()
        entry = self._targets.get(key)
        if entry is None:
            entry = {
                "target": key,
                "kind": kind or classify_target_kind(key),
                "first_seen": now,
                "last_updated": now,
                "identity": {},
                "ports": [],
                "endpoints": [],
                "verified_findings": [],
                "candidate_findings": [],
                "tools_used": [],
                "notes": [],
            }
            self._targets[key] = entry
        else:
            entry["last_updated"] = now
            if kind and entry.get("kind") == "host":
                entry["kind"] = kind
        return entry

    def record_lan_devices(
        self,
        devices: list[dict[str, Any]],
        *,
        subnet: str = "",
        wifi_ssid: str = "",
    ) -> None:
        """Register or update every LAN device discovered via ARP / nmap -sn."""
        for dev in devices:
            ip = str(dev.get("ip") or "").strip()
            if not ip:
                continue
            entry = self.ensure_target(ip, kind="device")
            ident = entry["identity"]
            ident["ip"] = ip
            if dev.get("hostname"):
                ident["hostname"] = str(dev["hostname"])
            if dev.get("mac"):
                ident["mac"] = str(dev["mac"])
            if dev.get("state"):
                ident["state"] = str(dev["state"])
            if subnet:
                ident["subnet"] = subnet
            if wifi_ssid:
                ident["wifi_ssid"] = wifi_ssid
        self._save()

    def record_device_identity(self, target: str, stdout_text: str) -> None:
        """Parse passive device_identity output into structured identity fields."""
        if not target or not stdout_text:
            return
        entry = self.ensure_target(target, kind=classify_target_kind(target))
        ident = entry["identity"]
        for line in stdout_text.splitlines():
            low = line.lower()
            if low.startswith("reverse dns (ptr):") and "not resolved" not in low:
                ident["hostname"] = line.split(":", 1)[1].strip()
            elif low.startswith("arp neighbor:") and "not currently" not in low:
                m_mac = re.search(r"MAC=([^\s]+)", line)
                m_if = re.search(r"iface=([^\s]+)", line)
                m_st = re.search(r"state=([^\s]+)", line)
                if m_mac:
                    ident["mac"] = m_mac.group(1)
                if m_if:
                    ident["interface"] = m_if.group(1)
                if m_st:
                    ident["state"] = m_st.group(1)
            elif low.startswith("mdns (avahi-resolve):"):
                ident["mdns"] = line.split(":", 1)[1].strip()
            elif low.startswith("icmp ping:") and "reachable" in low:
                ident["icmp"] = line.split(":", 1)[1].strip()
                m_os = re.search(r"likely\s+([^,)]+)", line, re.IGNORECASE)
                if m_os:
                    ident["os_hint"] = m_os.group(1).strip()
        self._save()

    def record_tool_run(self, rec: dict[str, Any]) -> dict[str, Any]:
        """Incrementally merge a single tool execution record into the target's dossier."""
        target = str(rec.get("target") or "").strip() or "local-lan"
        tool = str(rec.get("tool") or "tool").strip()
        entry = self.ensure_target(target)
        now = _utc_now()

        # If tool targeted a URL on a known IP dossier, preserve the URL as an endpoint
        if target.startswith(("http://", "https://")) and target != entry["target"]:
            if target not in entry["endpoints"]:
                entry["endpoints"].append(target)

        # Parse device_identity output automatically
        if tool == "device_identity" and rec.get("stdout_excerpt"):
            self.record_device_identity(target, str(rec["stdout_excerpt"]))

        # Merge discovered ports (deduplicated by port + proto)
        existing_ports = {
            (int(p.get("port", 0)), str(p.get("proto", "tcp")).lower()): p
            for p in entry["ports"]
            if p.get("port") is not None
        }
        for p in rec.get("discovered_ports") or []:
            if "port" not in p:
                continue
            try:
                pnum = int(p["port"])
            except (TypeError, ValueError):
                continue
            proto = str(p.get("proto") or "tcp").lower()
            cur = existing_ports.get((pnum, proto))
            if cur is None:
                item = {
                    "port": pnum,
                    "proto": proto,
                    "service": str(p.get("service") or ""),
                    "version": str(p.get("version") or ""),
                    "source_tool": tool,
                }
                entry["ports"].append(item)
                existing_ports[(pnum, proto)] = item
            else:
                if p.get("service") and not cur.get("service"):
                    cur["service"] = str(p["service"])
                if p.get("version") and len(str(p["version"])) > len(cur.get("version", "")):
                    cur["version"] = str(p["version"])
        entry["ports"].sort(key=lambda x: (int(x.get("port", 0)), str(x.get("proto", "tcp"))))

        # Merge discovered endpoints
        for ep in rec.get("discovered_endpoints") or []:
            ep_s = str(ep).strip()
            if ep_s and ep_s not in entry["endpoints"]:
                entry["endpoints"].append(ep_s)

        # Merge candidate findings (deduplicated)
        seen_cf = {
            (str(f.get("title", "")).lower(), str(f.get("tool", "")).lower(), str(f.get("evidence", ""))[:80].lower())
            for f in entry["candidate_findings"]
        }
        for cf in rec.get("candidate_findings") or []:
            title = str(cf.get("title") or cf.get("name") or cf.get("template_id") or "Observed signal").strip()
            sev = str(cf.get("severity") or "INFO").upper()
            ev = str(cf.get("evidence") or cf.get("proof_summary") or cf.get("matched_at") or "").strip()
            sig = (title.lower(), tool.lower(), ev[:80].lower())
            if sig not in seen_cf:
                entry["candidate_findings"].append(
                    {
                        "title": title,
                        "severity": sev,
                        "tool": tool,
                        "evidence": ev[:500],
                        "timestamp": now,
                    }
                )
                seen_cf.add(sig)

        # Append tool invocation record
        exit_code = int(rec.get("exit_code", 0) or 0)
        error_kind = str(rec.get("error_kind") or "")
        status = "ERROR" if (exit_code != 0 and error_kind) else "DONE"
        entry["tools_used"].append(
            {
                "tool": tool,
                "target": target,
                "args": list(rec.get("args") or []),
                "status": status,
                "error_kind": error_kind,
                "duration_s": round(float(rec.get("duration_s") or 0.0), 2),
                "summary": str(rec.get("summary") or "")[:400],
                "stdout_excerpt": str(rec.get("stdout_excerpt") or "")[:1500],
                "timestamp": now,
                "source": "chat_agent",
            }
        )
        # Keep last 80 tool records per target to keep JSON snappy
        if len(entry["tools_used"]) > 80:
            entry["tools_used"] = entry["tools_used"][-80:]

        entry["last_updated"] = now
        self._save()
        return entry

    def build_snapshot(self, missions: dict[str, Any] | None = None) -> dict[str, Any]:
        """Build the unified Findings & Target Dossier snapshot (chat + active/completed missions)."""
        merged: dict[str, dict[str, Any]] = json.loads(json.dumps(self._targets))

        for mid, orch in (missions or {}).items():
            target_raw = getattr(orch, "target", "") or ""
            key = normalize_target_key(target_raw)
            if key not in merged:
                merged[key] = {
                    "target": key,
                    "kind": classify_target_kind(key),
                    "first_seen": _utc_now(),
                    "last_updated": _utc_now(),
                    "identity": {"mission_id": mid, "mission_status": orch.status.value},
                    "ports": [],
                    "endpoints": [],
                    "verified_findings": [],
                    "candidate_findings": [],
                    "tools_used": [],
                    "notes": [],
                }
            entry = merged[key]
            entry["identity"]["mission_id"] = mid
            entry["identity"]["mission_status"] = orch.status.value

            # Merge MissionStore verified Tier A/B findings
            seen_vf = {
                (str(f.get("title", "")).lower(), str(f.get("affected_asset", "")).lower())
                for f in entry["verified_findings"]
            }
            for vf in orch.store.list_findings(mid):
                sig = (str(vf.get("title", "")).lower(), str(vf.get("affected_asset", "")).lower())
                if sig not in seen_vf:
                    entry["verified_findings"].append(vf)
                    seen_vf.add(sig)

            # Merge MissionStore tries into tools_used
            seen_try_ids = {t.get("try_id") for t in entry["tools_used"] if t.get("try_id") is not None}
            for tr in orch.store.list_tries(mid):
                tid = tr.get("id")
                if tid in seen_try_ids:
                    continue
                is_err = tr.get("outcome_class") in ("SYNTAX_OR_ENV_ERR", "TIMEOUT", "SCOPE_BLOCKED")
                entry["tools_used"].append(
                    {
                        "try_id": tid,
                        "tool": tr.get("tool_name", "tool"),
                        "target": target_raw,
                        "args": [],
                        "status": "ERROR" if is_err else "DONE",
                        "error_kind": tr.get("outcome_class", "") if is_err else "",
                        "duration_s": round(float(tr.get("duration_s") or 0.0), 2),
                        "summary": str(tr.get("lesson_learned") or tr.get("outcome_class") or "")[:400],
                        "stdout_excerpt": "",
                        "timestamp": tr.get("created_at") or _utc_now(),
                        "source": f"mission:{mid}",
                    }
                )
                seen_try_ids.add(tid)

            # Merge discovered assets (ports / urls)
            existing_ports = {
                (int(p.get("port", 0)), str(p.get("proto", "tcp")).lower())
                for p in entry["ports"]
                if p.get("port") is not None
            }
            for asset in orch.store.list_assets(mid):
                val = str(asset.get("value") or "").strip()
                atype = str(asset.get("asset_type") or "").lower()
                if atype in ("url", "endpoint") and val and val not in entry["endpoints"]:
                    entry["endpoints"].append(val)
                elif atype == "port" and val:
                    m = re.match(r"(\d+)(?:/(\w+))?", val)
                    if m:
                        pnum = int(m.group(1))
                        proto = (m.group(2) or "tcp").lower()
                        if (pnum, proto) not in existing_ports:
                            entry["ports"].append(
                                {"port": pnum, "proto": proto, "service": str(asset.get("metadata", "")), "version": "", "source_tool": "mission"}
                            )
                            existing_ports.add((pnum, proto))

        targets_list = sorted(
            merged.values(),
            key=lambda x: (
                len(x.get("verified_findings", [])) > 0,
                len(x.get("tools_used", [])) > 0,
                str(x.get("last_updated", "")),
            ),
            reverse=True,
        )

        total_verified = sum(len(t.get("verified_findings", [])) for t in targets_list)
        total_candidates = sum(len(t.get("candidate_findings", [])) for t in targets_list)
        total_tools_run = sum(len(t.get("tools_used", [])) for t in targets_list)

        return {
            "targets": targets_list,
            "total_targets": len(targets_list),
            "total_verified_findings": total_verified,
            "total_candidate_findings": total_candidates,
            "total_tools_run": total_tools_run,
        }

    def export_markdown(self, missions: dict[str, Any] | None = None) -> str:
        """Render the complete incremental target dossier as Markdown."""
        snap = self.build_snapshot(missions)
        lines = [
            "# Bounties Hunter — Target Findings & Dossier",
            "",
            f"- **Targets documented:** {snap['total_targets']}",
            f"- **Verified Tier A/B findings:** {snap['total_verified_findings']}",
            f"- **Observed signals / candidate findings:** {snap['total_candidate_findings']}",
            f"- **Total tool runs:** {snap['total_tools_run']}",
            "",
        ]
        for t in snap["targets"]:
            lines.append(f"## {t['target']} (`{t['kind']}`)")
            ident = t.get("identity") or {}
            if ident:
                ident_parts = [f"{k}: `{v}`" for k, v in ident.items() if v]
                lines.append(f"- **Identity:** {' | '.join(ident_parts)}")
            if t.get("ports"):
                p_str = ", ".join(
                    f"`{p['port']}/{p.get('proto', 'tcp')}` ({p.get('service') or '?'} {p.get('version') or ''})".strip()
                    for p in t["ports"]
                )
                lines.append(f"- **Open Ports:** {p_str}")
            if t.get("endpoints"):
                lines.append(f"- **Endpoints:** {', '.join(f'`{e}`' for e in t['endpoints'][:20])}")
            if t.get("verified_findings"):
                lines.append("")
                lines.append("### Verified Findings")
                for vf in t["verified_findings"]:
                    lines.append(
                        f"- **[{vf.get('tier', 'A')}/{vf.get('severity', 'INFO')}] {vf.get('title', '')}** "
                        f"(`{vf.get('affected_asset', '')}`) — {vf.get('proof_summary', '')}"
                    )
            if t.get("candidate_findings"):
                lines.append("")
                lines.append("### Observed Signals & Candidate Findings")
                for cf in t["candidate_findings"]:
                    lines.append(
                        f"- **[{cf.get('severity', 'INFO')}] {cf.get('title', '')}** (via `{cf.get('tool', '')}`) — {cf.get('evidence', '')}"
                    )
            if t.get("tools_used"):
                lines.append("")
                lines.append("### Tools Used")
                for tr in t["tools_used"]:
                    args = " ".join(tr.get("args") or [])
                    cmd = f"`{tr['tool']} {args}`".strip()
                    lines.append(f"- {cmd} [{tr.get('status', 'DONE')}, {tr.get('duration_s', 0)}s] — {tr.get('summary', '')}")
            lines.append("")
        return "\n".join(lines)
