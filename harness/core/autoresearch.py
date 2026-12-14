"""Autoresearch core contracts: TargetProfile + ResultsLedger (Karpathy-style loop).

Modeled on karpathy/autoresearch (`program.md` + `results.tsv` + keep/discard ratchet):

- ``TargetProfile``  — the live architecture map of a target (stack, WAF, ports,
  endpoints, parameters, auth surfaces, per-layer coverage counters). Persisted at
  ``mission_dir/target_profile.json``; every KEEP iteration enriches it so wave N+1
  is strictly better informed than wave N. It is ALSO the Phase-0 resume marker.
- ``ResultsLedger``  — append-only ``mission_dir/results.tsv`` experiment ledger:
  one tab-separated row per counted iteration (outcome, info gain, decision, lesson).

Both are pure state modules: no tools, no LLM, no asyncio.
"""

from __future__ import annotations

import json
import re
import time
from pathlib import Path
from typing import Any, Awaitable, Iterable

# Every assessment layer the planner/coverage engine can exercise.
ALL_ASSESSMENT_LAYERS: tuple[str, ...] = (
    "network",
    "tls",
    "web_recon",
    "web_cve",
    "web_probe",
    "web_sqli",
    "api_surface",
    "database",
    "host_cve",
    "lan_shares",
    "wifi",
    "account_takeover",
    "surface_exposure",
    "side_door",
    "api_exhaustion",
    "auth_fuzz",
    "deep_exploit",
)

# Compact fingerprints used to tag tech stack markers found in structured tool output.
TECH_FINGERPRINT_PATTERNS: dict[str, tuple[str, ...]] = {
    "nginx": ("nginx",),
    "apache": ("apache", "httpd"),
    "caddy": ("caddy",),
    "cloudflare": ("cloudflare", "cf-ray"),
    "cloudfront": ("cloudfront", "server: cloudfront"),
    "akamai": ("akamai",),
    "react": ("react", "__next"),
    "nextjs": ("next.js", "nextjs", "_next"),
    "vue": ("vue", "nuxt"),
    "angular": ("angular",),
    "fastapi": ("fastapi", "uvicorn"),
    "django": ("django", "csrftoken"),
    "flask": ("flask", "werkzeug"),
    "express": ("express", "x-powered-by: express"),
    "spring": ("spring", "springboot"),
    "rails": ("rails", "x-runtime"),
    "wordpress": ("wordpress", "wp-content", "wp-json"),
    "woocommerce": ("woocommerce", "wc-store"),
    "graphql": ("graphql",),
    "grpc": ("grpc",),
    "jwt": ("jwt", "bearer"),
    "oauth": ("oauth", "oidc"),
    "firebase": ("firebase", "identitytoolkit", "firebaseio"),
    "supabase": ("supabase",),
    "openssh": ("openssh", "ssh-2.0"),
    "postgresql": ("postgresql", "postgres", "5432"),
    "mysql": ("mysql", "mariadb", "3306"),
    "redis": ("redis", "6379"),
    "mongodb": ("mongodb", "27017"),
    "docker": ("docker", "docker-proxy"),
    "kubernetes": ("kubernetes", "kubelet", "k3s"),
    "iis": ("microsoft-iis",),
    "php": ("php", "x-powered-by: php"),
    "tomcat": ("tomcat",),
    "jenkins": ("jenkins",),
    "grafana": ("grafana",),
    "kibana": ("kibana",),
}

_AUTH_SURFACE_MARKERS = (
    "/login", "/signin", "/sign-in", "/logon", "/auth", "/oauth", "/oidc", "/sso",
    "/admin", "/administrator", "/console", "/dashboard", "/account", "/billing",
    "/subscription", "/member", "/user/profile", "/api/token", "/api/auth", "/api/login",
    "/wp-login", "/xmlrpc.php", "/.well-known/openid-configuration",
)

_WAF_MARKERS = (
    "cloudflare",
    "akamai",
    "aws waf",
    "mod_security",
    "modsecurity",
    "imperva",
    "incapsula",
    "sucuri",
    "fastly",
    "wallarm",
    "dotdefender",
    "datadome",
    "perimeterx",
    "vercel",
    "ddos-guard",
    "f5 big-ip",
    "barracuda",
    "fortiweb",
)

RESULTS_TSV_NAME = "results.tsv"
TARGET_PROFILE_JSON = "target_profile.json"

# Typed negative constraints (Karpathy ratchet): every DISCARD with a diagnosable
# cause must be remembered as a machine-checkable constraint so the same failure is
# never paid for twice.
CONSTRAINT_TYPES: tuple[str, ...] = (
    "WAF_LIMIT",       # provider throttles/blocks this query class
    "BAD_FLAG",        # tool rejects this flag/argument
    "TIMEOUT_SCOPE",   # this scope/tool combo exceeds the time budget
    "AUTH_WALL",       # component requires credentials the operator has not granted
    "DEAD_VECTOR",     # layer produced only discards after tier escalation
    "SCOPE_BOUNDARY",  # address outside the operator allowlist
)


_REJECTED_FLAG_RES: tuple[re.Pattern[str], ...] = (
    re.compile(r"flag provided but not defined:\s*(-+[A-Za-z0-9][A-Za-z0-9_-]*)", re.IGNORECASE),
    re.compile(r"invalid value .*? for flag\s+(-+[A-Za-z0-9][A-Za-z0-9_-]*)", re.IGNORECASE),
    re.compile(r"(?:unknown|unrecognized|invalid)\s+(?:flag|option|argument)s?:\s*(-+[A-Za-z0-9][A-Za-z0-9_-]*)", re.IGNORECASE),
)


def _extract_rejected_flag(error_blob: str, arg_list: list[str]) -> str:
    """Parse the exact offending CLI flag from tool stderr/stdout; return '' if none found."""
    blob = error_blob or ""
    for rx in _REJECTED_FLAG_RES:
        m = rx.search(blob)
        if m:
            cand = m.group(1).strip()
            if cand.startswith("-"):
                return cand
    # If the error explicitly says unrecognized positional arguments (e.g. duplicate URL), do NOT blame an innocent flag
    if re.search(r"unrecognized arguments:\s*https?://", blob, re.IGNORECASE):
        return ""
    # Only fall back to a flag from arg_list if it is NOT a core target/mode flag
    protected = {"-u", "--url", "--target", "--mode", "-l", "-d"}
    for a in arg_list:
        if a.startswith("-") and a.lower() not in protected:
            return a
    return ""


def derive_negative_constraint(
    *,
    outcome_class: str,
    error_kind: str = "",
    args: Iterable[str] | None = None,
    summary: str = "",
    tool: str = "",
    stderr: str = "",
    stdout: str = "",
) -> tuple[str, str, str] | None:
    """Map a failed try to (constraint_type, pattern, remediation) or None.

    ``pattern`` is the machine-matchable fingerprint (a flag, a host, a query class);
    planners strip/skip future variations matching it instead of re-running the same
    dead experiment.
    """
    arg_list = [str(a) for a in (args or [])]
    low_summary = str(summary or "").lower()

    if outcome_class == "SCOPE_BLOCKED" or error_kind == "SCOPE_BLOCKED":
        return ("SCOPE_BOUNDARY", str(summary or "")[:120], "Only target addresses inside the operator allowlist.")
    if outcome_class == "WAF_OR_RATE_LIMITED" or error_kind == "RATE_LIMITED":
        return (
            "WAF_LIMIT",
            f"tool={tool}" if tool else "rate-limit",
            "Use --stealth / lower rate / different header profile; do not repeat this exact query at full speed.",
        )
    if outcome_class == "SYNTAX_OR_ENV_ERR" or error_kind == "SYNTAX_ERR":
        error_blob = f"{stderr}\n{stdout}\n{summary}"
        flag = _extract_rejected_flag(error_blob, arg_list)
        if not flag:
            return None
        return ("BAD_FLAG", f"tool={tool} flag={flag}".strip(), f"Drop or replace flag {flag!r}; tool rejects it in this build.")
    if outcome_class == "TIMEOUT" or error_kind == "TIMEOUT":
        return (
            "TIMEOUT_SCOPE",
            f"tool={tool} args={' '.join(arg_list[:6])}".strip(),
            "Narrow the scope (top-ports, shallower depth, subset of targets) or split into smaller tries.",
        )
    if outcome_class == "AUTH_REQUIRED" or error_kind == "AUTH_REQUIRED":
        return ("AUTH_WALL", f"tool={tool}" if tool else "auth_wall", "Component requires operator-supplied credentials/session before further probing.")
    if any(m in low_summary for m in ("401", "403", "unauthorized", "forbidden", "login required")):
        return ("AUTH_WALL", f"tool={tool}" if tool else "auth_wall", "Responses indicate an auth wall; request credentials from the operator instead of brute-forcing.")
    return None


def _sanitize_cell(value: Any) -> str:
    return str(value if value is not None else "").replace("\t", " ").replace("\r", " ").replace("\n", " ").strip()


def fingerprint_tech(text: str) -> list[str]:
    """Return tech tags whose fingerprints appear in the given text blob."""
    low = str(text).lower()
    hits: list[str] = []
    for tag, patterns in TECH_FINGERPRINT_PATTERNS.items():
        if any(p in low for p in patterns) and tag not in hits:
            hits.append(tag)
    return hits


class TargetProfile:
    """Durable, incrementally enriched architecture map of one mission target."""

    def __init__(self, target: str, path: Path | str) -> None:
        self.path = Path(path)
        self.target = target
        self.kind: str = "host"
        self.generated_at: str = ""
        self.open_ports: list[dict[str, Any]] = []
        self.services: list[str] = []
        self.technologies: list[str] = []
        self.packages: list[dict[str, Any]] = []
        self.known_cves: list[dict[str, Any]] = []
        self.endpoints: list[str] = []
        self.params: list[str] = []
        self.auth_surfaces: list[str] = []
        self.waf_detected: bool = False
        self.waf_vendor: str = ""
        self.tls_notes: list[str] = []
        self.notes: list[str] = []
        self.narrative: str = ""
        self.profiling_steps: int = 0
        self.profiled: bool = False
        self.layer_coverage: dict[str, int] = {layer: 0 for layer in ALL_ASSESSMENT_LAYERS}
        if self.path.exists():
            self._load(self._read_raw() or {})

    # --- persistence ---
    def _read_raw(self) -> dict[str, Any] | None:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else None
        except Exception:
            return None

    @classmethod
    def load_existing(cls, target: str, mission_dir: Path | str) -> "TargetProfile | None":
        path = Path(mission_dir) / TARGET_PROFILE_JSON
        if not path.exists():
            return None
        try:
            return cls(target, path)
        except Exception:
            return None

    def _load(self, data: dict[str, Any]) -> None:
        self.target = str(data.get("target") or self.target)
        self.kind = str(data.get("kind") or "host")
        self.generated_at = str(data.get("generated_at") or "")
        self.open_ports = [p for p in data.get("open_ports") or [] if isinstance(p, dict)]
        self.services = [str(s) for s in data.get("services") or []]
        self.technologies = [str(t) for t in data.get("tech_stack") or data.get("technologies") or []]
        self.packages: list[dict[str, Any]] = [p for p in data.get("packages") or [] if isinstance(p, dict)]
        self.known_cves: list[dict[str, Any]] = [c for c in data.get("known_cves") or [] if isinstance(c, dict)]
        self.endpoints = [str(e) for e in data.get("endpoints") or data.get("endpoint_samples") or []]
        self.params = [str(p) for p in data.get("params") or []]
        self.auth_surfaces = [str(a) for a in data.get("auth_surfaces") or []]
        self.waf_detected = bool(data.get("waf_detected"))
        self.waf_vendor = str(data.get("waf_vendor") or "")
        self.tls_notes = [str(t) for t in data.get("tls_notes") or []]
        self.notes = [str(n) for n in data.get("notes") or []]
        self.narrative = str(data.get("narrative") or "")
        self.profiling_steps = int(data.get("profiling_steps") or 0)
        self.profiled = bool(data.get("profiled"))
        cov = data.get("layer_coverage") or {}
        self.layer_coverage = {layer: int(cov.get(layer, 0)) for layer in ALL_ASSESSMENT_LAYERS}
        if not self.waf_detected and self.technologies:
            for tag in self.technologies:
                if tag.lower() in _WAF_MARKERS:
                    self.waf_detected, self.waf_vendor = True, tag
                    break

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "kind": self.kind,
            "generated_at": self.generated_at or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "open_ports": self.open_ports,
            "services": self.services,
            "tech_stack": self.technologies,  # legacy key kept for resume compatibility
            "technologies": self.technologies,
            "packages": self.packages,
            "known_cves": self.known_cves,
            "endpoint_samples": self.endpoints[:60],  # legacy key kept
            "endpoints": self.endpoints,
            "endpoint_count": len(self.endpoints),
            "params": self.params,
            "auth_surfaces": self.auth_surfaces,
            "waf_detected": self.waf_detected,
            "waf_vendor": self.waf_vendor,
            "waf": self.waf_vendor,
            "tls_notes": self.tls_notes,
            "notes": self.notes,
            "narrative": self.narrative,
            "profiling_steps": self.profiling_steps,
            "profiled": self.profiled,
            "layer_coverage": self.layer_coverage,
            "architecture_summary": self.to_prompt_summary(),
        }

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(self.to_dict(), indent=2), encoding="utf-8")

    def mark_profiled(self, *, steps_used: int = 0) -> None:
        if not self.waf_detected and self.technologies:
            for tag in self.technologies:
                low = tag.lower()
                if any(m in low for m in _WAF_MARKERS):
                    self.waf_detected, self.waf_vendor = True, tag
                    break
        self.profiled = True
        self.profiling_steps = steps_used or self.profiling_steps
        self.generated_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        self.save()

    # --- incremental enrichment (called on every KEEP) ---
    def update_from_result(
        self,
        result: Any,
        *,
        layer: str,
        variation_id: str = "",
        decision: str = "",
        new_signals_count: int = 0,
    ) -> list[str]:
        """Absorb a StructuredToolResult into the profile. Returns NEW discovery labels.

        Discovery labels look like ``tech:nextjs``, ``port:443``, ``endpoint:/api/v1/me``,
        ``param:userId``, ``auth:/admin``, ``waf:cloudflare`` — the orchestrator emits
        ``profile_updated`` when this list is non-empty.
        """
        new: list[str] = []
        seen_ports = {int(p.get("port", 0)) for p in self.open_ports if isinstance(p, dict)}
        for asset in getattr(result, "discovered_assets", None) or []:
            if not isinstance(asset, dict):
                continue
            for p in asset.get("ports") or []:
                pnum = int(p.get("port", 0)) if isinstance(p, dict) else 0
                if pnum and pnum not in seen_ports:
                    seen_ports.add(pnum)
                    self.open_ports.append(p if isinstance(p, dict) else {"port": pnum})
                    new.append(f"port:{pnum}")
                    svc = str(p.get("service") or p.get("name") or "") if isinstance(p, dict) else ""
                    if svc and f"{pnum}/{svc}" not in self.services:
                        self.services.append(f"{pnum}/{svc}")
            for t in asset.get("tech_stack") or []:
                self._add_tech(str(t), new)
        for ep in getattr(result, "discovered_endpoints", None) or []:
            ep_s = str(ep)
            if ep_s and ep_s not in self.endpoints:
                self.endpoints.append(ep_s)
                new.append(f"endpoint:{ep_s}")
                low = ep_s.lower()
                if any(m in low for m in _AUTH_SURFACE_MARKERS) and ep_s not in self.auth_surfaces:
                    self.auth_surfaces.append(ep_s)
                    new.append(f"auth:{ep_s}")
        for pm in getattr(result, "discovered_params", None) or []:
            pm_s = str(pm)
            if pm_s and pm_s not in self.params:
                self.params.append(pm_s)
                new.append(f"param:{pm_s}")
        for note in getattr(result, "tls_notes", None) or []:
            note_s = str(note)
            if note_s and note_s not in self.tls_notes:
                self.tls_notes.append(note_s)
        blob = " ".join(
            [
                str(getattr(result, "summary_text", "") or ""),
                json.dumps(getattr(result, "raw_json", None) or {}, default=str)[:4000],
            ]
        )
        for tag in fingerprint_tech(blob):
            self._add_tech(tag, new)
        self.layer_coverage[layer] = self.layer_coverage.get(layer, 0) + 1
        if new:
            self.save()
        return new

    def _add_tech(self, tag: str, new: list[str]) -> None:
        tag = tag.strip().lower()
        if not tag:
            return
        if tag in _WAF_MARKERS and not self.waf_detected:
            self.waf_detected, self.waf_vendor = True, tag
            new.append(f"waf:{tag}")
        if tag not in self.technologies:
            self.technologies.append(tag)
            new.append(f"tech:{tag}")

    # --- planning helpers ---
    def underexplored_layers(
        self,
        relevant_layers: Iterable[str] | None = None,
        min_tries_per_layer: int = 2,
    ) -> list[str]:
        scope = list(relevant_layers) if relevant_layers is not None else list(ALL_ASSESSMENT_LAYERS)
        counts = [(self.layer_coverage.get(layer, 0), -i, layer) for i, layer in enumerate(scope)]
        counts.sort()
        out = [layer for tries, _, layer in counts if tries < max(1, int(min_tries_per_layer))]
        return out if out else [layer for _, _, layer in counts]

    def relevant_layers(self, target_kind: str, open_ports: set[int] | None = None) -> list[str]:
        ports = open_ports if open_ports is not None else {int(p.get("port", 0)) for p in self.open_ports}
        http = bool({80, 443, 8000, 8080, 8443, 3000, 5000} & ports) or self.kind == "url" or target_kind == "url"
        layers = ["network"]
        if http or self.kind == "url":
            layers += ["tls", "web_recon", "web_cve", "web_probe", "web_sqli", "api_surface",
                       "surface_exposure", "side_door", "api_exhaustion"]
        if ports & {5432, 3306, 6379, 27017, 1433}:
            layers.append("database")
        if ports & {445, 139, 111, 2049}:
            layers.append("lan_shares")
        if target_kind in ("host", "local_path"):
            layers.append("host_cve")
        if target_kind == "wifi":
            layers.append("wifi")
        if target_kind == "account":
            layers.append("account_takeover")
        return layers

    def matches_tech(self, text: str) -> bool:
        """True when `text` references any technology/port/endpoint already profiled."""
        low = str(text).lower()
        for tag in self.technologies:
            if tag in low:
                return True
        for p in self.open_ports:
            if str(p.get("port", "")) and str(p.get("port")) in low:
                return True
        for ep in self.endpoints[:60]:
            tail = str(ep).rstrip("/").split("//", 1)[-1]
            path = "/" + tail.split("/", 1)[1] if "/" in tail else ""
            if path and len(path) > 2 and path.lower() in low:
                return True
        return False

    def to_prompt_summary(self) -> str:
        """Compact (< ~300 token) architecture + coverage block for LLM prompts."""
        cov = ", ".join(f"{layer}={n}" for layer, n in self.layer_coverage.items() if n) or "none"
        ports = ",".join(str(p.get("port")) for p in self.open_ports[:20]) or "unknown"
        parts = [
            f"TARGET PROFILE ({self.kind}): ports=[{ports}];",
            f"stack={','.join(self.technologies[:20]) or 'unfingerprinted'};",
            f"WAF={'yes:' + self.waf_vendor if self.waf_detected else 'none observed'};",
            f"endpoints={len(self.endpoints)} (samples: {', '.join(self.endpoints[:8]) or '-'});",
            f"params={len(self.params)} (samples: {', '.join(self.params[:8]) or '-'});",
            f"auth surfaces={len(self.auth_surfaces)} (samples: {', '.join(self.auth_surfaces[:6]) or '-'});",
            f"layer coverage tries: {cov}.",
        ]
        if self.narrative:
            parts.append(f"Architecture note: {self.narrative[:400]}")
        return " ".join(parts)


class ResultsLedger:
    """Append-only `results.tsv` experiment ledger (Karpathy `autoresearch` ratchet)."""

    HEADER = (
        "iteration",
        "wave",
        "phase",
        "layer",
        "component",
        "tool",
        "variation",
        "outcome",
        "info_gain",
        "decision",
        "duration_s",
        "lesson",
    )

    def __init__(self, path: Path | str) -> None:
        self.path = Path(path)
        if not self.path.exists():
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.path.write_text("\t".join(self.HEADER) + "\n", encoding="utf-8")

    def append(
        self,
        *,
        iteration: int,
        wave: int,
        phase: str,
        layer: str,
        component: str,
        tool: str,
        variation: str,
        outcome: str,
        info_gain: float,
        decision: str,
        duration_s: float,
        lesson: str,
    ) -> None:
        row = [
            str(int(iteration)),
            str(int(wave)),
            _sanitize_cell(phase),
            _sanitize_cell(layer),
            _sanitize_cell(component),
            _sanitize_cell(tool),
            _sanitize_cell(variation),
            _sanitize_cell(outcome),
            f"{float(info_gain):.4f}",
            _sanitize_cell(decision).upper(),
            f"{float(duration_s):.2f}",
            _sanitize_cell(lesson)[:220],
        ]
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write("\t".join(row) + "\n")

    def read_rows(self, limit: int = 200) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []
        lines = [ln for ln in self.path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        rows: list[dict[str, Any]] = []
        for ln in lines[1:][-max(1, int(limit)):]:
            cells = ln.split("\t")
            cells += [""] * (len(self.HEADER) - len(cells))
            row = dict(zip(self.HEADER, cells))
            try:
                row["iteration"] = int(row["iteration"])
                row["wave"] = int(row["wave"])
                row["info_gain"] = float(row["info_gain"])
                row["duration_s"] = float(row["duration_s"])
            except ValueError:
                continue
            rows.append(row)
        return rows

    def stats(self) -> dict[str, Any]:
        rows = self.read_rows(limit=100_000)
        return {
            "total": len(rows),
            "keeps": sum(1 for r in rows if r["decision"] == "KEEP"),
            "discards": sum(1 for r in rows if r["decision"] == "DISCARD"),
            "waves": max((r["wave"] for r in rows), default=0) + 1 if rows else 0,
        }

    def top_keeps(self, n: int = 5) -> list[dict[str, Any]]:
        keeps = [r for r in self.read_rows(limit=100_000) if r["decision"] == "KEEP"]
        keeps.sort(key=lambda r: r["info_gain"], reverse=True)
        return keeps[: max(1, int(n))]

    def raw_text(self) -> str:
        return self.path.read_text(encoding="utf-8") if self.path.exists() else ""
