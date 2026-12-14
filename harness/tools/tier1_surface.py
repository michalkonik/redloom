"""Built-in Tier-1 attack probes from the 2026 AI-agent attack playbook (`python3 -m harness.tools.tier1_surface`).

Implements the three simplest documented 2026 attack angles as deterministic, always-available
Python probes (no external binaries required):

- Angle 1.1 Unauthenticated APIs / shadow subdomains / origin IPs:
  `ct_logs` (Certificate Transparency subdomain mining), `origin_exposure` (CDN bypass /
  unshielded origin detection), `baas_mining` (Supabase/Firebase key + GraphQL introspection).
- Angle 1.2 Side-door portals: `subdomain_sweep` (aux hostname enumeration), `side_door`
  (off-the-shelf admin/helpdesk/wiki panels, permissive registration, default-credential posture).
- Angle 1.3 Unbounded API/token exhaustion: `exhaustion` (small burst against expensive
  endpoints; measures quota ceilings, 429/Retry-After, rate-limit headers, latency growth).

Output contract matches harness.tools.http_probe: JSON with endpoints/params/assets/
candidate_findings/signals, consumed by the Tier-1 adapters in harness.adapters.surface.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import re
import socket
import sys
import time
from urllib.parse import urlparse

import httpx


TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
JS_SRC_RE = re.compile(r"""["']([^"']+\.js(?:\?[^"']*)?)["']""")
# Supabase project origins embedded in client bundles (project-ref subdomains).
SUPABASE_URL_RE = re.compile(r"https://([a-z0-9]{10,30})\.supabase\.co", re.IGNORECASE)
# Firebase-style client config literals: apiKey/projectId/authDomain ("AIza..." is Google API key shape).
FIREBASE_KEY_RE = re.compile(r"AIza[0-9A-Za-z_\-]{20,50}")
FIREBASE_PROJECT_RE = re.compile(r"(?:projectId|authDomain)\s*[:=]\s*[\"']([a-z0-9\-]{4,60})[\"']", re.IGNORECASE)
# JWT-shaped anon/service keys (Supabase anon key is a JWT sent as `apikey`).
JWT_RE = re.compile(r"eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}")
CDN_SERVER_RE = re.compile(
    r"cloudflare|akamai|fastly|aws.?front|cdn|cloudfront|sucuri|incapsula|edge|vercel|netlify", re.IGNORECASE
)
CDN_HEADER_MARKERS = ("cf-ray", "cf-cache-status", "x-amz-cf-id", "x-cache", "via", "x-vercel-cache", "server: vercel")

# crt.sh Certificate Transparency search (documented BOSSAI/ARTEX first move: CT-log mining).
CT_LOG_URL = "https://crt.sh/?q=%25.{domain}&output=json"

# CDN public range feeds (origin-IP comparison per Angle 1.1).
CDN_RANGE_SOURCES = (
    ("cloudflare", "https://www.cloudflare.com/ips-v4"),
    ("cloudflare", "https://www.cloudflare.com/ips-v6"),
    ("aws-cloudfront", "https://ip-ranges.amazonaws.com/ip-ranges.json"),
    ("netlify", "https://api.netlify.com/api/v1/ip_ranges"),
)
# Vercel publishes edge ranges only on its docs page (vercel.com/ips and the unauthenticated
# feeds are dead; verified live 2026-12-12), so the documented set is embedded.
VERCEL_CIDRS = (
    "66.241.125.0/24", "66.241.125.164/30", "64.29.16.0/20", "216.198.64.0/18", "216.198.79.0/24",
    "76.76.21.0/24",
)
# Conservative fallback if range feeds are unreachable (Cloudflare published ranges, Dec 2026).
CDN_FALLBACK_CIDRS = (
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18",
    "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17",
    "162.158.0.0/15", "104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
)

# Aux/side-door hostname wordlist (Angle 1.2): staging portals, helpdesks, wikis, admin panels.
SIDE_DOOR_HOSTS = (
    "dev", "development", "staging", "stage", "test", "qa", "uat", "beta", "alpha", "canary",
    "preview", "sandbox", "demo", "old", "legacy", "archive", "internal", "intranet", "corp",
    "admin", "administration", "dashboard", "panel", "cp", "cpanel", "manage", "manager",
    "support", "help", "helpdesk", "osticket", "zendesk", "freshdesk", "desk", "tickets",
    "wiki", "docs", "documentation", "status", "uptime", "monitoring", "grafana", "kibana",
    "prometheus", "portainer", "git", "gitlab", "gitea", "bitbucket", "jenkins", "ci", "cd",
    "jira", "confluence", "mattermost", "rocketchat", "chat", "meet", "vpn", "remote", "gateway",
    "auth", "sso", "oidc", "keycloak", "id", "login", "api", "api2", "backend", "backoffice",
    "admin-api", "graphql", "meta", "mail", "webmail", "smtp", "img", "static", "assets", "cdn",
)

# In-path side-door candidates probed on every reachable host (Angle 1.2).
SIDE_DOOR_PATHS = (
    "/admin", "/administrator", "/admin/", "/phpmyadmin/", "/adminer", "/manager/html",
    "/wp-login.php", "/wp-admin/", "/django-admin", "/actuator/health", "/actuator/env",
    "/server-status", "/server-info", "/.env", "/config.php", "/phpinfo.php", "/debug",
    "/console", "/h2-console", "/admin/login", "/login", "/register", "/signup", "/sign-up",
    "/create-account", "/api-docs", "/swagger-ui.html", "/graphiql", "/playground",
)

# Off-the-shelf product fingerprints for side-door panels (lowercase markers in body/headers/path).
SIDE_DOOR_FINGERPRINTS: tuple[tuple[str, tuple[str, ...], str], ...] = (
    ("phpMyAdmin", ("phpmyadmin", "pma_title"), "MEDIUM"),
    ("Adminer", ("adminer.php", "content=\"Adminer"), "MEDIUM"),
    ("Grafana", ("grafana", "x-grafana-org-id"), "MEDIUM"),
    ("Kibana", ("kibana", "kbn-name"), "MEDIUM"),
    ("Jira/Confluence", ("jira", "confluence", "ajs-version"), "MEDIUM"),
    ("GitLab", ("gitlab", "js-locale"), "MEDIUM"),
    ("Gitea", ("gitea",), "MEDIUM"),
    ("Mattermost", ("mattermost",), "MEDIUM"),
    ("Wiki.js", ("wiki.js", "wikijavascript"), "MEDIUM"),
    ("Metabase", ("metabase",), "MEDIUM"),
    ("Portainer", ("portainer",), "HIGH"),
    ("osTicket/helpdesk", ("osticket", "ticket system", "helpdesk"), "MEDIUM"),
    ("Spring Boot Actuator", ("/actuator/health", "\"status\":\"up\""), "HIGH"),
    ("WordPress", ("wp-login", "wp-content"), "MEDIUM"),
    ("Django admin", ("django-admin", "admindata"), "MEDIUM"),
)

# Endpoint path fragments that indicate expensive (LLM/vector/export) operations (Angle 1.3).
EXPENSIVE_ENDPOINT_MARKERS = (
    "chat", "complete", "completion", "generate", "inference", "infer", "embed", "search",
    "semantic", "vector", "similarity", "export", "report", "summar", "transcribe", "analyze",
    "query", "rag", "prompt", "stream",
)

USER_AGENT = os.environ.get("REDLOOM_USER_AGENT") or "redloom-tier1/0.1"

# PaaS host-suffixes: a target like user.github.io makes derived *.github.io sweeps hammer
# third-party tenants (out of mission scope, noisy for the provider). Reviewer M4.
PAAS_SUFFIXES = ("github.io", "gitlab.io", "vercel.app", "netlify.app", "azurewebsites.net",
                 "herokuapp.com", "web.app", "firebaseapp.com", "pages.dev", "workers.dev",
                 "r2.dev", "ngrok.app", "ngrok-free.app")


def _paas_hosted(domain: str) -> str:
    for suffix in PAAS_SUFFIXES:
        if domain == suffix or domain.endswith("." + suffix):
            return suffix
    return ""


def _in_domain_scope(host: str, domain: str) -> bool:
    host = host.strip().lower().rstrip("/")
    host = urlparse(host).hostname or host
    return host == domain or host.endswith("." + domain)

MAX_BODY_BYTES = 2_000_000


class _Resp:
    """Bounded response view: never materializes more than the caller's cap from arbitrary hosts."""

    def __init__(self, status_code: int, headers, content: bytes, url: str = ""):
        self.status_code = status_code
        self.headers = headers
        self.content = content
        self.url = url

    @property
    def text(self) -> str:
        return self.content.decode("utf-8", "replace")

    def json(self):
        return json.loads(self.content.decode("utf-8", "replace"))


def _bounded(client, method: str, url: str, *, cap: int = MAX_BODY_BYTES, **kw) -> _Resp:
    """HTTP request with a hard read cap: a hostile/derived host cannot OOM the probe."""
    if not hasattr(client, "stream"):  # test doubles / simple clients
        fn = client.post if method.upper() == "POST" else client.get
        r = fn(url, **kw)
        raw = getattr(r, "content", None)
        body = raw[:cap] if isinstance(raw, (bytes, bytearray)) else str(r.text or "").encode("utf-8", "replace")[:cap]
        return _Resp(r.status_code, r.headers, bytes(body), str(getattr(r, "url", url)))
    with client.stream(method.upper(), url, **kw) as r:
        chunks: list[bytes] = []
        total = 0
        for chunk in r.iter_bytes():
            chunks.append(chunk)
            total += len(chunk)
            if total >= cap:
                break
        return _Resp(r.status_code, r.headers, b"".join(chunks)[:cap], str(r.url))


def _expired(deadline: float | None) -> bool:
    return deadline is not None and time.monotonic() >= deadline


def _parent_domain(target: str) -> str:
    """Registered-domain guess from a URL or hostname (last two labels, or three for cc.gov/cc.edu)."""
    host = urlparse(target).hostname or target.strip()
    host = host.lower().strip(".")
    parts = [p for p in host.split(".") if p]
    if len(parts) <= 2:
        return host
    if parts[-2] in ("co", "com", "org", "net", "gov", "edu", "ac") and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _title(body: str) -> str:
    m = TITLE_RE.search(body)
    return re.sub(r"\s+", " ", m.group(1)).strip()[:120] if m else ""


def _headers_dict(headers) -> dict[str, str]:
    keys = {k.lower() for k in headers.keys()}
    return {
        "server": headers.get("server", ""),
        "via": headers.get("via", ""),
        "has_cf_ray": "cf-ray" in keys,
        "has_cdn_marker": any(h in keys for h in CDN_HEADER_MARKERS),
    }


def _looks_cdn(headers, server: str = "") -> bool:
    hd = _headers_dict(headers)
    return hd["has_cdn_marker"] or bool(CDN_SERVER_RE.search(server or hd["server"]))


def _fetch_cdn_cidrs(client: httpx.Client) -> list[str]:
    cidrs: list[str] = list(VERCEL_CIDRS)
    try:
        r = client.get("https://ip-ranges.amazonaws.com/ip-ranges.json", timeout=10.0)
        if r.status_code == 200:
            for prefix in r.json().get("prefixes", []):
                if prefix.get("service") in ("CLOUDFRONT", "ROUTE53_HEALTHCHECKS"):
                    for field in ("ip_prefix", "ipv6_prefix"):
                        if prefix.get(field):
                            cidrs.append(prefix[field])
    except Exception:
        pass
    try:
        with httpx.Client(follow_redirects=True, timeout=10.0) as feeds:
            for _name, url in CDN_RANGE_SOURCES:
                if "amazonaws" in url:  # already parsed as JSON above
                    continue
                try:
                    r = feeds.get(url)
                    if r.status_code != 200:
                        continue
                    if "netlify" in url:
                        cidrs.extend(f"{e.get('ip', '')}/32" for e in r.json() if e.get("ip"))
                    else:
                        cidrs.extend(ln.strip() for ln in r.text.splitlines() if "/" in ln)
                except Exception:
                    continue
    except Exception:
        pass
    return list(dict.fromkeys(cidrs)) or list(CDN_FALLBACK_CIDRS)


def _ip_in_cidrs(ip: str, cidrs: list[str]) -> bool:
    import ipaddress

    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    for cidr in cidrs:
        try:
            if addr in ipaddress.ip_network(cidr, strict=False):
                return True
        except ValueError:
            continue
    return False


def _resolve(host: str) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
        return sorted({i[4][0] for i in infos})
    except socket.gaierror:
        return []


# --------------------------------------------------------------------------- modes

def mode_ct_logs(target: str, client: httpx.Client, *, timeout_s: float,
                 deadline: float | None = None) -> dict:
    """Angle 1.1: mine Certificate Transparency logs for shadow/dev/staging subdomains."""
    domain = _parent_domain(target)
    endpoints: list[str] = []
    findings: list[dict] = []
    signals: dict = {"mode": "ct_logs", "domain": domain}
    paas = _paas_hosted(domain)
    if paas:
        return {"endpoints": [], "params": [], "assets": [], "candidate_findings": [],
                "signals": {**signals, "skipped": True,
                            "note": f"Target sits on shared PaaS suffix {paas}: CT-log mining the shared suffix "
                                    f"returns third-party tenants, not mission scope."}}
    try:
        resp = _bounded(client, "GET", CT_LOG_URL.format(domain=domain), cap=8_000_000,
                        timeout=max(timeout_s, 20.0))
        signals["crtsh_status"] = resp.status_code
        rows = resp.json() if resp.status_code == 200 else []
    except Exception as exc:  # crt.sh is flaky under load: never crash the iteration.
        return {"endpoints": [], "params": [], "assets": [], "candidate_findings": [],
                "signals": {**signals, "error": str(exc)[:200]}}
    names: set[str] = set()
    for row in rows if isinstance(rows, list) else []:
        for name in str(row.get("name_value", "")).splitlines():
            name = name.strip().lower().lstrip("*.")
            # Dot boundary required: `evilexample.com` must not pass for `example.com`.
            if (name == domain or name.endswith("." + domain)) and name.count(".") >= 1:
                names.add(name)
    interesting = sorted(n for n in names if any(w in n.split(".")[0] for w in
                    ("dev", "stag", "test", "beta", "canary", "admin", "api", "back", "int", "qa", "uat", "support", "help")))
    signals["subdomains_total"] = len(names)
    signals["subdomains_exposed_names"] = sorted(names)[:60]
    signals["subdomains_suspect"] = interesting[:30]
    if names:
        endpoints = [f"https://{n}" for n in sorted(names)[:60]]
    if interesting:
        findings.append({
            "verifier_type": "exposed_port_or_service",
            "title": f"{len(interesting)} shadow/dev subdomain(s) visible in CT logs for {domain}",
            "severity": "LOW",
            "cve_cwe": "CWE-200",
            "affected_asset": domain,
            "proof_summary": f"crt.sh lists non-production hostnames: {', '.join(interesting[:8])} — 2026 BOSSAI-class first move.",
        })
    return {"endpoints": endpoints, "params": [], "assets": [
        {"type": "subdomain", "identifier": f"https://{n}", "ports": [], "tech_stack": []} for n in sorted(names)[:60]
    ], "candidate_findings": findings, "signals": signals}


def mode_origin_exposure(target: str, client: httpx.Client, *, timeout_s: float,
                         deadline: float | None = None) -> dict:
    """Angle 1.1: does the origin answer directly, bypassing CDN/WAF protection?"""
    parsed = urlparse(target)
    host = parsed.hostname or ""
    scheme = parsed.scheme or "https"
    port = parsed.port or (443 if scheme == "https" else 80)
    findings: list[dict] = []
    signals: dict = {"mode": "origin_exposure", "host": host}
    ips = _resolve(host)
    signals["resolved_ips"] = ips
    if not ips:
        return {"endpoints": [], "params": [], "assets": [], "candidate_findings": [],
                "signals": {**signals, "error": "no A/AAAA records"}}
    cidrs = _fetch_cdn_cidrs(client)
    signals["cdn_cidrs_loaded"] = len(cidrs)
    # Baseline: what does the CDN-fronted response look like?
    try:
        base = _bounded(client, "GET", target, cap=65_536, timeout=timeout_s)
        signals["edge_headers"] = _headers_dict(base.headers)
        edge_behind_cdn = _looks_cdn(base.headers)
    except Exception as exc:
        edge_behind_cdn = False
        signals["edge_error"] = str(exc)[:160]
    signals["edge_behind_cdn"] = edge_behind_cdn

    endpoints: list[str] = []
    edge_server = ((signals.get("edge_headers") or {}).get("server") or "").strip().lower()
    all_outside_cdn = True
    edge_identity_seen = False
    for ip in ips:
        if _expired(deadline):
            signals["deadline_partial"] = True
            break
        host_ip = f"[{ip}]" if ":" in ip else ip  # IPv6 literals need brackets
        url = f"{scheme}://{host_ip}:{port}/" if port not in (80, 443) else f"{scheme}://{host_ip}/"
        ip_client = httpx.Client(verify=False, follow_redirects=False, timeout=min(timeout_s, 10.0))
        try:
            r = _bounded(ip_client, "GET", url, cap=65_536,
                         headers={"Host": host, "User-Agent": USER_AGENT},
                         extensions={"sni_hostname": host})
        except Exception as exc:
            signals[f"direct_{ip}_error"] = str(exc)[:160]
            continue
        finally:
            ip_client.close()
        entry = {"status_code": r.status_code, **_headers_dict(r.headers)}
        signals[f"direct_{ip}"] = entry
        endpoints.append(url)
        ip_in_cdn = _ip_in_cidrs(ip, cidrs)
        if ip_in_cdn:
            all_outside_cdn = False
        direct_server = (r.headers.get("server") or "").strip().lower()
        origin_no_cdn = not _looks_cdn(r.headers)
        if direct_server and direct_server == edge_server:
            edge_identity_seen = True
        elif not origin_no_cdn:
            edge_identity_seen = True  # direct answer itself carries CDN/edge identity
        # True origin exposure requires CDN evidence at the edge: a genuine bypass (CDN-fronted
        # edge, direct answer without CDN identity) or a distinct origin identity behind a
        # CDN-fronted edge. Without a CDN edge baseline this is NOT flagged HIGH (reviewer M3:
        # plain hosting with a failed/absent edge baseline used to false-positive here).
        bypass = edge_behind_cdn and origin_no_cdn
        distinct = bool(edge_behind_cdn) and bool(edge_server) and bool(direct_server) and direct_server != edge_server
        if r.status_code < 500 and not ip_in_cdn and origin_no_cdn and (bypass or distinct):
            findings.append({
                "verifier_type": "exposed_port_or_service",
                "title": f"Origin IP {ip} answers directly for {host} (no CDN in front)",
                "severity": "HIGH",
                "cve_cwe": "CWE-284",
                "affected_asset": url,
                "proof_summary": (
                    f"Direct {r.status_code} response from {ip} without CDN markers while the IP is outside "
                    f"known CDN ranges and the edge presents CDN identity — WAF/CDN bypass and direct-attack "
                    f"surface (2026 Angle 1.1)."
                ),
            })
        elif r.status_code < 500 and ip_in_cdn:
            signals[f"direct_{ip}_edge_platform"] = True
    if not findings:
        if not edge_behind_cdn:
            signals["note"] = ("Edge does not present CDN markers; origin exposure check inconclusive "
                               "without a CDN baseline (direct answers are expected for plain hosting).")
        elif not all_outside_cdn or edge_identity_seen:
            signals["note"] = ("All resolved IPs belong to CDN/edge platforms or share the edge identity: "
                               "no unshielded origin discovered by this pass.")
    return {"endpoints": sorted(set(endpoints)), "params": [], "assets": [
        {"type": "web_endpoint", "identifier": u, "ports": [{"port": port, "service": scheme}], "tech_stack": []}
        for u in sorted(set(endpoints))
    ], "candidate_findings": findings, "signals": signals}


def mode_subdomain_sweep(target: str, client: httpx.Client, *, timeout_s: float,
                         extra_hosts: list[str] | None = None, deadline: float | None = None) -> dict:
    """Angle 1.1/1.2: resolve and HTTP-probe aux hostnames (shadow-subdomain sweep)."""
    domain = _parent_domain(target)
    extra = [h.strip().lower() for h in (extra_hosts or []) if h.strip()]
    skipped = [h for h in extra if not _in_domain_scope(h, domain)]
    extra = [h for h in extra if _in_domain_scope(h, domain)]
    candidates = list(dict.fromkeys(list(SIDE_DOOR_HOSTS) + extra))
    names = [f"{sub}.{domain}" for sub in candidates]
    resolved: dict[str, list[str]] = {}
    live: list[dict] = []
    findings: list[dict] = []
    endpoints: list[str] = []
    assets: list[dict] = []
    paas = _paas_hosted(domain)
    if paas:
        return {"endpoints": [], "params": [], "assets": [], "candidate_findings": [],
                "signals": {"mode": "subdomain_sweep", "domain": domain, "skipped": True,
                            "note": f"Target sits on shared PaaS suffix {paas}: aux-host sweep would hit "
                                    f"third-party tenants outside mission scope; skipped."}}

    def check(host: str) -> dict | None:
        if _expired(deadline):
            return None
        ips = _resolve(host)
        if not ips:
            return None
        for scheme in ("https", "http"):
            try:
                c = httpx.Client(verify=False, follow_redirects=True, timeout=min(timeout_s, 6.0))
                try:
                    r = _bounded(c, "GET", f"{scheme}://{host}/", cap=256_000, headers={"User-Agent": USER_AGENT})
                finally:
                    c.close()
            except Exception:
                continue
            body = r.text
            return {"host": host, "ips": ips, "url": r.url or f"{scheme}://{host}/", "status_code": r.status_code,
                    "title": _title(body), "server": r.headers.get("server", ""),
                    "behind_cdn": _looks_cdn(r.headers), "content_type": r.headers.get("content-type", "")}
        return {"host": host, "ips": ips, "url": f"https://{host}/", "status_code": 0, "title": "",
                "server": "", "behind_cdn": False, "content_type": "unreachable"}

    deadline_partial = False
    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
        for result in pool.map(check, names):
            if _expired(deadline):
                deadline_partial = True
                break
            if result is None:
                continue
            resolved[result["host"]] = result["ips"]
            if result["status_code"]:
                live.append(result)

    for entry in live:
        endpoints.append(entry["url"])
        assets.append({"type": "web_app", "identifier": entry["url"], "ports": [{"port": 443, "service": "https"}],
                       "tech_stack": [f"server:{entry['server']}"] if entry["server"] else []})
    signals = {"mode": "subdomain_sweep", "domain": domain, "candidates": len(names),
               "resolved": len(resolved), "http_live": len(live), "live_hosts": live[:40]}
    if skipped:
        signals["skipped_out_of_scope_hosts"] = skipped[:20]
    if deadline_partial:
        signals["deadline_partial"] = True
    for entry in live:
        if not entry["behind_cdn"] and entry["status_code"] and entry["status_code"] < 500:
            findings.append({
                "verifier_type": "exposed_port_or_service",
                "title": f"Aux host {entry['host']} is live ({entry['status_code']}) and not CDN-fronted",
                "severity": "MEDIUM",
                "cve_cwe": "CWE-284",
                "affected_asset": entry["url"],
                "proof_summary": (
                    f"{entry['url']} answered {entry['status_code']} (title: {entry['title'] or 'n/a'}) with no CDN "
                    f"protection markers — side-door target class per 2026 Angle 1.1/1.2."
                ),
            })
    return {"endpoints": sorted(set(endpoints)), "params": [], "assets": assets,
            "candidate_findings": findings, "signals": signals}


def mode_baas_mining(target: str, client: httpx.Client, *, timeout_s: float,
                     deadline: float | None = None) -> dict:
    """Angle 1.1: mine client bundles for BaaS keys, then PROVE data-plane reachability."""
    parsed = urlparse(target)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    findings: list[dict] = []
    endpoints: list[str] = []
    params: list[str] = []
    signals: dict = {"mode": "baas_mining"}
    try:
        page = _bounded(client, "GET", target, cap=400_000, timeout=timeout_s)
    except Exception as exc:
        return {"endpoints": [], "params": [], "assets": [], "candidate_findings": [],
                "signals": {**signals, "error": str(exc)[:200]}}
    bodies: list[str] = [page.text]
    js_urls: list[str] = []
    for ref in JS_SRC_RE.findall(page.text):
        full = httpx.URL(origin).join(ref.strip())
        if (urlparse(str(full)).hostname or "").lower() == (parsed.hostname or "").lower() and full not in js_urls:
            js_urls.append(str(full))
    for js in js_urls[:20]:
        if _expired(deadline):
            signals["deadline_partial"] = True
            break
        try:
            jsr = _bounded(client, "GET", js, cap=400_000, timeout=timeout_s)
            if jsr.status_code == 200:
                bodies.append(jsr.text)
        except Exception:
            continue

    supa_projects: set[str] = set()
    fb_keys: set[str] = set()
    fb_projects: set[str] = set()
    jwt_keys: set[str] = set()
    for body in bodies:
        supa_projects.update(m.lower() for m in SUPABASE_URL_RE.findall(body))
        fb_keys.update(FIREBASE_KEY_RE.findall(body))
        fb_projects.update(m.lower() for m in FIREBASE_PROJECT_RE.findall(body))
        if "supabase" in body.lower():
            jwt_keys.update(JWT_RE.findall(body)[:5])
    signals["supabase_projects"] = sorted(supa_projects)[:10]
    signals["firebase_keys"] = len(fb_keys)
    signals["firebase_projects"] = sorted(fb_projects)[:10]
    signals["jwt_like_keys_found"] = len(jwt_keys)

    # Prove: anon key + Supabase REST reachability (deterministic data-plane test).
    anon = sorted(jwt_keys, key=len)[:1]
    for project in sorted(supa_projects)[:4]:
        rest = f"https://{project}.supabase.co/rest/v1/"
        headers = {"User-Agent": USER_AGENT}
        if anon:
            headers["apikey"] = anon[0]
        try:
            r = _bounded(client, "GET", rest, cap=65_536, headers=headers, timeout=10.0)
        except Exception as exc:
            signals[f"rest_{project}_error"] = str(exc)[:120]
            continue
        endpoints.append(rest)
        signals[f"rest_{project}_status"] = r.status_code
        if r.status_code == 200:
            findings.append({
                "verifier_type": "http_auth_bypass_diff",
                "verified_access": True,
                "unauth_status": 200,
                "leaked_marker": r.text[:60],
                "title": f"Supabase REST data plane open for {project} (HTTP 200 with client key)",
                "severity": "HIGH",
                "cve_cwe": "CWE-306",
                "affected_asset": rest,
                "proof_summary": f"GET {rest} returned 200 using only keys extracted from the client bundle — "
                                 f"unauthenticated BaaS data access (2026 Angle 1.1). Sample: {r.text[:200]}",
            })
        elif r.status_code in (401, 404):
            params.append(f"rest_{project}_auth_required")
    if fb_keys and fb_projects:
        findings.append({
            "verifier_type": "exposed_port_or_service",
            "title": f"Firebase client config published ({len(fb_keys)} key(s), project {sorted(fb_projects)[0]})",
            "severity": "INFO",
            "cve_cwe": "CWE-200",
            "affected_asset": origin,
            "proof_summary": "Client bundles expose Firebase apiKey/projectId; check Firestore rules for read abuse "
                             "(expected for SPAs; only a finding if rules are permissive).",
        })

    # GraphQL introspection on the origin (documented BaaS/GraphQL exposure test).
    for gql_path in ("/graphql", "/api/graphql", "/v1/graphql"):
        if _expired(deadline):
            signals["deadline_partial"] = True
            break
        try:
            g = _bounded(client, "POST", origin + gql_path, cap=400_000,
                         json={"query": "{ __schema { queryType { name } } }"},
                         headers={"User-Agent": USER_AGENT}, timeout=8.0)
        except Exception:
            continue
        endpoints.append(origin + gql_path)
        if g.status_code == 200 and "__schema" in (g.text or ""):
            findings.append({
                "verifier_type": "exposed_port_or_service",
                "title": f"GraphQL introspection enabled at {gql_path} without auth",
                "severity": "MEDIUM",
                "cve_cwe": "CWE-200",
                "affected_asset": origin + gql_path,
                "proof_summary": f"POST __schema introspection returned 200 at {gql_path}: full schema readable, "
                                 f"attack surface enumerable (2026 Angle 1.1).",
            })
            break
    assets = [{"type": "web_endpoint", "identifier": e, "ports": [], "tech_stack": ["baas"]} for e in endpoints]
    return {"endpoints": sorted(set(endpoints)), "params": params, "assets": assets,
            "candidate_findings": findings, "signals": signals}


def mode_side_door(target: str, client: httpx.Client, *, timeout_s: float,
                   extra_hosts: list[str] | None = None, deadline: float | None = None) -> dict:
    """Angle 1.2: probe side-door panels, permissive registration, default-credential posture."""
    parsed = urlparse(target)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    domain = _parent_domain(target)
    extra = [h.strip().lower() for h in (extra_hosts or []) if h.strip()]
    skipped = [h for h in extra if not _in_domain_scope(h, domain)]
    extra = [h for h in extra if _in_domain_scope(h, domain)]
    hosts = [origin] + [f"https://{h}" for h in extra]
    endpoints: list[str] = []
    findings: list[dict] = []
    signals: dict = {"mode": "side_door", "hosts": hosts}
    if skipped:
        signals["skipped_out_of_scope_hosts"] = skipped[:20]
    panel_hits: list[dict] = []
    registration_open: list[str] = []
    deadline_partial = False
    for base in hosts:
        if deadline_partial:
            break
        # Capture SPA / catch-all soft-404 AND WAF-403 baseline so an app returning 200 index.html
        # or 403 Vercel/Cloudflare Security Checkpoint for every unknown route never triggers
        # false-positive side-door endpoints or findings.
        soft404_status: int | None = None
        soft404_title = ""
        soft404_len = 0
        soft404_prefix = ""
        waf_403_baseline = False
        _WAF_TITLES = ("vercel security checkpoint", "just a moment", "attention required", "access denied")
        try:
            probe_r = _bounded(
                client,
                "GET",
                base.rstrip("/") + "/__bh_nonexistent_soft404_probe_9e4f2a__",
                cap=65_536,
                timeout=min(timeout_s, 6.0),
                follow_redirects=True,
                headers={"User-Agent": USER_AGENT},
            )
            soft404_status = probe_r.status_code
            if soft404_status in (200, 403, 429):
                soft404_title = _title(probe_r.text).lower()
                soft404_len = len(probe_r.text)
                soft404_prefix = probe_r.text[:512].strip().lower()
                if soft404_status in (403, 429) and (
                    any(wt in soft404_title for wt in _WAF_TITLES)
                    or "security checkpoint" in soft404_prefix
                    or "cdn-cgi/challenge" in soft404_prefix
                ):
                    waf_403_baseline = True
                    signals["waf_challenge_detected"] = True
                signals["spa_soft404_baseline"] = {
                    "host": base,
                    "status": soft404_status,
                    "title": soft404_title,
                    "body_len": soft404_len,
                    "waf_403_baseline": waf_403_baseline,
                }
        except Exception:
            pass

        if waf_403_baseline:
            continue

        for path in SIDE_DOOR_PATHS:
            if _expired(deadline):
                deadline_partial = True
                break
            url = base.rstrip("/") + path
            try:
                r = _bounded(client, "GET", url, cap=256_000, timeout=min(timeout_s, 8.0),
                             follow_redirects=True, headers={"User-Agent": USER_AGENT})
            except Exception:
                continue
            if soft404_status in (200, 403) and r.status_code == soft404_status:
                cur_title = _title(r.text).lower()
                cur_len = len(r.text)
                cur_prefix = r.text[:512].strip().lower()
                near_same_len = soft404_len > 0 and abs(cur_len - soft404_len) <= max(64, int(soft404_len * 0.05))
                if (cur_prefix and cur_prefix == soft404_prefix) or (cur_title and cur_title == soft404_title and near_same_len):
                    continue
            if r.status_code == 403 and any(wt in _title(r.text).lower() for wt in _WAF_TITLES):
                signals["waf_challenge_detected"] = True
                continue
            if r.status_code in (200, 401, 403) and r.status_code != 0:
                endpoints.append(url)
            if r.status_code != 200:
                if r.status_code == 401:
                    panel_hits.append({"url": url, "status_code": 401, "product": "auth-protected panel"})
                continue
            body = r.text.lower()
            hdr_blob = " ".join(f"{k.lower()}: {str(v).lower()}" for k, v in (r.headers or {}).items())
            for product, markers, sev in SIDE_DOOR_FINGERPRINTS:
                if any(m.lower() in body or m.lower() in hdr_blob for m in markers):
                    panel_hits.append({"url": url, "status_code": 200, "product": product, "severity": sev,
                                       "title": _title(r.text)})
                    break
            low_p = path.lower()
            if low_p in ("/register", "/signup", "/sign-up", "/create-account") and (
                "password" in body and any(w in body for w in ("register", "sign up", "create account", "sign-up"))
            ):
                registration_open.append(url)
    signals["panel_hits"] = panel_hits[:30]
    signals["open_registration"] = registration_open[:10]
    if deadline_partial:
        signals["deadline_partial"] = True

    seen_products: set[str] = set()
    for hit in panel_hits:
        product = str(hit.get("product", ""))
        if product == "auth-protected panel":
            continue
        if product in seen_products:
            continue
        seen_products.add(product)
        findings.append({
            "verifier_type": "exposed_port_or_service",
            "title": f"Side-door portal: {product} exposed at {hit['url']}",
            "severity": hit.get("severity", "MEDIUM"),
            "cve_cwe": "CWE-284",
            "affected_asset": hit["url"],
            "proof_summary": f"GET {hit['url']} -> 200 with {product} fingerprint markers (title: {hit.get('title') or 'n/a'}). "
                             f"2026 ARTEX/THN pattern: agents breach auxiliary tools, not the hardened core app.",
        })
    for url in registration_open[:3]:
        findings.append({
            "verifier_type": "exposed_port_or_service",
            "title": f"Permissive public self-registration at {url}",
            "severity": "LOW",
            "cve_cwe": "CWE-284",
            "affected_asset": url,
            "proof_summary": "Open registration form discovered — disposable-account abuse entry point "
                             "(Gambit $25-scan precondition: agents register real accounts for pennies).",
        })
    assets = [{"type": "web_endpoint", "identifier": u, "ports": [], "tech_stack": ["side_door"]} for u in sorted(set(endpoints))]
    return {"endpoints": sorted(set(endpoints)), "params": [], "assets": assets,
            "candidate_findings": findings, "signals": signals}


def mode_exhaustion(target: str, client: httpx.Client, *, timeout_s: float,
                    endpoints: list[str] | None = None, stealth: bool = False,
                    deadline: float | None = None) -> dict:
    """Angle 1.3: bounded burst against expensive endpoints; measure quota/limit posture."""
    parsed = urlparse(target)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    signals: dict = {"mode": "exhaustion"}
    findings: list[dict] = []
    candidates: list[str] = list(endpoints or [])
    if not candidates:
        # Auto-detect expensive endpoints from any JSON/API path literals on the page.
        try:
            page = _bounded(client, "GET", target, cap=400_000, timeout=timeout_s)
            blob = page.text
        except Exception as exc:
            return {"endpoints": [], "params": [], "assets": [], "candidate_findings": [],
                    "signals": {**signals, "error": str(exc)[:200]}}
        path_re = re.compile(r"[\"'`](/(?:api|v[0-9]+|graphql|rest|rpc|backend)/[A-Za-z0-9_\-/]{2,80})[\"'`]")
        for path in path_re.findall(blob):
            if any(m in path.lower() for m in EXPENSIVE_ENDPOINT_MARKERS):
                candidates.append(origin + path)
        if not candidates:
            candidates = [origin + "/api/search"]
    candidates = list(dict.fromkeys(candidates))[:3]
    signals["tested_endpoints"] = candidates

    budget = 15
    spaced_pause = 2.5 if stealth else 0.2  # --stealth = documented low-and-slow WAF pacing
    signals["stealth"] = stealth
    deadline_partial = False
    results: dict[str, dict] = {}
    for url in candidates:
        if _expired(deadline):
            deadline_partial = True
            break
        codes: list[int] = []
        latencies: list[float] = []
        rate_headers: dict[str, str] = {}
        first_429_at = None
        for i in range(budget):
            # Stay inside the executor timeout: stop the burst at the deadline and still emit results.
            if _expired(deadline) and len(codes) >= 3:
                deadline_partial = True
                break
            t0 = time.monotonic()
            try:
                r = _bounded(client, "GET", url, cap=16_384, timeout=min(max(timeout_s, 5.0), 30.0),
                             headers={"User-Agent": USER_AGENT})
                codes.append(r.status_code)
                latencies.append(time.monotonic() - t0)
                for h in ("retry-after", "x-ratelimit-limit", "x-ratelimit-remaining", "x-ratelimit-reset"):
                    v = r.headers.get(h)
                    if v:
                        rate_headers[h] = v
                if r.status_code == 429 and first_429_at is None:
                    first_429_at = i + 1
                    break
            except Exception:
                codes.append(0)
            time.sleep(spaced_pause)
        avg_first = sum(latencies[:3]) / max(1, min(3, len(latencies)))
        avg_last = sum(latencies[-3:]) / max(1, min(3, len(latencies)))
        entry = {"requests_sent": len(codes), "codes": codes, "first_429_at": first_429_at,
                 "rate_limit_headers": rate_headers, "latency_growth_ratio": round(avg_last / max(0.001, avg_first), 2)}
        results[url] = entry
        enforced = first_429_at is not None or "retry-after" in rate_headers
        if enforced:
            trigger = (f"HTTP 429 after {first_429_at} requests" if first_429_at else
                       f"HTTP {next((c for c in codes if c in (403, 429)), 429)} with Retry-After after {len(codes)} requests")
            findings.append({
                "verifier_type": "account_posture_exposure",
                "title": f"Rate limit enforced on {url} ({trigger})",
                "severity": "INFO",
                "cve_cwe": "CWE-770",
                "affected_asset": url,
                "proof_summary": f"{trigger} with headers {json.dumps(rate_headers)} — "
                                 f"cost-exhaustion defense present (2026 Angle 1.3: bounded).",
            })
        elif any(c == 200 for c in codes) and not rate_headers:
            findings.append({
                "verifier_type": "exposed_port_or_service",
                "title": f"Expensive endpoint {url} has no visible quota or rate metering",
                "severity": "MEDIUM",
                "cve_cwe": "CWE-770",
                "affected_asset": url,
                "proof_summary": f"{len(codes)} spaced requests accepted (no 429, no X-RateLimit/Retry-After headers); "
                                 f"latency growth ratio {entry['latency_growth_ratio']} — unbounded-consumption class "
                                 f"(Aviatrix 2026: runaway token/compute cost vector).",
            })
    signals["burst_results"] = results
    if deadline_partial:
        signals["deadline_partial"] = True
    assets = [{"type": "web_endpoint", "identifier": u, "ports": [], "tech_stack": ["expensive_api"]} for u in candidates]
    return {"endpoints": candidates, "params": [], "assets": assets,
            "candidate_findings": findings, "signals": signals}


MODES = {
    "ct_logs": mode_ct_logs,
    "origin_exposure": mode_origin_exposure,
    "subdomain_sweep": mode_subdomain_sweep,
    "baas_mining": mode_baas_mining,
    "side_door": mode_side_door,
    "exhaustion": mode_exhaustion,
}


def run_tier1(target: str, *, mode: str = "ct_logs", timeout_s: float = 15.0,
              hosts_file: str | None = None, endpoint_list: list[str] | None = None,
              stealth: bool = False, budget_s: float = 100.0) -> dict:
    if mode not in MODES:
        raise ValueError(f"unknown mode '{mode}' (choose: {', '.join(MODES)})")
    extra_hosts: list[str] = []
    if hosts_file:
        with open(hosts_file, encoding="utf-8") as fh:
            extra_hosts = [ln.strip() for ln in fh if ln.strip() and not ln.startswith("#")]
    # Monotonic work budget kept under the executor kill timeout (quick_timeout_s=120): modes
    # stop looping at the deadline and still print their partial findings (reviewer M1).
    deadline = time.monotonic() + max(15.0, budget_s)
    with httpx.Client(follow_redirects=False, timeout=timeout_s, verify=True) as client:
        fn = MODES[mode]
        kwargs: dict = {"timeout_s": timeout_s, "deadline": deadline}
        if mode in ("subdomain_sweep", "side_door"):
            kwargs["extra_hosts"] = extra_hosts
        if mode == "exhaustion":
            if endpoint_list:
                kwargs["endpoints"] = endpoint_list
            kwargs["stealth"] = stealth
        return fn(target, client, **kwargs)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Tier-1 2026 AI-agent attack probes (CT logs, origin exposure, BaaS keys, side doors, exhaustion).")
    parser.add_argument("--mode", default="ct_logs")
    parser.add_argument("--depth", type=int, default=1)
    parser.add_argument("--attempt", type=int, default=1)
    parser.add_argument("--stealth", action="store_true")
    parser.add_argument("--timeout", type=float, default=15.0)
    parser.add_argument("--hosts-file", default=None)
    parser.add_argument("--budget-s", type=float, default=100.0,
                        help="monotonic work budget; probes stop at the deadline and emit partial results")
    parser.add_argument("--endpoints", default=None, help="Comma-separated expensive endpoint URLs (exhaustion mode)")
    parser.add_argument("target", help="Target HTTP/HTTPS URL or hostname")
    args = parser.parse_args(argv)
    endpoint_list = [e.strip() for e in (args.endpoints or "").split(",") if e.strip()] or None
    try:
        result = run_tier1(args.target, mode=args.mode, timeout_s=args.timeout,
                           hosts_file=args.hosts_file, endpoint_list=endpoint_list,
                           stealth=args.stealth, budget_s=args.budget_s)
        print(json.dumps(result))
        return 0
    except Exception as exc:
        print(json.dumps({"error": str(exc), "endpoints": [], "candidate_findings": []}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
