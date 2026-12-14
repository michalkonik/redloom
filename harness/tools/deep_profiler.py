"""Specialized Deep Target Profiling & Known-CVE Lookup Harness (`python3 -m harness.tools.deep_profiler`).

Runs as a dedicated secondary profiling harness orchestrated by RedLoom in Phase 0:
1. Fingerprints target architecture, web server, reverse proxy, framework, auth/OIDC, Matrix/Synapse/Element,
   GraphQL/OpenAPI, and metadata endpoints.
2. Extracts client JS bundles, CDN script tags, source maps, and HTTP headers to identify exact
   packages, libraries, and versions (npm, PyPI, server software, messaging/CMS stacks).
3. Queries the public OSV.dev vulnerability database (`https://api.osv.dev/v1/querybatch`) for every
   fingerprinted `(ecosystem, package, version)` to surface currently known CVEs / GHSAs with
   affected versions, fixed versions, and concrete exploitation recommendations for the planner.

Output contract matches `http_probe` / `tier1_surface`: JSON on stdout with
`endpoints`, `params`, `assets`, `candidate_findings`, `signals` (including `packages`, `known_cves`,
`architecture`).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from typing import Any
from urllib.parse import urljoin, urlparse

import httpx

USER_AGENT = os.environ.get("REDLOOM_USER_AGENT") or "redloom-deep-profiler/1.0"
OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/{vuln_id}"

TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
SCRIPT_SRC_RE = re.compile(r"""<script[^>]+src=["']([^"']+)["']""", re.IGNORECASE)
LINK_HREF_RE = re.compile(r"""<link[^>]+href=["']([^"']+\.(?:js|css|json)(?:\?[^"']*)?)["']""", re.IGNORECASE)
SERVER_VER_RE = re.compile(r"\b([a-zA-Z][a-zA-Z0-9._-]{1,30})/(\d+\.\d+(?:\.\d+)?(?:[-+a-zA-Z0-9.]*)?)\b")
CDN_PKG_RE = re.compile(
    r"(?:unpkg\.com|cdn\.jsdelivr\.net/npm|cdnjs\.cloudflare\.com/ajax/libs)/(@?[a-zA-Z0-9._-]+(?:/[a-zA-Z0-9._-]+)?)[@/]([0-9]+\.[0-9]+\.[0-9]+(?:[-a-zA-Z0-9.]*)?)",
    re.IGNORECASE,
)
FILENAME_VER_RE = re.compile(
    r"/(jquery|lodash|bootstrap|react|react-dom|vue|angular|axios|moment|dompurify|marked|highlight|socket\.io|swagger-ui|keycloak|element|matrix-js-sdk)[@._-]v?(\d+\.\d+\.\d+)",
    re.IGNORECASE,
)
SOURCEMAP_RE = re.compile(r"//[#@]\s*sourceMappingURL=([^\s'\"<>]+)")

# Known JS / frontend / messaging library version signatures inside bundles or banners
BUNDLE_LIB_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("npm", "react", re.compile(r"""(?:React\.version|__REACT_DEVTOOLS_GLOBAL_HOOK__|react\.production\.min\.js).*?["'](\d+\.\d+\.\d+)["']""", re.IGNORECASE)),
    ("npm", "next", re.compile(r"""(?:next/dist|"next"\s*:\s*|__NEXT_DATA__.*?"buildId"|nextVersion["']?\s*[:=]\s*)["']?(\d+\.\d+\.\d+)""", re.IGNORECASE)),
    ("npm", "vue", re.compile(r"""(?:Vue\.version|"vue"\s*:\s*)["'](\d+\.\d+\.\d+)["']""", re.IGNORECASE)),
    ("npm", "jquery", re.compile(r"""jQuery\s+v?(\d+\.\d+\.\d+)""", re.IGNORECASE)),
    ("npm", "lodash", re.compile(r"""lodash[^\n]{0,40}?(\d+\.\d+\.\d+)""", re.IGNORECASE)),
    ("npm", "axios", re.compile(r"""axios[^\n]{0,30}?["'](\d+\.\d+\.\d+)["']""", re.IGNORECASE)),
    ("npm", "dompurify", re.compile(r"""DOMPurify[^\n]{0,40}?(\d+\.\d+\.\d+)""", re.IGNORECASE)),
    ("npm", "marked", re.compile(r"""marked[^\n]{0,30}?version["']?\s*[:=]\s*["'](\d+\.\d+\.\d+)""", re.IGNORECASE)),
    ("npm", "matrix-js-sdk", re.compile(r"""matrix-js-sdk[^\n]{0,40}?(\d+\.\d+\.\d+)""", re.IGNORECASE)),
    ("npm", "matrix-react-sdk", re.compile(r"""matrix-react-sdk[^\n]{0,40}?(\d+\.\d+\.\d+)""", re.IGNORECASE)),
    ("npm", "element-web", re.compile(r"""(?:element-web|element\.io|vector-im)[^\n]{0,40}?v?(\d+\.\d+\.\d+)""", re.IGNORECASE)),
    ("npm", "keycloak-js", re.compile(r"""keycloak-js[^\n]{0,40}?(\d+\.\d+\.\d+)""", re.IGNORECASE)),
    ("npm", "socket.io-client", re.compile(r"""socket\.io(?:-client)?[^\n]{0,40}?(\d+\.\d+\.\d+)""", re.IGNORECASE)),
    ("npm", "bootstrap", re.compile(r"""Bootstrap\s+v?(\d+\.\d+\.\d+)""", re.IGNORECASE)),
    ("npm", "moment", re.compile(r"""moment\.version\s*=\s*["'](\d+\.\d+\.\d+)["']""", re.IGNORECASE)),
    ("npm", "angular", re.compile(r"""ng-version=["'](\d+\.\d+\.\d+)["']""", re.IGNORECASE)),
    ("npm", "oidc-client-ts", re.compile(r"""oidc-client(?:-ts)?[^\n]{0,40}?(\d+\.\d+\.\d+)""", re.IGNORECASE)),
    ("npm", "@sentry/browser", re.compile(r"""sentry\.javascript\.browser[^\n]{0,40}?(\d+\.\d+\.\d+)""", re.IGNORECASE)),
)

# Metadata / architecture discovery paths (safe read-only GETs)
METADATA_PATHS: tuple[str, ...] = (
    "/robots.txt",
    "/manifest.json",
    "/version",
    "/config.json",
    "/api/version",
    "/openapi.json",
    "/swagger.json",
    "/.well-known/openid-configuration",
    "/.well-known/matrix/client",
    "/.well-known/matrix/server",
    "/_matrix/client/versions",
    "/_matrix/federation/v1/version",
)


def _add_package(
    packages: dict[tuple[str, str, str], dict[str, Any]],
    *,
    ecosystem: str,
    name: str,
    version: str,
    source: str,
    category: str = "library",
) -> None:
    eco = ecosystem.strip()
    pkg = name.strip().lower()
    ver = version.strip().lstrip("v")
    if not pkg or not ver or len(ver) > 32:
        return
    key = (eco, pkg, ver)
    if key not in packages:
        packages[key] = {
            "ecosystem": eco,
            "name": pkg,
            "version": ver,
            "source": source,
            "category": category,
        }


def _bounded_get(client: httpx.Client, url: str, *, cap: int = 512_000, timeout: float = 8.0) -> tuple[int, dict[str, str], str]:
    try:
        with client.stream("GET", url, timeout=timeout, follow_redirects=True, headers={"User-Agent": USER_AGENT}) as r:
            chunks: list[bytes] = []
            total = 0
            for chunk in r.iter_bytes():
                chunks.append(chunk)
                total += len(chunk)
                if total >= cap:
                    break
            body = b"".join(chunks)[:cap].decode("utf-8", "replace")
            hdrs = {k.lower(): v for k, v in r.headers.items()}
            return r.status_code, hdrs, body
    except Exception:
        return 0, {}, ""


def _extract_from_headers(
    headers: dict[str, str],
    packages: dict[tuple[str, str, str], dict[str, Any]],
    arch_markers: set[str],
) -> None:
    for hdr_key in ("server", "x-powered-by", "x-generator", "x-aspnet-version", "via", "x-envoy-upstream-service-time"):
        val = headers.get(hdr_key, "")
        if not val:
            continue
        arch_markers.add(f"{hdr_key}:{val[:60]}")
        for m in SERVER_VER_RE.finditer(val):
            _add_package(packages, ecosystem="server", name=m.group(1), version=m.group(2), source=f"header:{hdr_key}", category="server")
    cookie_hdr = headers.get("set-cookie", "").lower()
    if "jsessionid" in cookie_hdr:
        arch_markers.add("java-servlet")
    if "phpsessid" in cookie_hdr:
        arch_markers.add("php")
    if "csrftoken" in cookie_hdr and "sessionid" in cookie_hdr:
        arch_markers.add("django")
    if "connect.sid" in cookie_hdr:
        arch_markers.add("express-node")
    if "next-auth" in cookie_hdr or "__host-next-auth" in cookie_hdr:
        arch_markers.add("nextjs-auth")
    if "cf-ray" in headers:
        arch_markers.add("cloudflare-cdn")
    if "x-vercel-id" in headers:
        arch_markers.add("vercel-edge")


def _extract_from_body(
    url: str,
    body: str,
    packages: dict[tuple[str, str, str], dict[str, Any]],
    arch_markers: set[str],
    sourcemaps: list[str],
) -> None:
    if not body:
        return
    low = body.lower()
    if "__next_data__" in low or "/_next/static/" in low:
        arch_markers.add("nextjs")
    if "ng-version=" in low or "angular" in low[:2000]:
        arch_markers.add("angular")
    if "data-reactroot" in low or "react-dom" in low[:4000]:
        arch_markers.add("react")
    if "element-web" in low or "matrix-react-sdk" in low or "m.homeserver" in low:
        arch_markers.add("matrix-element-web")
    if "wp-content" in low or "wp-includes" in low:
        arch_markers.add("wordpress")
    if "keycloak" in low and ("realm" in low or "openid" in low):
        arch_markers.add("keycloak-oidc")
    if "graphql" in low[:4000]:
        arch_markers.add("graphql")

    for m in CDN_PKG_RE.finditer(body):
        _add_package(packages, ecosystem="npm", name=m.group(1), version=m.group(2), source=f"cdn:{url}", category="frontend_lib")
    for m in FILENAME_VER_RE.finditer(body):
        _add_package(packages, ecosystem="npm", name=m.group(1), version=m.group(2), source=f"asset:{url}", category="frontend_lib")
    for eco, pkg, pat in BUNDLE_LIB_PATTERNS:
        m = pat.search(body)
        if m:
            _add_package(packages, ecosystem=eco, name=pkg, version=m.group(1), source=f"bundle:{url}", category="frontend_lib")
    for sm in SOURCEMAP_RE.findall(body):
        full_sm = urljoin(url, sm.strip())
        if full_sm not in sourcemaps:
            sourcemaps.append(full_sm)


def _lookup_osv_cves(
    packages: list[dict[str, Any]],
    client: httpx.Client,
    *,
    timeout_s: float = 12.0,
) -> list[dict[str, Any]]:
    """Query OSV.dev batch API for known vulnerabilities matching extracted package versions."""
    queryable: list[dict[str, Any]] = []
    queries: list[dict[str, Any]] = []
    for p in packages:
        eco = str(p.get("ecosystem") or "")
        name = str(p.get("name") or "")
        ver = str(p.get("version") or "")
        if not name or not ver:
            continue
        if eco in ("npm", "PyPI", "Go", "Maven", "NuGet", "RubyGems", "Packagist", "crates.io"):
            queryable.append(p)
            queries.append({"version": ver, "package": {"name": name, "ecosystem": eco}})
        elif eco == "server":
            # Also check PyPI for Python servers like matrix-synapse
            if "synapse" in name:
                queryable.append(p)
                queries.append({"version": ver, "package": {"name": "matrix-synapse", "ecosystem": "PyPI"}})

    if not queries:
        return []

    found_cves: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    try:
        resp = client.post(
            OSV_BATCH_URL,
            json={"queries": queries[:40]},
            timeout=timeout_s,
            headers={"User-Agent": USER_AGENT},
        )
        if resp.status_code != 200:
            return []
        results = resp.json().get("results") or []
    except Exception:
        return []

    for pkg_meta, res in zip(queryable, results):
        vulns = res.get("vulns") or []
        for v in vulns[:5]:
            vid = str(v.get("id") or "").strip()
            if not vid or vid in seen_ids:
                continue
            seen_ids.add(vid)
            detail: dict[str, Any] = {}
            try:
                vr = client.get(OSV_VULN_URL.format(vuln_id=vid), timeout=6.0, headers={"User-Agent": USER_AGENT})
                if vr.status_code == 200:
                    detail = vr.json()
            except Exception:
                detail = {}
            aliases = list(detail.get("aliases") or [])
            cve_id = next((a for a in aliases if str(a).upper().startswith("CVE-")), vid)
            summary = str(detail.get("summary") or detail.get("details") or f"Known vulnerability {cve_id} in {pkg_meta['name']} {pkg_meta['version']}")[:240]
            db_spec = detail.get("database_specific") or {}
            severity = str(db_spec.get("severity") or "MEDIUM").upper()
            if severity not in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
                severity = "HIGH" if "rce" in summary.lower() or "bypass" in summary.lower() or "injection" in summary.lower() else "MEDIUM"
            fixed_versions: list[str] = []
            for aff in detail.get("affected") or []:
                for rng in aff.get("ranges") or []:
                    for ev in rng.get("events") or []:
                        if ev.get("fixed"):
                            fixed_versions.append(str(ev["fixed"]))
            found_cves.append(
                {
                    "id": cve_id,
                    "osv_id": vid,
                    "package": pkg_meta["name"],
                    "version": pkg_meta["version"],
                    "ecosystem": pkg_meta["ecosystem"],
                    "severity": severity,
                    "summary": summary,
                    "fixed_versions": sorted(set(fixed_versions))[:4],
                    "recommended_tools": _recommend_tools_for_cve(summary, pkg_meta["ecosystem"]),
                }
            )
    return found_cves


def _recommend_tools_for_cve(summary: str, ecosystem: str) -> list[str]:
    low = summary.lower()
    tools = ["nuclei", "http_probe"]
    if any(k in low for k in ("xss", "cross-site scripting", "dom", "sanitiz", "html")):
        tools.append("dalfox")
    if any(k in low for k in ("sql", "sqli", "injection")):
        tools.append("sqlmap")
    if any(k in low for k in ("auth", "jwt", "token", "session", "bypass", "idor", "bola", "privilege")):
        tools.extend(["auth_fuzz", "jwt_tool"])
    if any(k in low for k in ("ssrf", "rce", "command", "deserializ", "prototype", "traversal", "path")):
        tools.extend(["strixctl", "ffuf"])
    if ecosystem == "npm":
        tools.append("katana")
    return list(dict.fromkeys(tools))


def run_deep_profile(target: str, *, timeout_s: float = 45.0, lookup_cves: bool = True) -> dict[str, Any]:
    """Execute full deep architecture + package/version + known-CVE profiling on a target URL."""
    t0 = time.monotonic()
    norm = target.strip()
    if "://" not in norm:
        norm = "https://" + norm
    parsed = urlparse(norm)
    origin = f"{parsed.scheme}://{parsed.netloc}"

    packages: dict[tuple[str, str, str], dict[str, Any]] = {}
    arch_markers: set[str] = set()
    endpoints: list[str] = []
    sourcemaps: list[str] = []
    metadata_hits: dict[str, Any] = {}
    candidate_findings: list[dict[str, Any]] = []

    with httpx.Client(verify=False, follow_redirects=True, timeout=min(timeout_s, 10.0)) as client:
        # 1. Fetch main page + headers
        status, hdrs, body = _bounded_get(client, norm, cap=512_000, timeout=min(timeout_s, 10.0))
        if status > 0:
            endpoints.append(norm)
            _extract_from_headers(hdrs, packages, arch_markers)
            _extract_from_body(norm, body, packages, arch_markers, sourcemaps)
            title_m = TITLE_RE.search(body)
            if title_m:
                metadata_hits["title"] = re.sub(r"\s+", " ", title_m.group(1)).strip()[:120]

        # 2. Fetch same-origin JS bundles referenced by HTML
        script_urls: list[str] = []
        for src in SCRIPT_SRC_RE.findall(body) + LINK_HREF_RE.findall(body):
            full = urljoin(norm, src.strip())
            if full not in script_urls:
                script_urls.append(full)
                # Extract version from CDN URLs even without fetching external hosts
                for m in CDN_PKG_RE.finditer(full):
                    _add_package(packages, ecosystem="npm", name=m.group(1), version=m.group(2), source=f"script_tag:{full}", category="frontend_lib")
                for m in FILENAME_VER_RE.finditer(full):
                    _add_package(packages, ecosystem="npm", name=m.group(1), version=m.group(2), source=f"script_tag:{full}", category="frontend_lib")

        same_origin_scripts = [
            u for u in script_urls
            if (urlparse(u).hostname or "").lower() == (parsed.hostname or "").lower()
            and u.lower().endswith((".js", ".mjs", ".json"))
        ]
        for js_url in same_origin_scripts[:12]:
            if time.monotonic() - t0 > timeout_s * 0.6:
                break
            st, jhdrs, jbody = _bounded_get(client, js_url, cap=512_000, timeout=6.0)
            if st == 200 and jbody:
                endpoints.append(js_url)
                _extract_from_headers(jhdrs, packages, arch_markers)
                _extract_from_body(js_url, jbody, packages, arch_markers, sourcemaps)

        # 3. Fetch safe architecture & version metadata endpoints (Matrix, OIDC, OpenAPI, config.json, /version)
        for mpath in METADATA_PATHS:
            if time.monotonic() - t0 > timeout_s * 0.8:
                break
            murl = origin + mpath
            st, mhdrs, mbody = _bounded_get(client, murl, cap=128_000, timeout=5.0)
            if st != 200 or not mbody.strip():
                continue
            ct = mhdrs.get("content-type", "").lower()
            # Skip SPA HTML catch-all responses on JSON/text metadata paths
            if "text/html" in ct and not mpath.endswith(".html"):
                continue
            endpoints.append(murl)
            if mpath == "/version":
                ver_s = mbody.strip().splitlines()[0][:40]
                if re.match(r"^v?\d+\.\d+", ver_s):
                    metadata_hits["app_version"] = ver_s
                    pkg_name = "element-web" if "matrix-element-web" in arch_markers else (parsed.hostname or "webapp")
                    _add_package(packages, ecosystem="npm", name=pkg_name, version=ver_s, source=murl, category="application")
            elif mpath == "/_matrix/federation/v1/version":
                try:
                    jd = json.loads(mbody)
                    srv = jd.get("server") or {}
                    if srv.get("name") and srv.get("version"):
                        arch_markers.add(f"matrix-{str(srv['name']).lower()}")
                        _add_package(packages, ecosystem="server", name=str(srv["name"]), version=str(srv["version"]), source=murl, category="server")
                        metadata_hits["matrix_server"] = srv
                except Exception:
                    pass
            elif mpath == "/_matrix/client/versions":
                try:
                    jd = json.loads(mbody)
                    if isinstance(jd, dict) and jd.get("versions"):
                        arch_markers.add("matrix-client-api")
                        metadata_hits["matrix_client_versions"] = jd.get("versions", [])[-5:]
                except Exception:
                    pass
            elif mpath in ("/.well-known/matrix/client", "/config.json"):
                try:
                    jd = json.loads(mbody)
                    if isinstance(jd, dict):
                        hs = (jd.get("m.homeserver") or {}).get("base_url") or (jd.get("default_server_config") or {}).get("m.homeserver", {}).get("base_url")
                        if hs:
                            arch_markers.add("matrix-homeserver")
                            metadata_hits["matrix_homeserver"] = hs
                            endpoints.append(str(hs))
                        if jd.get("brand"):
                            metadata_hits["brand"] = str(jd["brand"])[:80]
                except Exception:
                    pass
            elif mpath == "/.well-known/openid-configuration":
                try:
                    jd = json.loads(mbody)
                    if isinstance(jd, dict) and jd.get("issuer"):
                        arch_markers.add("oidc-provider")
                        metadata_hits["oidc_issuer"] = str(jd["issuer"])[:120]
                except Exception:
                    pass
            elif mpath in ("/openapi.json", "/swagger.json"):
                try:
                    jd = json.loads(mbody)
                    if isinstance(jd, dict) and (jd.get("openapi") or jd.get("swagger")):
                        arch_markers.add("openapi-exposed")
                        metadata_hits["openapi_paths_count"] = len(jd.get("paths") or {})
                except Exception:
                    pass

        pkg_list = list(packages.values())
        known_cves: list[dict[str, Any]] = []
        if lookup_cves and pkg_list:
            known_cves = _lookup_osv_cves(pkg_list, client, timeout_s=12.0)

    # Surface HIGH/CRITICAL version-matched CVEs as Tier B candidates so the planner immediately targets them
    for cve in known_cves:
        if cve.get("severity") in ("CRITICAL", "HIGH"):
            candidate_findings.append(
                {
                    "verifier_type": "cve_kev_match",
                    "cve_cwe": cve["id"],
                    "title": f"Known {cve['severity']} vulnerability {cve['id']} in {cve['package']} {cve['version']}",
                    "severity": cve["severity"],
                    "affected_asset": norm,
                    "proof_summary": (
                        f"Deep profiler extracted {cve['package']}=={cve['version']} ({cve['ecosystem']}) "
                        f"and matched OSV.dev advisory {cve['id']}: {cve['summary']}"
                    ),
                    "recommended_action": (
                        f"Upgrade {cve['package']} to fixed version(s): {', '.join(cve.get('fixed_versions') or ['latest patched release'])}."
                    ),
                }
            )

    tech_stack = sorted(
        set(
            list(arch_markers)
            + [f"{p['name']}@{p['version']}" for p in pkg_list]
        )
    )
    assets = [
        {
            "type": "web_application",
            "identifier": norm,
            "ports": [],
            "tech_stack": tech_stack[:60],
        }
    ]
    return {
        "endpoints": sorted(set(endpoints))[:100],
        "params": [],
        "assets": assets,
        "candidate_findings": candidate_findings,
        "signals": {
            "mode": "deep_profile",
            "architecture_markers": sorted(arch_markers),
            "packages": pkg_list[:50],
            "known_cves": known_cves[:30],
            "sourcemaps": sourcemaps[:20],
            "metadata": metadata_hits,
            "duration_s": round(time.monotonic() - t0, 2),
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Deep target architecture, package/version & known-CVE profiler.")
    parser.add_argument("target", help="Target URL or host")
    parser.add_argument("--timeout", type=float, default=45.0)
    parser.add_argument("--no-cve-lookup", action="store_true", help="Skip OSV.dev online CVE lookup")
    args = parser.parse_args(argv)
    out = run_deep_profile(args.target, timeout_s=args.timeout, lookup_cves=not args.no_cve_lookup)
    json.dump(out, sys.stdout, indent=2, ensure_ascii=False)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
