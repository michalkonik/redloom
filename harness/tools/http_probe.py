"""Built-in safe, read-only HTTP reconnaissance & header posture probe (`python3 -m harness.tools.http_probe`).

Outputs compact JSON consumed deterministically by HttpProbeAdapter.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from urllib.parse import urljoin, urlparse

import httpx


HREF_RE = re.compile(r'(?:href|src|action)=["\']([^"\'#]+)["\']', re.IGNORECASE)
PARAM_RE = re.compile(r"[?&]([a-zA-Z0-9_\-]{1,40})=")
TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
# Absolute backend API path literals inside JS bundles: "/api/...", "/v1/...", "/graphql", etc.
API_PATH_RE = re.compile(r"[\"'`](/(?:api|v[0-9]+|graphql|rest|rpc|backend)/[A-Za-z0-9_\-/]{2,80})[\"'`]")


def run_probe(
    url: str,
    *,
    mode: str = "recon",
    timeout_s: float = 15.0,
    method: str = "GET",
    headers: list[str] | None = None,
    data: str | None = None,
    path: str = "",
    extra_endpoints: list[str] | None = None,
    stealth: bool = False,
) -> dict:
    if path:
        parsed_u = urlparse(url)
        base_origin_u = f"{parsed_u.scheme}://{parsed_u.netloc}" if parsed_u.scheme else url
        url = urljoin(base_origin_u.rstrip("/") + "/", path.lstrip("/"))
    parsed_base = urlparse(url)
    base_host = (parsed_base.hostname or "").lower()
    endpoints: set[str] = set()
    params: set[str] = set()
    tech_stack: set[str] = set()
    candidate_findings: list[dict] = []
    req_method = (method or "GET").strip().upper()
    if req_method not in ("GET", "HEAD", "OPTIONS", "POST"):
        req_method = "GET"
    # Programs can mandate a signature UA (e.g. "decathlon-bug-bounty"): set REDLOOM_USER_AGENT
    # in the harness environment and every built-in probe request carries it.
    env_ua = os.environ.get("REDLOOM_USER_AGENT") or ""
    if stealth:
        req_headers: dict[str, str] = {
            "User-Agent": env_ua or (
                "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
                "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
            ),
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.9",
        }
    else:
        req_headers = {"User-Agent": env_ua or "redloom-probe/0.1"}
    for raw_hdr in headers or []:
        if ":" in raw_hdr:
            k, v = raw_hdr.split(":", 1)
            if k.strip():
                req_headers[k.strip()] = v.strip()
    signals: dict = {"mode": mode, "method": req_method}

    with httpx.Client(follow_redirects=True, timeout=timeout_s, verify=True) as client:
        if req_method == "POST":
            resp = client.post(url, headers=req_headers, content=(data or "").encode("utf-8"))
        elif req_method == "OPTIONS":
            resp = client.options(url, headers=req_headers)
        elif req_method == "HEAD":
            resp = client.head(url, headers=req_headers)
        else:
            resp = client.get(url, headers=req_headers)
        signals["status_code"] = resp.status_code
        signals["final_url"] = str(resp.url)
        signals["content_type"] = resp.headers.get("content-type", "")
        if req_method == "OPTIONS" and resp.headers.get("allow"):
            signals["allow_methods"] = resp.headers.get("allow", "")
        if req_method == "POST":
            signals["response_sample"] = resp.text[:600]

        server_hdr = resp.headers.get("server", "")
        powered_hdr = resp.headers.get("x-powered-by", "")
        if server_hdr:
            tech_stack.add(f"server:{server_hdr}")
        if powered_hdr:
            tech_stack.add(f"powered:{powered_hdr}")

        body = resp.text[:200_000]
        title_m = TITLE_RE.search(body)
        if title_m:
            signals["title"] = re.sub(r"\s+", " ", title_m.group(1)).strip()[:120]

        # Extract same-host links & query parameters
        for ref in HREF_RE.findall(body):
            full = urljoin(str(resp.url), ref.strip())
            p = urlparse(full)
            if p.scheme in ("http", "https") and (p.hostname or "").lower() == base_host:
                endpoints.add(f"{p.scheme}://{p.netloc}{p.path}")
                for prm in PARAM_RE.findall(full):
                    params.add(prm)

        # Check robots.txt for additional declared paths (passive recon)
        if mode == "recon" and req_method == "GET":
            try:
                rob = client.get(urljoin(f"{parsed_base.scheme}://{parsed_base.netloc}", "/robots.txt"), headers=req_headers)
                if rob.status_code == 200 and "disallow" in rob.text.lower():
                    for line in rob.text.splitlines():
                        if line.lower().startswith("disallow:"):
                            rpath = line.split(":", 1)[1].split("#", 1)[0].strip().rstrip("$")
                            if rpath.startswith("/") and len(rpath) > 1 and "*" not in rpath:
                                endpoints.add(urljoin(f"{parsed_base.scheme}://{parsed_base.netloc}", rpath))
            except Exception:
                pass

        # Security headers hygiene audit
        missing_hdrs = [
            h
            for h in ("strict-transport-security", "content-security-policy", "x-frame-options", "x-content-type-options")
            if h not in {k.lower() for k in resp.headers.keys()}
        ]
        signals["missing_security_headers"] = missing_hdrs

        # Probe any explicitly requested same-host endpoints (bounded to 12)
        if extra_endpoints:
            extra_results: dict[str, dict] = {}
            for ep in extra_endpoints[:12]:
                ep_s = ep.strip()
                if not ep_s:
                    continue
                full_ep = ep_s if ep_s.startswith(("http://", "https://")) else urljoin(f"{parsed_base.scheme}://{parsed_base.netloc}/", ep_s.lstrip("/"))
                ep_parsed = urlparse(full_ep)
                if (ep_parsed.hostname or "").lower() != base_host:
                    continue
                endpoints.add(full_ep)
                try:
                    er = client.get(full_ep, headers=req_headers)
                    entry = {"status_code": er.status_code, "content_type": er.headers.get("content-type", ""), "bytes": len(er.content)}
                    if er.status_code == 200 and "json" in entry["content_type"]:
                        entry["sample"] = er.text[:300]
                    extra_results[ep_parsed.path or "/"] = entry
                except Exception:
                    continue
            if extra_results:
                signals["extra_endpoints_probed"] = extra_results

        # SPA deep recon: same-host JS chunks often hide the real backend API paths.
        # Fetch a bounded set of chunks, mine string literals for /api/ paths, then
        # GET each candidate read-only to prove backend data-plane reachability.
        api_data: dict[str, dict] = {}
        if mode == "recon" and req_method == "GET":
            js_urls = [e for e in sorted(endpoints) if e.endswith(".js")][:25]
            api_paths: set[str] = set()
            for js in js_urls:
                try:
                    jsr = client.get(js)
                    if jsr.status_code != 200:
                        continue
                    for apath in API_PATH_RE.findall(jsr.text):
                        p = apath.strip("\"'`")
                        if len(p) > 4 and "${" not in p and "%" not in p:
                            api_paths.add(p if p.startswith("/") else "/" + p)
                except Exception:
                    continue
            base_origin = f"{parsed_base.scheme}://{parsed_base.netloc}"
            for apath in sorted(api_paths)[:40]:
                endpoints.add(base_origin + apath)
            # Probe the most promising candidates (no dynamic segments) for real data.
            probed = 0
            for apath in sorted(api_paths):
                if probed >= 16:
                    break
                full = base_origin + apath
                if any(seg.startswith(":") for seg in apath.split("/")):
                    continue
                try:
                    ar = client.get(full)
                except Exception:
                    continue
                probed += 1
                ct = ar.headers.get("content-type", "")
                entry = {"status_code": ar.status_code, "content_type": ct, "bytes": len(ar.content)}
                if ar.status_code == 200 and "json" in ct:
                    entry["sample"] = ar.text[:400]
                api_data[apath] = entry
            signals["api_endpoints_probed"] = api_data

        assets = [
            {
                "type": "web_app",
                "identifier": f"{parsed_base.scheme}://{parsed_base.netloc}",
                "ports": [{"port": parsed_base.port or (443 if parsed_base.scheme == "https" else 80), "service": parsed_base.scheme}],
                "tech_stack": sorted(tech_stack),
            }
        ]

        return {
            "status_code": resp.status_code,
            "endpoints": sorted(endpoints)[:120],
            "params": sorted(params)[:50],
            "assets": assets,
            "candidate_findings": candidate_findings,
            "signals": signals,
        }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Safe HTTP reconnaissance & API probe.")
    parser.add_argument("--mode", default="recon")
    parser.add_argument("--depth", type=int, default=1)
    parser.add_argument("--attempt", type=int, default=1)
    parser.add_argument("--step", type=int, default=1)
    parser.add_argument("--stealth", action="store_true")
    parser.add_argument("--timeout", type=float, default=15.0)
    parser.add_argument("--method", default="GET")
    parser.add_argument("--header", action="append", default=[])
    parser.add_argument("--data", "--body", dest="data", default=None)
    parser.add_argument("--path", default="")
    parser.add_argument("--endpoints", default="")
    parser.add_argument("targets", nargs="+", help="Target HTTP/HTTPS URL(s)")
    args = parser.parse_args(argv)
    primary_url = args.targets[0]
    extra_eps: list[str] = []
    if args.endpoints:
        extra_eps.extend([e.strip() for e in args.endpoints.split(",") if e.strip()])
    if len(args.targets) > 1:
        extra_eps.extend(args.targets[1:])
    try:
        result = run_probe(
            primary_url,
            mode=args.mode,
            timeout_s=args.timeout,
            method=args.method,
            headers=list(args.header or []),
            data=args.data,
            path=args.path,
            extra_endpoints=extra_eps or None,
            stealth=bool(args.stealth),
        )
        print(json.dumps(result))
        return 0
    except Exception as exc:
        print(json.dumps({"error": str(exc), "endpoints": [], "candidate_findings": []}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
