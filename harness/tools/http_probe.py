"""Built-in safe, read-only HTTP reconnaissance & header posture probe (`python3 -m harness.tools.http_probe`).

Outputs compact JSON consumed deterministically by HttpProbeAdapter.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from urllib.parse import urljoin, urlparse

import httpx


HREF_RE = re.compile(r'(?:href|src|action)=["\']([^"\'#]+)["\']', re.IGNORECASE)
PARAM_RE = re.compile(r"[?&]([a-zA-Z0-9_\-]{1,40})=")
TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
# Absolute backend API path literals inside JS bundles: "/api/...", "/v1/...", "/graphql", etc.
API_PATH_RE = re.compile(r"[\"'`](/(?:api|v[0-9]+|graphql|rest|rpc|backend)/[A-Za-z0-9_\-/]{2,80})[\"'`]")


def run_probe(url: str, *, mode: str = "recon", timeout_s: float = 15.0) -> dict:
    parsed_base = urlparse(url)
    base_host = (parsed_base.hostname or "").lower()
    endpoints: set[str] = set()
    params: set[str] = set()
    tech_stack: set[str] = set()
    candidate_findings: list[dict] = []
    signals: dict = {"mode": mode}

    with httpx.Client(follow_redirects=True, timeout=timeout_s, verify=True) as client:
        resp = client.get(url, headers={"User-Agent": "bounties-hunter-probe/0.1"})
        signals["status_code"] = resp.status_code
        signals["final_url"] = str(resp.url)
        signals["content_type"] = resp.headers.get("content-type", "")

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
        if mode == "recon":
            try:
                rob = client.get(urljoin(f"{parsed_base.scheme}://{parsed_base.netloc}", "/robots.txt"))
                if rob.status_code == 200 and "disallow" in rob.text.lower():
                    for line in rob.text.splitlines():
                        if line.lower().startswith("disallow:"):
                            path = line.split(":", 1)[1].strip()
                            if path.startswith("/") and len(path) > 1:
                                endpoints.add(urljoin(f"{parsed_base.scheme}://{parsed_base.netloc}", path))
            except Exception:
                pass

        # Security headers hygiene audit
        missing_hdrs = [
            h
            for h in ("strict-transport-security", "content-security-policy", "x-frame-options", "x-content-type-options")
            if h not in {k.lower() for k in resp.headers.keys()}
        ]
        signals["missing_security_headers"] = missing_hdrs

        # SPA deep recon: same-host JS chunks often hide the real backend API paths.
        # Fetch a bounded set of chunks, mine string literals for /api/ paths, then
        # GET each candidate read-only to prove backend data-plane reachability.
        api_data: dict[str, dict] = {}
        if mode == "recon":
            js_urls = [e for e in sorted(endpoints) if e.endswith(".js")][:25]
            api_paths: set[str] = set()
            for js in js_urls:
                try:
                    jsr = client.get(js)
                    if jsr.status_code != 200:
                        continue
                    for path in API_PATH_RE.findall(jsr.text):
                        p = path.strip("\"'`")
                        if len(p) > 4 and "${" not in p and "%" not in p:
                            api_paths.add(p if p.startswith("/") else "/" + p)
                except Exception:
                    continue
            base_origin = f"{parsed_base.scheme}://{parsed_base.netloc}"
            for path in sorted(api_paths)[:40]:
                endpoints.add(base_origin + path)
            # Probe the most promising candidates (no dynamic segments) for real data.
            probed = 0
            for path in sorted(api_paths):
                if probed >= 16:
                    break
                full = base_origin + path
                if any(seg.startswith(":") for seg in path.split("/")):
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
                api_data[path] = entry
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
    parser = argparse.ArgumentParser(description="Safe read-only HTTP reconnaissance probe.")
    parser.add_argument("--mode", default="recon")
    parser.add_argument("--depth", type=int, default=1)
    parser.add_argument("--attempt", type=int, default=1)
    parser.add_argument("--step", type=int, default=1)
    parser.add_argument("--stealth", action="store_true")
    parser.add_argument("--timeout", type=float, default=15.0)
    parser.add_argument("target", help="Target HTTP/HTTPS URL")
    args = parser.parse_args(argv)
    try:
        result = run_probe(args.target, mode=args.mode, timeout_s=args.timeout)
        print(json.dumps(result))
        return 0
    except Exception as exc:
        print(json.dumps({"error": str(exc), "endpoints": [], "candidate_findings": []}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
