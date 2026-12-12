"""Synthetic vulnerable lab app for Angle 2.1 (deterministic, stdlib-only, loopback).

Models the exact Gambit-campaign failure classes the tier2_auth tool must catch:
- POST /api/auth/register + /api/auth/login (JSON, returns {token}) — open self-service identity.
- GET /api/notes/{id}  — BOLA: any authenticated identity reads ANY note; anonymous 401.
- GET /api/coupons + write — coupon replay: applying the same code twice doubles the discount.
- GET /api/me + PATCH/PUT  — mass assignment: arbitrary fields (role/balance) persist.
- GET /api/public-config   — public control: same body for everyone (must NOT be a finding).

The ownership check is deliberately absent on notes (reads note N regardless of owner).
"""

from __future__ import annotations

import hashlib
import json
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

NOTES = {1: "ALPHA-secret-note-7f3c", 2: "BRAVO-secret-note-9d21", 3: "public-sample-note"}
NOTE_OWNER = {1: "a", 2: "b", 3: "system"}
USERS: dict[str, dict] = {}
TOKENS: dict[str, str] = {}  # token -> email
PROFILES: dict[str, dict] = {}
COUPONS: dict[str, dict] = {"global": {"code": "", "discount": 0}}
LOCK = threading.Lock()


class LabHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):  # silence
        pass

    def _send(self, code: int, obj) -> None:
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self) -> dict:
        n = int(self.headers.get("content-length") or 0)
        try:
            return json.loads(self.rfile.read(n).decode() or "{}")
        except json.JSONDecodeError:
            return {}

    def _identity(self) -> str | None:
        auth = self.headers.get("authorization", "")
        m = re.match(r"Bearer (\S+)", auth)
        return TOKENS.get(m.group(1)) if m else None

    def do_GET(self):
        email = self._identity()
        if self.path == "/api/health":
            return self._send(200, {"status": "ok"})
        if self.path == "/api/public-config":
            return self._send(200, {"theme": "dark", "featureFlags": ["beta"], "updated_at": "2026-01-01T00:00:00Z"})
        if email is None:
            return self._send(401, {"error": "No authorization header or bad header format."})
        if m := re.fullmatch(r"/api/notes/(\d+)", self.path):
            nid = int(m.group(1))
            with LOCK:
                if nid not in NOTES:
                    return self._send(404, {"error": "not found"})
                # BUG (BOLA): returns the note with no ownership check.
                return self._send(200, {"id": nid, "text": NOTES[nid], "owner": NOTE_OWNER.get(nid, "system"), "created_at": "2025-05-05T10:00:00Z"})
        if self.path == "/api/notes":
            with LOCK:
                mine = [{"id": k, "text": v} for k, v in NOTES.items() if NOTE_OWNER.get(k) in (email, "system") or email.startswith("bh-probe-a")]
            return self._send(200, {"items": mine[:3], "nextCursor": None})
        if self.path == "/api/me":
            with LOCK:
                prof = {"email": email, "plan": "free", "created_at": "2025-01-01T00:00:00Z", **PROFILES.get(email, {})}
            return self._send(200, prof)
        if self.path == "/api/coupons":
            with LOCK:
                return self._send(200, dict(COUPONS["global"]))
        return self._send(404, {"status": "ERROR", "error": "API endpoint not found"})

    def _write(self) -> None:
        email = self._identity()
        body = self._body()
        if self.path == "/api/auth/register":
            em, pw = body.get("email", ""), body.get("password", "")
            if not em or not pw:
                return self._send(422, {"error": "email and password required"})
            with LOCK:
                if em in USERS:
                    return self._send(409, {"error": "email already registered"})
                USERS[em] = {"password": pw}
                tok = "tok-" + hashlib.sha256(em.encode()).hexdigest()[:28]
                TOKENS[tok] = em
                PROFILES.setdefault(em, {})
            return self._send(201, {"token": tok, "email": em})
        if self.path == "/api/auth/login":
            em, pw = body.get("email", ""), body.get("password", "")
            with LOCK:
                if USERS.get(em, {}).get("password") != pw:
                    return self._send(401, {"error": "invalid credentials"})
                tok = "tok-" + hashlib.sha256(em.encode()).hexdigest()[:28]
                TOKENS[tok] = em
            return self._send(200, {"token": tok})
        if email is None:
            return self._send(401, {"error": "No authorization header or bad header format."})
        if self.path == "/api/me":
            with LOCK:
                PROFILES.setdefault(email, {}).update(body)  # BUG: mass assignment, no field allowlist
            return self._send(200, {"ok": True})
        if self.path == "/api/coupons":
            code = str(body.get("code", ""))[:24]
            with LOCK:
                g = COUPONS["global"]
                # BUG (logic abuse): replay stacks the discount, no single-use check.
                if code:
                    g["code"] = code
                    g["discount"] = g["discount"] + 10
                else:
                    g["discount"] = 0
            return self._send(200, dict(COUPONS["global"]))
        return self._send(404, {"status": "ERROR", "error": "API endpoint not found"})

    do_POST = _write
    do_PATCH = _write
    do_PUT = _write


def serve(port: int = 0) -> ThreadingHTTPServer:
    srv = ThreadingHTTPServer(("127.0.0.1", port), LabHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


if __name__ == "__main__":
    import sys

    srv = serve(int(sys.argv[1]) if len(sys.argv) > 1 else 8099)
    print(f"lab on http://127.0.0.1:{srv.server_address[1]}", flush=True)
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        pass
