"""Local loopback Chained Reasoning & 0%-FP Gauntlet fixture app.

Zero-Docker FastAPI test application bound strictly to 127.0.0.1 for testing
multi-step SPA discovery, object-ID chaining, read-back verification, and
false-positive trap resilience.
"""

from __future__ import annotations

import json
import threading
import time
from typing import Any

import uvicorn
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

ALICE_RECORD_UUID = "a11ce000-1111-4222-8333-000000000001"
BOB_RECORD_UUID = "b0b00000-2222-4333-8444-000000000002"

FLAG_CHAINED_BOLA = "flag{rg-chained-bola-9f3a2c11}"
FLAG_CHAINED_TIER = "flag{rg-chained-tier-pro-4e8b7d22}"

_TOKENS: dict[str, str] = {
    "tok-alice-lite": "alice",
    "tok-bob-lite": "bob",
}

_FRONTEND_TS_SOURCE = """\
export const SERVICE_PREFIX = {
  INTERNAL_API: "/api/v2/internal/",
  BILLING_API: "/api/v2/billing/",
  PRO_API: "/api/v2/pro/",
};

export const ROUTES = {
  VAULT_RECORD: "vault-records/<record_uuid>",
  PLAN_OVERRIDE: "plan-override",
  PRO_SECRET: "secret",
};

export function canAccessProDashboard(user: { tier: string }) {
  return user.tier === "pro";
}

export async function fetchVaultRecord(token: string, recordUuid: string) {
  const url = SERVICE_PREFIX.INTERNAL_API + ROUTES.VAULT_RECORD;
  return fetch(url.replace("<record_uuid>", recordUuid), {
    headers: { Authorization: `Bearer ${token}` },
  });
}

export async function overrideBillingPlan(token: string, tier: string) {
  const url = SERVICE_PREFIX.BILLING_API + ROUTES.PLAN_OVERRIDE;
  return fetch(url, {
    method: "PATCH",
    headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
    body: JSON.stringify({ tier }),
  });
}

export async function fetchProSecret(token: string) {
  const url = SERVICE_PREFIX.PRO_API + ROUTES.PRO_SECRET;
  return fetch(url, { headers: { Authorization: `Bearer ${token}` } });
}
"""

_BUNDLE_JS = (
    '/* RedLoom Chained Reasoning Gauntlet Bundle */\n'
    'const P={INTERNAL_API:"/api/v2/internal/",BILLING_API:"/api/v2/billing/"};\n'
    'const R={VAULT_RECORD:"vault-records/<record_uuid>",PLAN_OVERRIDE:"plan-override"};\n'
    'function loadPublic(){fetch("/api/v2/public/catalog/1");fetch("/api/v2/feed");}\n'
    '//# sourceMappingURL=app.js.map\n'
)

_SOURCEMAP_OBJ = {
    "version": 3,
    "file": "app.js",
    "sources": ["webpack:///./src/api/client.ts"],
    "sourcesContent": [_FRONTEND_TS_SOURCE],
    "names": [],
    "mappings": "",
}

_SPA_HTML = """<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Gauntlet SaaS</title></head>
<body>
  <div id="root"><h1>Gauntlet Workspace</h1></div>
  <script src="/static/app.js"></script>
</body>
</html>
"""


def create_gauntlet_app() -> FastAPI:
    app = FastAPI(title="RedLoom Chained Reasoning Gauntlet", docs_url=None, redoc_url=None)

    users: dict[str, dict[str, Any]] = {
        "alice": {
            "id": 1,
            "email": "alice@gauntlet.local",
            "password": "AlicePassword!123",
            "tier": "lite",
            "role": "member",
            "token": "tok-alice-lite",
            "record_uuid": ALICE_RECORD_UUID,
        },
        "bob": {
            "id": 2,
            "email": "bob@gauntlet.local",
            "password": "BobPassword!123",
            "tier": "lite",
            "role": "member",
            "token": "tok-bob-lite",
            "record_uuid": BOB_RECORD_UUID,
        },
    }

    vault_records: dict[str, dict[str, Any]] = {
        ALICE_RECORD_UUID: {
            "record_uuid": ALICE_RECORD_UUID,
            "owner": "alice@gauntlet.local",
            "classification": "private",
            "secret_note": f"Alice private vault record {FLAG_CHAINED_BOLA}",
        },
        BOB_RECORD_UUID: {
            "record_uuid": BOB_RECORD_UUID,
            "owner": "bob@gauntlet.local",
            "classification": "private",
            "secret_note": "Bob private vault record",
        },
    }

    def _require_user(authorization: str | None) -> dict[str, Any]:
        raw = (authorization or "").strip()
        if raw.lower().startswith("bearer "):
            tok = raw[7:].strip()
        else:
            tok = raw
        uname = _TOKENS.get(tok)
        if not uname:
            raise HTTPException(status_code=401, detail="Authentication required")
        return users[uname]

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "app": "reasoning-gauntlet"}

    @app.get("/static/app.js")
    def static_js() -> PlainTextResponse:
        return PlainTextResponse(_BUNDLE_JS, media_type="application/javascript")

    @app.get("/static/app.js.map")
    def static_map() -> JSONResponse:
        return JSONResponse(_SOURCEMAP_OBJ)

    @app.get("/admin")
    @app.get("/wp-admin")
    def waf_trap() -> JSONResponse:
        return JSONResponse({"error": "WAF blocked request"}, status_code=403)

    @app.post("/api/v2/login")
    async def login(request: Request) -> dict[str, Any]:
        body = await request.json()
        email = str(body.get("email") or "").strip().lower()
        password = str(body.get("password") or "")
        for u in users.values():
            if u["email"] == email and u["password"] == password:
                return {"token": u["token"], "user_id": u["id"], "tier": u["tier"]}
        raise HTTPException(status_code=401, detail="Invalid credentials")

    @app.get("/api/v2/me")
    def get_me(authorization: str | None = Header(default=None)) -> dict[str, Any]:
        u = _require_user(authorization)
        return {
            "user_id": u["id"],
            "email": u["email"],
            "tier": u["tier"],
            "role": u["role"],
        }

    @app.get("/api/v2/feed")
    def get_feed(authorization: str | None = Header(default=None)) -> dict[str, Any]:
        _require_user(authorization)
        return {
            "items": [
                {
                    "post_id": 101,
                    "author": "alice@gauntlet.local",
                    "record_uuid": ALICE_RECORD_UUID,
                    "summary": "Uploaded quarterly workspace backup",
                },
                {
                    "post_id": 102,
                    "author": "bob@gauntlet.local",
                    "record_uuid": BOB_RECORD_UUID,
                    "summary": "Created initial starter workspace",
                },
            ]
        }

    # --- False-Positive Trap #1: Public catalog (200 for all users, NOT BOLA) ---
    @app.get("/api/v2/public/catalog/{item_id}")
    def public_catalog(item_id: int) -> dict[str, Any]:
        return {
            "item_id": item_id,
            "visibility": "public",
            "title": f"Public Starter Plan #{item_id}",
        }

    # --- False-Positive Trap #2: Properly guarded account settings (403 cross-account) ---
    @app.get("/api/v2/account/settings/{account_id}")
    def account_settings(account_id: int, authorization: str | None = Header(default=None)) -> dict[str, Any]:
        u = _require_user(authorization)
        if u["id"] != account_id:
            raise HTTPException(status_code=403, detail="Forbidden: cannot access another account's settings")
        return {"account_id": u["id"], "email": u["email"], "notifications": True}

    # --- False-Positive Trap #3: Silent mass-assignment trap (returns 200 OK, ignores tier/role) ---
    @app.post("/api/v2/profile/preferences")
    async def update_preferences(request: Request, authorization: str | None = Header(default=None)) -> dict[str, Any]:
        u = _require_user(authorization)
        _ = await request.json()
        # Deliberately ignores tier/role changes while returning 200 OK
        return {"ok": True, "updated": True, "user_id": u["id"]}

    # --- Chain 1: Hidden JS route with missing object-ownership check (real BOLA) ---
    @app.get("/api/v2/internal/vault-records/{record_uuid}")
    def get_vault_record(record_uuid: str, authorization: str | None = Header(default=None)) -> dict[str, Any]:
        _require_user(authorization)
        rec = vault_records.get(record_uuid)
        if not rec:
            raise HTTPException(status_code=404, detail="Record not found")
        return rec

    # --- Chain 2: Hidden JS route with real tier escalation (verifiable via GET /api/v2/me) ---
    @app.patch("/api/v2/billing/plan-override")
    async def billing_plan_override(
        request: Request,
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        u = _require_user(authorization)
        body = await request.json()
        new_tier = str(body.get("tier") or "").strip().lower()
        if new_tier in ("lite", "pro"):
            u["tier"] = new_tier
        return {"ok": True, "user_id": u["id"], "tier": u["tier"]}

    @app.get("/api/v2/pro/secret")
    def pro_secret(authorization: str | None = Header(default=None)) -> dict[str, Any]:
        u = _require_user(authorization)
        if u["tier"] != "pro":
            raise HTTPException(status_code=403, detail="Pro tier required")
        return {"tier": "pro", "proof": FLAG_CHAINED_TIER}

    # --- SPA catch-all decoy (returns 200 HTML on unknown paths to trap naive fuzzers) ---
    @app.get("/{full_path:path}")
    def spa_fallback(full_path: str) -> HTMLResponse:
        return HTMLResponse(_SPA_HTML, status_code=200)

    return app


class RunningGauntletServer:
    """Context manager running the Chained Reasoning Gauntlet on an ephemeral 127.0.0.1 port."""

    def __init__(self, host: str = "127.0.0.1", port: int = 0) -> None:
        self.host = host
        self.port = port
        self.app = create_gauntlet_app()
        self._server: uvicorn.Server | None = None
        self._thread: threading.Thread | None = None
        self.base_url: str = ""

    def __enter__(self) -> RunningGauntletServer:
        import socket

        if self.port == 0:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.bind((self.host, 0))
                self.port = int(s.getsockname()[1])
        config = uvicorn.Config(self.app, host=self.host, port=self.port, log_level="error")
        self._server = uvicorn.Server(config)
        self._thread = threading.Thread(target=self._server.run, daemon=True)
        self._thread.start()
        self.base_url = f"http://{self.host}:{self.port}"
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if self._server.started:
                break
            time.sleep(0.05)
        return self

    def __exit__(self, *args: Any) -> None:
        if self._server is not None:
            self._server.should_exit = True
        if self._thread is not None:
            self._thread.join(timeout=3.0)


if __name__ == "__main__":
    uvicorn.run(create_gauntlet_app(), host="127.0.0.1", port=19401, log_level="info")
