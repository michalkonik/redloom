"""Tests for Directed API Graph & Object-ID Harvester (TASK-10)."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from harness.adapters.schemathesis_adapter import SchemathesisAdapter
from harness.core.api_graph import (
    DirectedApiGraph,
    infer_json_schema,
    merge_json_schemas,
    normalize_path_template,
    normalize_path_with_params,
)
from harness.core.memory import MissionStore


def _make_mission(tmp_path: Path, mission_id: str = "m-task10") -> tuple[MissionStore, DirectedApiGraph]:
    mission_dir = tmp_path / mission_id
    store = MissionStore(mission_dir)
    store.create_mission(
        mission_id=mission_id,
        prompt="API graph test",
        target="https://api.example.test",
    )
    return store, DirectedApiGraph(store, mission_id)


def test_path_normalization_and_semantic_param_extraction() -> None:
    tpl1, p1 = normalize_path_with_params("/api/v2/orders/48291")
    assert tpl1 == "/api/v2/orders/{int_id}"
    assert len(p1) == 1
    assert p1[0].param_name == "int_id"
    assert p1[0].semantic_name == "order_id"
    assert p1[0].value == "48291"
    assert p1[0].id_type == "int_id"
    assert p1[0].schema == {"type": "integer"}

    uid = "550e8400-e29b-41d4-a716-446655440000"
    tpl2, p2 = normalize_path_with_params(f"/users/{uid}")
    assert tpl2 == "/users/{uuid}"
    assert p2[0].semantic_name == "user_id"
    assert p2[0].id_type == "uuid"
    assert p2[0].schema == {"type": "string", "format": "uuid"}

    # Multiple dynamic segments of the same type get unique OpenAPI param names
    tpl3, p3 = normalize_path_with_params("/orgs/10/orders/48291")
    assert tpl3 == "/orgs/{int_id}/orders/{int_id_2}"
    assert [p.param_name for p in p3] == ["int_id", "int_id_2"]
    assert [p.semantic_name for p in p3] == ["org_id", "order_id"]
    assert [p.value for p in p3] == ["10", "48291"]

    # Hex ObjectId & prefixed SaaS IDs
    assert normalize_path_template("/items/507f1f77bcf86cd799439011") == "/items/{hex_id}"
    assert normalize_path_template("/invoices/inv_849201ab") == "/invoices/{prefixed_id}"

    # Static snake_case route names must NOT be mistaken for dynamic IDs
    assert normalize_path_template("/api/v1/user_profile") == "/api/v1/user_profile"


def test_schema_inference_and_merging() -> None:
    s1 = infer_json_schema(
        {
            "order_id": 48291,
            "total": 100,
            "coupon": None,
            "customer_uuid": "550e8400-e29b-41d4-a716-446655440000",
            "items": [{"sku": "A1", "qty": 1}],
        }
    )
    s2 = infer_json_schema(
        {
            "order_id": 48292,
            "total": 19.99,
            "coupon": "SAVE10",
            "notes": "rush",
            "items": [{"sku": "B2", "qty": 2, "discount": 0.5}],
        }
    )
    merged = merge_json_schemas(s1, s2)
    props = merged["properties"]
    assert props["order_id"] == {"type": "integer"}
    # integer + number widens cleanly to number
    assert props["total"] == {"type": "number"}
    # None + string becomes nullable string (OpenAPI 3.0 style)
    assert props["coupon"] == {"type": "string", "nullable": True}
    assert props["customer_uuid"] == {"type": "string", "format": "uuid"}
    assert props["notes"] == {"type": "string"}
    assert props["items"]["type"] == "array"
    assert set(props["items"]["items"]["properties"].keys()) == {"sku", "qty", "discount"}

    # Incompatible scalar types combine into deduplicated oneOf
    mixed = merge_json_schemas({"type": "integer"}, {"type": "string"})
    assert "oneOf" in mixed
    assert len(mixed["oneOf"]) == 2


def test_ingest_rest_and_graphql_traffic_merges_schemas_and_harvests_owner_ids(tmp_path: Path) -> None:
    store, graph = _make_mission(tmp_path)
    mid = "m-task10"
    uuid_a = "550e8400-e29b-41d4-a716-446655440000"
    uuid_b = "660e8400-e29b-41d4-a716-446655440111"

    # 1. Public anonymous health endpoint
    store.add_captured_traffic(
        mid,
        account_label="anonymous",
        method="GET",
        url="https://api.example.test/api/v2/health?verbose=true",
        normalized_path="/api/v2/health",
        request_headers={"Accept": "application/json"},
        response_status=200,
        response_headers={"Content-Type": "application/json"},
        response_body_excerpt=json.dumps({"status": "ok", "version": "2.1"}),
        content_type="application/json",
    )

    # 2. Anonymous 401 on protected endpoint, followed by Account A & Account B authenticated hits
    store.add_captured_traffic(
        mid,
        account_label="anonymous",
        method="GET",
        url="https://api.example.test/api/v2/orders/48291?include_items=true&limit=10",
        normalized_path="/api/v2/orders/{int_id}",
        request_headers={"Accept": "application/json"},
        response_status=401,
        response_body_excerpt=json.dumps({"error": "unauthorized"}),
        content_type="application/json",
    )
    store.add_captured_traffic(
        mid,
        account_label="account_a",
        method="GET",
        url="https://api.example.test/api/v2/orders/48291?include_items=true&limit=10",
        normalized_path="/api/v2/orders/{int_id}",
        request_headers={"Authorization": "[REDACTED]", "Accept": "application/json"},
        response_status=200,
        response_body_excerpt=json.dumps(
            {
                "id": 48291,
                "userId": uuid_a,
                "account_id": "acct_100001",
                "org_id": 77,
                "total": 49.5,
                "access_token": "[REDACTED]",
                "password": "should_never_be_harvested",
            }
        ),
        content_type="application/json",
    )
    store.add_captured_traffic(
        mid,
        account_label="account_b",
        method="GET",
        url="https://api.example.test/api/v2/orders/99002?cursor=abc",
        normalized_path="/api/v2/orders/{int_id}",
        request_headers={"Authorization": "[REDACTED]", "Cookie": "[REDACTED]"},
        response_status=200,
        response_body_excerpt=json.dumps(
            {
                "id": 99002,
                "userId": uuid_b,
                "account_id": "acct_200002",
                "org_id": 88,
                "total": 120,
                "notes": "vip",
            }
        ),
        content_type="application/json",
    )

    # 3. GraphQL query + mutation on POST /graphql
    store.add_captured_traffic(
        mid,
        account_label="account_a",
        method="POST",
        url="https://api.example.test/graphql",
        normalized_path="/graphql",
        request_headers={"Authorization": "[REDACTED]", "Content-Type": "application/json"},
        request_body=json.dumps(
            {
                "operationName": "GetRoomDetails",
                "query": "query GetRoomDetails($roomId: ID!) { room(id: $roomId) { id name } }",
                "variables": {"roomId": "rm_900123", "limit": 5},
            }
        ),
        response_status=200,
        response_body_excerpt=json.dumps(
            {"data": {"room": {"id": "rm_900123", "ownerId": uuid_a, "name": "Alpha"}}}
        ),
        content_type="application/json",
        is_graphql=True,
        graphql_op_name="GetRoomDetails",
    )
    store.add_captured_traffic(
        mid,
        account_label="account_b",
        method="POST",
        url="https://api.example.test/graphql",
        normalized_path="/graphql",
        request_headers={"Authorization": "[REDACTED]", "Content-Type": "application/json"},
        request_body=json.dumps(
            {
                "operationName": "UpdateRoomSettings",
                "query": "mutation UpdateRoomSettings($roomId: ID!, $tier: String!) { updateRoom(id: $roomId, tier: $tier) { ok } }",
                "variables": {"roomId": "rm_900999", "tier": "pro"},
            }
        ),
        response_status=200,
        response_body_excerpt=json.dumps({"data": {"updateRoom": {"ok": True}}}),
        content_type="application/json",
        is_graphql=True,
        graphql_op_name="UpdateRoomSettings",
    )

    # 4. Static JS asset (should be excluded from OpenAPI by default)
    store.add_captured_traffic(
        mid,
        account_label="anonymous",
        method="GET",
        url="https://api.example.test/assets/app.bundle.js",
        normalized_path="/assets/app.bundle.js",
        response_status=200,
        content_type="application/javascript",
    )

    stats = graph.ingest_from_store()
    assert stats["traffic_rows_processed"] == 7
    assert stats["endpoints_total"] == 5  # health, orders/{int_id}, 2x graphql ops, app.bundle.js

    # Verify REST orders endpoint merged query params, response schema, statuses, and auth
    orders_ep = store.get_api_endpoint(
        mid,
        origin="https://api.example.test",
        method="GET",
        path_template="/api/v2/orders/{int_id}",
    )
    assert orders_ep is not None
    assert orders_ep["hit_count"] == 3
    assert orders_ep["auth_requirement"] == "authenticated"
    assert set(orders_ep["auth_schemes"]) == {"bearer", "cookie"}
    assert set(orders_ep["observed_accounts"]) == {"anonymous", "account_a", "account_b"}
    assert set(orders_ep["response_statuses"]) == {200, 401}
    assert orders_ep["path_params"]["int_id"] == {"type": "integer"}
    assert set(orders_ep["query_params"].keys()) == {"include_items", "limit", "cursor"}
    assert orders_ep["query_params"]["include_items"] == {"type": "boolean"}
    assert orders_ep["query_params"]["limit"] == {"type": "integer"}
    resp_props = orders_ep["response_schema"]["properties"]
    assert resp_props["total"] == {"type": "number"}
    assert "notes" in resp_props

    # Verify health endpoint classified as anonymous
    health_ep = store.get_api_endpoint(
        mid,
        origin="https://api.example.test",
        method="GET",
        path_template="/api/v2/health",
    )
    assert health_ep is not None
    assert health_ep["auth_requirement"] == "anonymous"

    # Verify GraphQL endpoints tracked separately with variables schemas
    gql_eps = graph.list_endpoints(is_graphql=True)
    assert len(gql_eps) == 2
    by_op = {ep["graphql_op_name"]: ep for ep in gql_eps}
    assert by_op["GetRoomDetails"]["graphql_op_type"] == "query"
    assert "roomId" in by_op["GetRoomDetails"]["graphql_variables_schema"]["properties"]
    assert by_op["UpdateRoomSettings"]["graphql_op_type"] == "mutation"
    assert set(by_op["UpdateRoomSettings"]["graphql_variables_schema"]["properties"].keys()) == {"roomId", "tier"}

    # Verify owner-tagged harvested identifiers
    by_acct = graph.get_object_ids_by_account()
    acct_a_pairs = {(r["identifier_name"], r["identifier_value"]) for r in by_acct["account_a"]}
    acct_b_pairs = {(r["identifier_name"], r["identifier_value"]) for r in by_acct["account_b"]}

    assert ("order_id", "48291") in acct_a_pairs
    assert ("user_id", uuid_a) in acct_a_pairs
    assert ("account_id", "acct_100001") in acct_a_pairs
    assert ("org_id", "77") in acct_a_pairs
    assert ("room_id", "rm_900123") in acct_a_pairs

    assert ("order_id", "99002") in acct_b_pairs
    assert ("user_id", uuid_b) in acct_b_pairs
    assert ("account_id", "acct_200002") in acct_b_pairs
    assert ("org_id", "88") in acct_b_pairs
    assert ("room_id", "rm_900999") in acct_b_pairs

    # Sensitive keys and [REDACTED] values must never be harvested
    all_ids = graph.list_identifiers()
    assert all(r["identifier_value"] != "[REDACTED]" for r in all_ids)
    assert all(r["identifier_name"] not in {"password", "access_token"} for r in all_ids)

    # Verify synthetic OpenAPI 3.0.3 export
    openapi_path = graph.export_openapi()
    assert openapi_path == store.mission_dir / "captured_openapi.json"
    assert openapi_path.is_file()

    spec = json.loads(openapi_path.read_text(encoding="utf-8"))
    assert spec["openapi"] == "3.0.3"
    assert spec["servers"][0]["url"] == "https://api.example.test"
    assert "/assets/app.bundle.js" not in spec["paths"]
    assert "/api/v2/health" in spec["paths"]
    assert "/api/v2/orders/{int_id}" in spec["paths"]
    assert "/graphql" in spec["paths"]

    # Path parameter completeness
    order_op = spec["paths"]["/api/v2/orders/{int_id}"]["get"]
    path_params = [p for p in order_op["parameters"] if p["in"] == "path"]
    assert len(path_params) == 1
    assert path_params[0]["name"] == "int_id"
    assert path_params[0]["required"] is True
    assert "security" in order_op
    assert "bearerAuth" in spec["components"]["securitySchemes"]
    assert "cookieAuth" in spec["components"]["securitySchemes"]

    # Anonymous endpoint has no security requirement
    health_op = spec["paths"]["/api/v2/health"]["get"]
    assert "security" not in health_op

    # Merged GraphQL operation in OpenAPI
    gql_op = spec["paths"]["/graphql"]["post"]
    gql_schema = gql_op["requestBody"]["content"]["application/json"]["schema"]
    assert set(gql_schema["properties"]["operationName"]["enum"]) == {
        "GetRoomDetails",
        "UpdateRoomSettings",
    }
    assert len(gql_op["x-graphql-operations"]) == 2

    # Verify SchemathesisAdapter builds a valid command consuming captured_openapi.json
    adapter = SchemathesisAdapter()
    cmd, _env = adapter.build_command(str(openapi_path), ["--url", "https://api.example.test"])
    assert str(openapi_path) in cmd
    assert "--url" in cmd


def test_truncated_json_fallback_and_static_js_route_registration(tmp_path: Path) -> None:
    store, graph = _make_mission(tmp_path, mission_id="m-trunc")
    # Truncated JSON response excerpt (simulating >4096 char body cut off mid-object)
    truncated = '{"order_id": 55123, "customer_uuid": "770e8400-e29b-41d4-a716-446655440222", "items": [{"name": "cut_off'
    store.add_captured_traffic(
        "m-trunc",
        account_label="account_a",
        method="GET",
        url="https://api.example.test/api/orders/55123",
        normalized_path="/api/orders/{int_id}",
        response_status=200,
        response_body_excerpt=truncated,
        content_type="application/json",
    )
    graph.ingest_from_store()
    ids = {(r["identifier_name"], r["identifier_value"]) for r in graph.list_identifiers(account_label="account_a")}
    assert ("order_id", "55123") in ids
    assert ("customer_uuid", "770e8400-e29b-41d4-a716-446655440222") in ids

    # TASK-12 readiness: merge statically discovered JS bundle route
    ep_id = graph.register_discovered_endpoint(
        origin="https://api.example.test",
        method="POST",
        path="/api/internal/upgrade-tier/42",
        source="js_bundle",
    )
    assert ep_id > 0
    js_eps = graph.list_endpoints(source="js_bundle")
    assert len(js_eps) == 1
    assert js_eps[0]["path_template"] == "/api/internal/upgrade-tier/{int_id}"

    # Rebuild idempotency
    res = graph.ingest_from_store(rebuild=True)
    assert res["traffic_rows_processed"] == 1
    assert res["endpoints_total"] == 1


def test_exported_openapi_accepted_by_installed_schemathesis(tmp_path: Path) -> None:
    """If local Schemathesis venv is installed, prove it parses our exported OpenAPI 3.0.3 stub."""
    schemathesis_py = Path("~/.tools/venvs/schemathesis/bin/python").expanduser()
    if not schemathesis_py.is_file():
        pytest.skip("Local schemathesis venv not installed")

    store, graph = _make_mission(tmp_path, mission_id="m-st")
    store.add_captured_traffic(
        "m-st",
        account_label="account_a",
        method="GET",
        url="https://api.example.test/api/v1/orgs/10/orders/48291?expand=true",
        normalized_path="/api/v1/orgs/{int_id}/orders/{int_id_2}",
        request_headers={"Authorization": "[REDACTED]"},
        response_status=200,
        response_body_excerpt=json.dumps({"id": 48291, "org_id": 10, "status": "paid"}),
        content_type="application/json",
    )
    store.add_captured_traffic(
        "m-st",
        account_label="account_a",
        method="POST",
        url="https://api.example.test/graphql",
        normalized_path="/graphql",
        request_headers={"Authorization": "[REDACTED]", "Content-Type": "application/json"},
        request_body=json.dumps(
            {
                "operationName": "ListOrders",
                "query": "query ListOrders($orgId: Int!) { orders(orgId: $orgId) { id } }",
                "variables": {"orgId": 10},
            }
        ),
        response_status=200,
        response_body_excerpt=json.dumps({"data": {"orders": [{"id": 48291}]}}),
        content_type="application/json",
        is_graphql=True,
        graphql_op_name="ListOrders",
    )
    graph.ingest_from_store()
    openapi_path = graph.export_openapi()

    probe_code = (
        "import schemathesis, sys; "
        "schema = schemathesis.openapi.from_path(sys.argv[1]); "
        "ops = list(schema.get_all_operations()); "
        "assert len(ops) == 2, f'Expected 2 operations, got {len(ops)}'; "
        "print('OK', len(ops))"
    )
    proc = subprocess.run(
        [str(schemathesis_py), "-c", probe_code, str(openapi_path)],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert proc.returncode == 0, f"Schemathesis failed to load captured_openapi.json: {proc.stderr}"
    assert "OK 2" in proc.stdout
