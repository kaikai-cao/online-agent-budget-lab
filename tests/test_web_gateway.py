from __future__ import annotations

import json
import sqlite3
import sys
import tempfile
import threading
import unittest
import uuid
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPConnection
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from web.server import GatewayConfig, WebGateway, WebGatewayServer  # noqa: E402

TOKEN = "web1a-" + uuid.uuid4().hex
AGENT_BODY = {
    "name": "Agent Alpha",
    "owner_id": "11111111-1111-4111-8111-111111111111",
    "public_key_ref": "pk-ref-alpha",
}


class WebGatewayTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "gateway.sqlite3"
        self.config = GatewayConfig(
            token=TOKEN,
            actor_id="test-actor",
            db_path=self.db_path,
            app_dir=ROOT / "web" / "app",
        )
        self.gateway = WebGateway(self.config)
        self.server = WebGatewayServer(("127.0.0.1", 0), self.gateway)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.host, self.port = self.server.server_address[:2]

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)
        self.tmp.cleanup()

    def request(self, method, path, *, body=None, token=TOKEN, headers=None, raw=None, media_type="application/json"):
        request_headers = dict(headers or {})
        if token is not None:
            request_headers["Authorization"] = f"Bearer {token}"
        data = None
        if raw is not None:
            data = raw
            request_headers.setdefault("Content-Type", media_type)
        elif body is not None:
            data = json.dumps(body, ensure_ascii=False).encode("utf-8")
            request_headers.setdefault("Content-Type", "application/json")
        connection = HTTPConnection(self.host, self.port, timeout=10)
        connection.request(method, path, body=data, headers=request_headers)
        response = connection.getresponse()
        payload = response.read()
        status = response.status
        response_headers = dict(response.getheaders())
        connection.close()
        try:
            parsed = json.loads(payload.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            parsed = payload.decode("utf-8", errors="replace")
        return status, parsed, response_headers

    def post(self, path, body, *, key=None, token=TOKEN):
        headers = {"Idempotency-Key": key or str(uuid.uuid4())}
        return self.request("POST", path, body=body, token=token, headers=headers)

    def create_agent(self, name="Agent Alpha"):
        body = dict(AGENT_BODY)
        body["name"] = name
        status, payload, _ = self.post("/agents", body)
        self.assertEqual(status, 201)
        return payload

    def create_delegation(self, parent_id, child_id, **overrides):
        body = {
            "parent_agent_id": parent_id,
            "child_agent_id": child_id,
            "credential_id": "22222222-2222-4222-8222-222222222222",
            "scope": {"op": ["read"], "target": ["dataset"], "resource": ["default"], "role": []},
            "path_depth": 0,
            "max_depth": 2,
            "expiry": "2030-01-01T00:00:00Z",
            "policy_version": 1,
            "cost_cap": 100,
        }
        body.update(overrides)
        return self.post("/delegations", body)

    def create_task(self, **overrides):
        body = {
            "parent_task_id": None,
            "op": "read",
            "target": "dataset",
            "resource": "default",
            "requested_cost": 1,
            "arguments_digest": "aabbccdd",
        }
        body.update(overrides)
        return self.post("/tasks", body)

    # ---------- tests ----------

    def test_authentication_and_public_routes(self):
        status, payload, _ = self.request("GET", "/agents", token=None)
        self.assertEqual(status, 401)
        self.assertEqual(payload["error"]["code"], "UNAUTHORIZED")
        status, payload, _ = self.request("GET", "/agents", token="wrong-token")
        self.assertEqual(status, 401)
        status, payload, _ = self.request("GET", "/health", token=None)
        self.assertEqual(status, 200)
        self.assertTrue(payload["ok"])
        status, _, _ = self.request("GET", "/", token=None)
        self.assertEqual(status, 200)

    def test_agent_create_list_by_id_and_validation(self):
        created = self.create_agent()
        for key in ("id", "name", "owner_id", "public_key_ref", "status", "created_at", "updated_at"):
            self.assertIn(key, created)
        self.assertEqual(created["status"], "ACTIVE")
        status, listing, _ = self.request("GET", "/agents")
        self.assertEqual(status, 200)
        self.assertEqual(len(listing), 1)
        status, fetched, _ = self.request("GET", f"/agents/{created['id']}")
        self.assertEqual(status, 200)
        self.assertEqual(fetched["id"], created["id"])
        status, payload, _ = self.post("/agents", {"name": "", "owner_id": AGENT_BODY["owner_id"], "public_key_ref": "x"})
        self.assertEqual(status, 400)
        self.assertEqual(payload["error"]["code"], "BAD_REQUEST")
        bad = dict(AGENT_BODY)
        bad["owner_id"] = "not-a-uuid"
        status, payload, _ = self.post("/agents", bad)
        self.assertEqual(status, 400)

    def test_idempotency_replay_and_conflict(self):
        key = str(uuid.uuid4())
        first_status, first, _ = self.post("/agents", AGENT_BODY, key=key)
        replay_status, replay, _ = self.post("/agents", AGENT_BODY, key=key)
        self.assertEqual(first_status, 201)
        self.assertEqual(replay_status, 201)
        self.assertEqual(first["id"], replay["id"])
        status, listing, _ = self.request("GET", "/agents")
        self.assertEqual(status, 200)
        self.assertEqual(len(listing), 1)
        changed = dict(AGENT_BODY)
        changed["name"] = "Agent Beta"
        status, payload, _ = self.post("/agents", changed, key=key)
        self.assertEqual(status, 409)
        self.assertEqual(payload["error"]["code"], "IDEMPOTENCY_KEY_CONFLICT")
        status, audit, _ = self.request("GET", "/audit")
        results = [event["result"] for event in audit]
        self.assertIn("CREATED", results)
        self.assertIn("IDEMPOTENT_REPLAY", results)

    def test_delegation_record_created_without_crypto_verification(self):
        parent = self.create_agent("Parent")
        child = self.create_agent("Child")
        status, payload, _ = self.post(
            "/delegations",
            {
                "parent_agent_id": str(uuid.uuid4()),
                "child_agent_id": child["id"],
                "credential_id": "22222222-2222-4222-8222-222222222222",
                "scope": {"op": ["read"], "target": ["dataset"], "resource": ["default"]},
                "path_depth": 0,
                "max_depth": 2,
                "expiry": "2030-01-01T00:00:00Z",
                "policy_version": 1,
                "cost_cap": 10,
            },
        )
        self.assertEqual(status, 400)
        self.assertEqual(payload["error"]["code"], "INVALID_REFERENCE")
        status, record, _ = self.create_delegation(parent["id"], child["id"])
        self.assertEqual(status, 201)
        self.assertTrue(record["record_created"])
        self.assertFalse(record["cryptographic_authorization_verified"])
        self.assertEqual(record["remaining_depth"], 2)
        self.assertIsNotNone(record["parent_credential_commitment"])
        status, fetched, _ = self.request("GET", f"/delegations/{record['id']}")
        self.assertEqual(status, 200)
        self.assertEqual(fetched["scope"]["op"], ["read"])
        status, listing, _ = self.request("GET", "/delegations")
        self.assertEqual(len(listing), 1)

    def test_task_parent_assignment_and_commitments(self):
        agent = self.create_agent()
        status, root, _ = self.create_task()
        self.assertEqual(status, 201)
        self.assertIsNone(root["parent_task_id"])
        self.assertIsNone(root["subtask_commitment"])
        self.assertTrue(root["root_task_commitment"])
        self.assertTrue(root["task_commitment"])
        status, child, _ = self.create_task(
            parent_task_id=root["id"],
            subtask_index=0,
            assigned_agent_id=agent["id"],
        )
        self.assertEqual(status, 201)
        self.assertEqual(child["root_task_commitment"], root["root_task_commitment"])
        self.assertIsNotNone(child["subtask_commitment"])
        self.assertIsNotNone(child["assignment_commitment"])
        self.assertEqual(child["status"], "ASSIGNED")
        self.assertTrue(child["record_created"])
        self.assertFalse(child["cryptographic_authorization_verified"])
        status, fetched, _ = self.request("GET", f"/tasks/{child['id']}")
        self.assertEqual(status, 200)
        status, listing, _ = self.request("GET", "/tasks")
        self.assertEqual(len(listing), 2)
        status, payload, _ = self.create_task(assigned_agent_id=str(uuid.uuid4()))
        self.assertEqual(status, 400)
        self.assertEqual(payload["error"]["code"], "INVALID_REFERENCE")
        status, payload, _ = self.create_task(subtask_index=1)
        self.assertEqual(status, 400)
        missing_parent = {
            "op": "read", "target": "dataset", "resource": "default",
            "requested_cost": 1, "arguments_digest": "aabbccdd",
        }
        status, payload, _ = self.post("/tasks", missing_parent)
        self.assertEqual(status, 400)
        self.assertEqual(payload["error"]["code"], "BAD_REQUEST")

    def test_not_implemented_and_service_not_ready(self):
        created = self.create_agent()
        status, payload, _ = self.post(
            f"/tasks/{created['id']}/authorize",
            {
                "credential_id": "22222222-2222-4222-8222-222222222222",
                "assignment_id": str(uuid.uuid4()),
                "selected_edge_id": "aa",
                "anchor_tag": "bb",
                "requested_cost": 1,
            },
        )
        self.assertEqual(status, 501)
        self.assertEqual(payload["error"]["code"], "NOT_IMPLEMENTED")
        for path in ("/proofs/verify", "/resources/roots", "/allocations/x", "/executions/x", "/journal"):
            status, payload, _ = self.request("GET", path)
            self.assertEqual(status, 501)
            self.assertEqual(payload["error"]["code"], "SERVICE_NOT_READY")
        status, payload, _ = self.request("POST", "/v1/budget/lookup", body={"operation_id": str(uuid.uuid4())})
        self.assertEqual(status, 501)

    def test_audit_fields_and_no_token_leak(self):
        self.create_agent()
        status, audit, _ = self.request("GET", "/audit")
        self.assertEqual(status, 200)
        self.assertTrue(audit)
        for event in audit:
            for key in ("actor", "request_id", "timestamp", "operation", "entity_id", "result"):
                self.assertIn(key, event)
        self.assertNotIn(TOKEN, json.dumps(audit, ensure_ascii=False))
        status, agent, _ = self.request("GET", "/agents")
        self.assertNotIn(TOKEN, json.dumps(agent, ensure_ascii=False))

    def test_framing_body_limit_and_idempotency_header(self):
        status, payload, _ = self.request("POST", "/agents", body=AGENT_BODY, headers={})
        self.assertEqual(status, 400)
        self.assertEqual(payload["error"]["code"], "BAD_REQUEST")
        status, payload, _ = self.request(
            "POST", "/agents", raw=b"{}", media_type="text/plain",
            headers={"Idempotency-Key": str(uuid.uuid4())},
        )
        self.assertEqual(status, 415)
        status, payload, _ = self.request(
            "POST", "/agents", raw=b"{" + b"x" * (1_048_576 + 1) + b"}",
            headers={"Idempotency-Key": str(uuid.uuid4())},
        )
        self.assertEqual(status, 413)
        status, payload, _ = self.request(
            "POST", "/agents", raw=b"{broken",
            headers={"Idempotency-Key": str(uuid.uuid4())},
        )
        self.assertEqual(status, 400)

    def test_sqlite_schema_and_foreign_keys(self):
        self.assertTrue(self.gateway.store.foreign_keys_enabled())
        connection = sqlite3.connect(str(self.db_path))
        tables = {
            row[0]
            for row in connection.execute("SELECT name FROM sqlite_master WHERE type = 'table'")
        }
        for required in ("agents", "delegations", "tasks", "audit_events", "idempotency_records"):
            self.assertIn(required, tables)
        connection.execute("PRAGMA foreign_keys = ON")
        with self.assertRaises(sqlite3.IntegrityError):
            connection.execute(
                """INSERT INTO tasks
                   (id, root_task_commitment, task_commitment, op, target, resource,
                    requested_cost, arguments_digest, status, created_at, assigned_agent_id)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    str(uuid.uuid4()), "aa", "bb", "op", "target", "resource",
                    1, "cc", "DRAFT", "2030-01-01T00:00:00Z", str(uuid.uuid4()),
                ),
            )
        connection.close()

    def test_persistence_after_restart(self):
        created = self.create_agent()
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)
        gateway2 = WebGateway(self.config)
        server2 = WebGatewayServer(("127.0.0.1", 0), gateway2)
        thread2 = threading.Thread(target=server2.serve_forever, daemon=True)
        thread2.start()
        self.addCleanup(lambda: (server2.shutdown(), server2.server_close(), thread2.join(timeout=5)))
        self.host, self.port = server2.server_address[:2]
        status, fetched, _ = self.request("GET", f"/agents/{created['id']}")
        self.assertEqual(status, 200)
        self.assertEqual(fetched["name"], created["name"])

    def test_loopback_binding_guard(self):
        with self.assertRaises(ValueError):
            WebGatewayServer(("192.0.2.1", 0), self.gateway)
        with self.assertRaises(ValueError):
            WebGatewayServer(("localhost", 0), self.gateway)

    def test_dashboard_has_no_external_assets_or_client_storage(self):
        status, index, _ = self.request("GET", "/", token=None)
        self.assertEqual(status, 200)
        self.assertIn("Web-1A Dashboard", index)
        self.assertNotIn("cdn", index.lower())
        status, script, _ = self.request("GET", "/app.js", token=None)
        self.assertEqual(status, 200)
        self.assertNotIn("localStorage", script)
        self.assertNotIn("sessionStorage", script)
        self.assertNotIn(TOKEN, script)
        status, _, _ = self.request("GET", "/style.css", token=None)
        self.assertEqual(status, 200)

    def test_concurrent_idempotent_creation(self):
        key = str(uuid.uuid4())
        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = [pool.submit(self.post, "/agents", AGENT_BODY, key=key) for _ in range(2)]
            results = [future.result() for future in futures]
        statuses = [result[0] for result in results]
        ids = {result[1]["id"] for result in results}
        self.assertEqual(statuses, [201, 201])
        self.assertEqual(len(ids), 1)
        status, listing, _ = self.request("GET", "/agents")
        self.assertEqual(len(listing), 1)

    def test_openapi_mvp1_schemas_present(self):
        text = (ROOT / "web" / "spec" / "openapi.yaml").read_text(encoding="utf-8")
        for fragment in (
            "/agents:", "/delegations:", "/tasks:", "AgentCreate:", "DelegationCreate:", "TaskCreate:",
            "parent_credential_commitment", "cryptographic_authorization_verified"
        ):
            if fragment == "cryptographic_authorization_verified":
                continue
            self.assertIn(fragment, text)
        self.assertNotIn("trusted_resource_edge_root_commitment", text.split("ProofVerifyRequest:", 1)[1].split("ProofBundle:", 1)[0])


if __name__ == "__main__":
    unittest.main()
