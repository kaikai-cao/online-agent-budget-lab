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
            actor_id="actor-a",
            db_path=self.db_path,
            app_dir=ROOT / "web" / "app",
        )
        self.gateway = WebGateway(self.config)
        self.server = WebGatewayServer(("127.0.0.1", 0), self.gateway)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.host, self.port = self.server.server_address[:2]
        self.extra_servers: list[tuple[WebGatewayServer, threading.Thread]] = []

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)
        for server, thread in self.extra_servers:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)
        self.tmp.cleanup()

    def start_server(self, actor_id, *, db_path=None):
        config = GatewayConfig(
            token=TOKEN,
            actor_id=actor_id,
            db_path=db_path or self.db_path,
            app_dir=ROOT / "web" / "app",
        )
        gateway = WebGateway(config)
        server = WebGatewayServer(("127.0.0.1", 0), gateway)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.extra_servers.append((server, thread))
        return server.server_address[:2]

    def request(
        self,
        method,
        path,
        *,
        body=None,
        token=TOKEN,
        headers=None,
        raw=None,
        media_type="application/json",
        host=None,
        port=None,
    ):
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
        connection = HTTPConnection(host or self.host, port or self.port, timeout=10)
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

    def post(self, path, body, *, key=None, token=TOKEN, host=None, port=None):
        headers = {"Idempotency-Key": key or str(uuid.uuid4())}
        return self.request(
            "POST", path, body=body, token=token, headers=headers, host=host, port=port
        )

    def idempotency_rows(self, operation, key, *, db_path=None):
        connection = sqlite3.connect(str(db_path or self.db_path))
        connection.row_factory = sqlite3.Row
        try:
            rows = connection.execute(
                """SELECT actor, operation, idempotency_key, entity_id,
                          request_fingerprint, response_json
                   FROM idempotency_records
                   WHERE operation = ? AND idempotency_key = ?
                   ORDER BY actor""",
                (operation, key),
            ).fetchall()
            return [dict(row) for row in rows]
        finally:
            connection.close()

    def idempotency_primary_key(self, *, db_path=None):
        connection = sqlite3.connect(str(db_path or self.db_path))
        try:
            return [
                row[1]
                for row in connection.execute("PRAGMA table_info(idempotency_records)").fetchall()
                if row[5]
            ]
        finally:
            connection.close()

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
        self.assertEqual(fetched, record)
        status, listing, _ = self.request("GET", "/delegations")
        self.assertEqual(len(listing), 1)
        self.assertEqual(listing[0], record)
        for payload in (record, fetched, listing[0]):
            self.assertIs(payload["record_created"], True)
            self.assertIs(payload["cryptographic_authorization_verified"], False)
        connection = sqlite3.connect(str(self.db_path))
        try:
            columns = {row[1] for row in connection.execute("PRAGMA table_info(delegations)")}
        finally:
            connection.close()
        self.assertNotIn("record_created", columns)
        self.assertNotIn("cryptographic_authorization_verified", columns)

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
        self.assertEqual(
            self.idempotency_primary_key(), ["actor", "operation", "idempotency_key"]
        )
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

    def test_cross_actor_idempotency_isolation(self):
        key = "shared-key"
        status_a, created_a, _ = self.post("/agents", AGENT_BODY, key=key)
        self.assertEqual(status_a, 201)
        host_b, port_b = self.start_server("actor-b")
        status_b, created_b, _ = self.post(
            "/agents", AGENT_BODY, key=key, host=host_b, port=port_b
        )
        self.assertEqual(status_b, 201)
        self.assertNotEqual(created_a["id"], created_b["id"])

        status, listing, _ = self.request("GET", "/agents")
        self.assertEqual(status, 200)
        self.assertEqual(len(listing), 2)
        rows = self.idempotency_rows("CREATE_AGENT", key)
        self.assertEqual([row["actor"] for row in rows], ["actor-a", "actor-b"])
        self.assertEqual(
            {row["entity_id"] for row in rows}, {created_a["id"], created_b["id"]}
        )
        _, audit, _ = self.request("GET", "/audit")
        actors = {event["actor"] for event in audit}
        self.assertIn("actor-a", actors)
        self.assertIn("actor-b", actors)

    def test_same_actor_replay_uses_original_result(self):
        key = "same-actor-replay-key"
        status, first, _ = self.post("/agents", AGENT_BODY, key=key)
        self.assertEqual(status, 201)
        status, replay, _ = self.post("/agents", AGENT_BODY, key=key)
        self.assertEqual(status, 201)
        self.assertEqual(first, replay)

        status, listing, _ = self.request("GET", "/agents")
        self.assertEqual(status, 200)
        self.assertEqual(len(listing), 1)
        _, audit, _ = self.request("GET", "/audit")
        created = [
            event for event in audit
            if event["operation"] == "CREATE_AGENT" and event["result"] == "CREATED"
        ]
        replayed = [
            event for event in audit
            if event["operation"] == "CREATE_AGENT" and event["result"] == "IDEMPOTENT_REPLAY"
        ]
        self.assertEqual(len(created), 1)
        self.assertEqual(len(replayed), 1)

    def test_same_actor_payload_conflict(self):
        key = "same-actor-conflict-key"
        status, first, _ = self.post("/agents", AGENT_BODY, key=key)
        self.assertEqual(status, 201)
        changed = dict(AGENT_BODY)
        changed["name"] = "Agent Beta"
        status, payload, _ = self.post("/agents", changed, key=key)
        self.assertEqual(status, 409)
        self.assertEqual(payload["error"]["code"], "IDEMPOTENCY_KEY_CONFLICT")

        status, listing, _ = self.request("GET", "/agents")
        self.assertEqual(status, 200)
        self.assertEqual(len(listing), 1)
        rows = self.idempotency_rows("CREATE_AGENT", key)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["entity_id"], first["id"])

    def test_cross_actor_does_not_overwrite_original_actor(self):
        key = "shared-key"
        status, first, _ = self.post("/agents", AGENT_BODY, key=key)
        self.assertEqual(status, 201)
        host_b, port_b = self.start_server("actor-b")
        status, created_b, _ = self.post(
            "/agents", AGENT_BODY, key=key, host=host_b, port=port_b
        )
        self.assertEqual(status, 201)
        self.assertNotEqual(created_b["id"], first["id"])

        status, replay_a, _ = self.post("/agents", AGENT_BODY, key=key)
        self.assertEqual(status, 201)
        self.assertEqual(replay_a["id"], first["id"])

        rows = self.idempotency_rows("CREATE_AGENT", key)
        row_a = next(row for row in rows if row["actor"] == "actor-a")
        row_b = next(row for row in rows if row["actor"] == "actor-b")
        self.assertEqual(row_a["entity_id"], first["id"])
        self.assertEqual(row_b["entity_id"], created_b["id"])
        status, listing, _ = self.request("GET", "/agents")
        self.assertEqual(status, 200)
        self.assertEqual(len(listing), 2)

    def test_actor_cannot_be_supplied_by_request(self):
        body = dict(AGENT_BODY)
        body["actor"] = "attacker-controlled-actor"
        status, _, _ = self.post("/agents", body, key="actor-injection-key")
        self.assertEqual(status, 201)
        rows = self.idempotency_rows("CREATE_AGENT", "actor-injection-key")
        self.assertEqual([row["actor"] for row in rows], ["actor-a"])
        _, audit, _ = self.request("GET", "/audit")
        self.assertEqual({event["actor"] for event in audit}, {"actor-a"})
        status, script, _ = self.request("GET", "/app.js", token=None)
        self.assertEqual(status, 200)
        self.assertNotIn("actor:", script.lower())

    def test_legacy_database_migration(self):
        legacy_path = Path(self.tmp.name) / "legacy.sqlite3"
        legacy_schema = """
        CREATE TABLE agents (
            id TEXT PRIMARY KEY, name TEXT NOT NULL, owner_id TEXT NOT NULL,
            public_key_ref TEXT NOT NULL, agent_commitment TEXT, status TEXT NOT NULL,
            created_at TEXT NOT NULL, updated_at TEXT NOT NULL
        );
        CREATE TABLE delegations (
            id TEXT PRIMARY KEY, parent_agent_id TEXT NOT NULL REFERENCES agents(id),
            child_agent_id TEXT NOT NULL REFERENCES agents(id), credential_id TEXT NOT NULL,
            parent_credential_commitment TEXT NOT NULL, path_depth INTEGER NOT NULL,
            remaining_depth INTEGER NOT NULL, max_depth INTEGER NOT NULL, expiry TEXT NOT NULL,
            policy_version INTEGER NOT NULL, cost_cap INTEGER NOT NULL, scope_json TEXT NOT NULL,
            status TEXT NOT NULL, created_at TEXT NOT NULL
        );
        CREATE TABLE tasks (
            id TEXT PRIMARY KEY, parent_task_id TEXT REFERENCES tasks(id), subtask_index INTEGER,
            root_task_commitment TEXT NOT NULL, subtask_commitment TEXT,
            assignment_commitment TEXT, task_commitment TEXT NOT NULL,
            assigned_agent_id TEXT REFERENCES agents(id), op TEXT NOT NULL, target TEXT NOT NULL,
            resource TEXT NOT NULL, role TEXT, requested_cost INTEGER NOT NULL,
            arguments_digest TEXT NOT NULL, status TEXT NOT NULL, created_at TEXT NOT NULL
        );
        CREATE TABLE audit_events (
            id TEXT PRIMARY KEY, actor TEXT NOT NULL, request_id TEXT NOT NULL,
            timestamp TEXT NOT NULL, operation TEXT NOT NULL, entity_id TEXT NOT NULL,
            result TEXT NOT NULL, details_json TEXT NOT NULL
        );
        CREATE TABLE idempotency_records (
            operation TEXT NOT NULL, idempotency_key TEXT NOT NULL, entity_id TEXT NOT NULL,
            request_fingerprint TEXT NOT NULL, response_json TEXT NOT NULL,
            created_at TEXT NOT NULL, PRIMARY KEY (operation, idempotency_key)
        );
        """
        agent_id = str(uuid.uuid4())
        delegation_id = str(uuid.uuid4())
        task_id = str(uuid.uuid4())
        legacy_key = "legacy-key"
        legacy_response = json.dumps(
            {"id": agent_id, "legacy": True}, sort_keys=True, separators=(",", ":")
        )
        connection = sqlite3.connect(str(legacy_path))
        try:
            connection.executescript(legacy_schema)
            connection.execute(
                """INSERT INTO agents
                   (id, name, owner_id, public_key_ref, agent_commitment, status, created_at, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (agent_id, "Legacy Agent", AGENT_BODY["owner_id"], "legacy-pk", None, "ACTIVE",
                 "2030-01-01T00:00:00Z", "2030-01-01T00:00:00Z"),
            )
            connection.execute(
                """INSERT INTO delegations
                   (id, parent_agent_id, child_agent_id, credential_id,
                    parent_credential_commitment, path_depth, remaining_depth, max_depth,
                    expiry, policy_version, cost_cap, scope_json, status, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (delegation_id, agent_id, agent_id, "22222222-2222-4222-8222-222222222222",
                 "legacy-parent-commitment", 0, 2, 2, "2030-01-01T00:00:00Z", 1, 100,
                 json.dumps({"op": ["read"], "target": ["dataset"], "resource": ["default"],
                             "role": []}, sort_keys=True, separators=(",", ":")),
                 "DRAFT", "2030-01-01T00:00:00Z"),
            )
            connection.execute(
                """INSERT INTO tasks
                   (id, parent_task_id, subtask_index, root_task_commitment, subtask_commitment,
                    assignment_commitment, task_commitment, assigned_agent_id, op, target,
                    resource, role, requested_cost, arguments_digest, status, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (task_id, None, None, "legacy-root", None, None, "legacy-task", agent_id,
                 "read", "dataset", "default", None, 1, "aabbccdd", "DRAFT",
                 "2030-01-01T00:00:00Z"),
            )
            connection.execute(
                """INSERT INTO audit_events
                   (id, actor, request_id, timestamp, operation, entity_id, result, details_json)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (str(uuid.uuid4()), "legacy-actor", str(uuid.uuid4()),
                 "2030-01-01T00:00:00Z", "CREATE_AGENT", agent_id, "CREATED", "{}"),
            )
            connection.execute(
                """INSERT INTO idempotency_records
                   (operation, idempotency_key, entity_id, request_fingerprint,
                    response_json, created_at)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                ("CREATE_AGENT", legacy_key, agent_id, "legacy-fingerprint",
                 legacy_response, "2030-01-01T00:00:00Z"),
            )
            connection.commit()
        finally:
            connection.close()

        legacy_config = GatewayConfig(
            token=TOKEN, actor_id="actor-a", db_path=legacy_path, app_dir=ROOT / "web" / "app"
        )
        WebGateway(legacy_config)
        connection = sqlite3.connect(str(legacy_path))
        connection.row_factory = sqlite3.Row
        try:
            tables = {
                row[0]
                for row in connection.execute("SELECT name FROM sqlite_master WHERE type = 'table'")
            }
            self.assertIn("idempotency_records_legacy", tables)
            columns = connection.execute("PRAGMA table_info(idempotency_records)").fetchall()
            actor_column = next(row for row in columns if row[1] == "actor")
            self.assertEqual(int(actor_column[3]), 1)
            self.assertEqual(
                [row[1] for row in columns if row[5]],
                ["actor", "operation", "idempotency_key"],
            )
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM agents").fetchone()[0], 1)
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM delegations").fetchone()[0], 1)
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM tasks").fetchone()[0], 1)
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0], 1)
            preserved = connection.execute(
                "SELECT response_json FROM idempotency_records_legacy WHERE idempotency_key = ?",
                (legacy_key,),
            ).fetchone()
            self.assertEqual(preserved["response_json"], legacy_response)
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM idempotency_records").fetchone()[0], 0)
            marker = connection.execute(
                "SELECT schema_value FROM web_gateway_schema WHERE schema_key = 'idempotency_scope'"
            ).fetchone()
            self.assertEqual(marker["schema_value"], "actor+operation+idempotency_key/v2")
        finally:
            connection.close()

        WebGateway(legacy_config)
        connection = sqlite3.connect(str(legacy_path))
        try:
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM agents").fetchone()[0], 1)
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0], 1)
            self.assertEqual(
                connection.execute("SELECT COUNT(*) FROM idempotency_records_legacy").fetchone()[0], 1
            )
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM idempotency_records").fetchone()[0], 0)
        finally:
            connection.close()

        legacy_host, legacy_port = self.start_server("actor-a", db_path=legacy_path)
        status, created, _ = self.request(
            "POST", "/agents", body=AGENT_BODY,
            headers={"Idempotency-Key": legacy_key}, host=legacy_host, port=legacy_port,
        )
        self.assertEqual(status, 201)
        self.assertNotEqual(created["id"], agent_id)
        rows = self.idempotency_rows("CREATE_AGENT", legacy_key, db_path=legacy_path)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["actor"], "actor-a")
        self.assertEqual(rows[0]["entity_id"], created["id"])

    def test_actor_column_with_legacy_primary_key_is_migrated(self):
        partial_path = Path(self.tmp.name) / "partial.sqlite3"
        connection = sqlite3.connect(str(partial_path))
        try:
            connection.execute(
                """CREATE TABLE idempotency_records (
                   actor TEXT NOT NULL, operation TEXT NOT NULL, idempotency_key TEXT NOT NULL,
                   entity_id TEXT NOT NULL, request_fingerprint TEXT NOT NULL,
                   response_json TEXT NOT NULL, created_at TEXT NOT NULL,
                   PRIMARY KEY (operation, idempotency_key)
                )"""
            )
            connection.execute(
                """INSERT INTO idempotency_records
                   (actor, operation, idempotency_key, entity_id, request_fingerprint,
                    response_json, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
                ("unattributed", "CREATE_AGENT", "legacy-only-key", str(uuid.uuid4()),
                 "legacy-fingerprint", "{}", "2030-01-01T00:00:00Z"),
            )
            connection.commit()
        finally:
            connection.close()

        config = GatewayConfig(
            token=TOKEN, actor_id="actor-a", db_path=partial_path, app_dir=ROOT / "web" / "app"
        )
        WebGateway(config)
        self.assertEqual(
            self.idempotency_primary_key(db_path=partial_path),
            ["actor", "operation", "idempotency_key"],
        )
        connection = sqlite3.connect(str(partial_path))
        try:
            self.assertEqual(
                connection.execute("SELECT actor FROM idempotency_records_legacy").fetchone()[0],
                "unattributed",
            )
            self.assertEqual(
                connection.execute("SELECT COUNT(*) FROM idempotency_records").fetchone()[0], 0
            )
        finally:
            connection.close()

    def test_concurrent_cross_actor_idempotent_creation(self):
        key = "concurrent-shared-key"
        host_a, port_a = self.start_server("actor-concurrent-a")
        host_b, port_b = self.start_server("actor-concurrent-b")
        targets = [
            ("actor-concurrent-a", host_a, port_a),
            ("actor-concurrent-b", host_b, port_b),
            ("actor-concurrent-a", host_a, port_a),
            ("actor-concurrent-b", host_b, port_b),
        ]

        def create(actor, host, port):
            status, payload, _ = self.post(
                "/agents", AGENT_BODY, key=key, host=host, port=port
            )
            return actor, status, payload

        with ThreadPoolExecutor(max_workers=4) as pool:
            futures = [pool.submit(create, *target) for target in targets]
            results = [future.result() for future in futures]
        self.assertTrue(all(status == 201 for _, status, _ in results))
        ids_a = {
            payload["id"] for actor, status, payload in results
            if actor == "actor-concurrent-a" and status == 201
        }
        ids_b = {
            payload["id"] for actor, status, payload in results
            if actor == "actor-concurrent-b" and status == 201
        }
        self.assertEqual(len(ids_a), 1)
        self.assertEqual(len(ids_b), 1)
        self.assertNotEqual(ids_a, ids_b)
        rows = self.idempotency_rows("CREATE_AGENT", key)
        self.assertEqual(
            [row["actor"] for row in rows], ["actor-concurrent-a", "actor-concurrent-b"]
        )
        self.assertEqual(
            {row["entity_id"] for row in rows}, ids_a | ids_b
        )
        status, listing, _ = self.request("GET", "/agents")
        self.assertEqual(status, 200)
        self.assertEqual(len(listing), 2)


if __name__ == "__main__":
    unittest.main()
