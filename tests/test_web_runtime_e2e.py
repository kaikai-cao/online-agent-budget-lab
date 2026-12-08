from __future__ import annotations

import json
import sys
import threading
import uuid
from http.client import HTTPConnection
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from test_web_runtime_execution import RuntimeExecutionServiceTests, _proof_bundle  # noqa: E402
from web.server import GatewayConfig, WebGateway, WebGatewayServer  # noqa: E402

TOKEN = "m11-e2e-" + uuid.uuid4().hex


class WebRuntimeEndToEndTests(RuntimeExecutionServiceTests):
    """HTTP -> Runtime -> Gate -> Coordinator -> Executor with a real runtime."""

    def setUp(self) -> None:
        super().setUp()
        self.web_db = self.root / "web.sqlite3"
        self.gateway = WebGateway(
            GatewayConfig(
                token=TOKEN,
                actor_id="actor-m11",
                db_path=self.web_db,
                app_dir=ROOT / "web" / "app",
                runtime_service=self.service,
            )
        )
        self.web_server = WebGatewayServer(("127.0.0.1", 0), self.gateway)
        self.web_thread = threading.Thread(target=self.web_server.serve_forever, daemon=True)
        self.web_thread.start()
        self.addCleanup(self._stop_web)
        self.web_host, self.web_port = self.web_server.server_address[:2]

    def _stop_web(self) -> None:
        self.web_server.shutdown()
        self.web_server.server_close()
        self.web_thread.join(timeout=5)

    def _insert(self, task: dict) -> None:
        with self.gateway.store.connection() as connection:
            self.gateway.store.insert_agent(connection, {
                "id": task["assigned_agent_id"],
                "name": task["assigned_agent_id"],
                "owner_id": str(uuid.uuid4()),
                "public_key_ref": "pk-" + task["assigned_agent_id"],
                "agent_commitment": None,
                "status": "ACTIVE",
                "created_at": "2026-01-01T00:00:00Z",
                "updated_at": "2026-01-01T00:00:00Z",
            })
            self.gateway.store.insert_task(connection, {
                "id": task["id"],
                "parent_task_id": None,
                "subtask_index": 0,
                "root_task_commitment": "a" * 64,
                "subtask_commitment": "b" * 64,
                "assignment_commitment": "c" * 64,
                "task_commitment": "d" * 64,
                "assigned_agent_id": task["assigned_agent_id"],
                "op": task["op"],
                "target": "invoice",
                "resource": task["resource"],
                "role": None,
                "requested_cost": task["requested_cost"],
                "arguments_digest": task["arguments_digest"],
                "status": "ASSIGNED",
                "created_at": "2026-01-01T00:00:00Z",
            })

    def _post(self, task_id: str, body: dict):
        connection = HTTPConnection(self.web_host, self.web_port, timeout=20)
        connection.request(
            "POST",
            f"/tasks/{task_id}/authorize",
            body=json.dumps(body).encode("utf-8"),
            headers={"Authorization": f"Bearer {TOKEN}", "Content-Type": "application/json"},
        )
        response = connection.getresponse()
        payload = json.loads(response.read().decode("utf-8"))
        status = response.status
        connection.close()
        return status, payload

    def test_http_authorize_runs_child_task_and_audits(self) -> None:
        arguments = {"invoice_id": "INV-100"}
        task = self._task("agent-child", arguments)
        self._insert(task)
        body = {
            "arguments": arguments,
            "proof_bundle": _proof_bundle(
                root_id=self.ROOT_ID, subject="agent-child", resource_id=self.RESOURCE_ID,
                cost=1, arguments=arguments, vk_set_id=self.VK_SET_ID,
            ),
        }
        status, payload = self._post(task["id"], body)
        self.assertEqual(status, 200, payload)
        self.assertEqual(payload["status"], "EXECUTED")
        self.assertEqual(payload["operation_id"], task["id"])
        self.assertEqual(payload["result"]["payload"]["result"]["decision"], "APPROVED")
        self.assertEqual(self._used(), 1)
        with self.gateway.store.connection() as connection:
            audit = self.gateway.store.list_audit(connection)
        self.assertEqual(audit[0]["result"], "EXECUTED")
        self.assertEqual(audit[0]["details"]["gate_decision"], "ALLOW")

    def test_http_root_mismatch_is_denied_without_budget(self) -> None:
        arguments = {"invoice_id": "INV-100"}
        task = self._task("agent-parent", arguments)
        self._insert(task)
        body = {
            "arguments": arguments,
            "proof_bundle": _proof_bundle(
                root_id=str(uuid.uuid4()), subject="agent-parent",
                resource_id=self.RESOURCE_ID, cost=1, arguments=arguments,
                vk_set_id=self.VK_SET_ID,
            ),
        }
        status, payload = self._post(task["id"], body)
        self.assertEqual(status, 403)
        self.assertEqual(payload["error"]["code"], "EXECUTION_DENIED")
        self.assertEqual(self._used(), 0)
        self.assertEqual(self.verifier.calls, 0)

    def test_http_retry_does_not_double_consume(self) -> None:
        arguments = {"invoice_id": "INV-100"}
        task = self._task("agent-parent", arguments)
        self._insert(task)
        body = {
            "arguments": arguments,
            "proof_bundle": _proof_bundle(
                root_id=self.ROOT_ID, subject="agent-parent", resource_id=self.RESOURCE_ID,
                cost=1, arguments=arguments, vk_set_id=self.VK_SET_ID,
            ),
        }
        first = self._post(task["id"], body)
        second = self._post(task["id"], body)
        self.assertEqual(first[0], 200)
        self.assertEqual(second[0], 200)
        self.assertEqual(first[1]["result"], second[1]["result"])
        self.assertEqual(self._used(), 1)
