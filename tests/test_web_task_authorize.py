from __future__ import annotations

import json
import sys
import tempfile
import threading
import unittest
import uuid
from http.client import HTTPConnection
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from web.server import GatewayConfig, WebGateway, WebGatewayServer  # noqa: E402

TOKEN = "m11-" + uuid.uuid4().hex


def _task(task_id: str, agent_id: str, digest: str) -> dict:
    return {
        "id": task_id,
        "parent_task_id": None,
        "subtask_index": 0,
        "root_task_commitment": "a" * 64,
        "subtask_commitment": "b" * 64,
        "assignment_commitment": "c" * 64,
        "task_commitment": "d" * 64,
        "assigned_agent_id": agent_id,
        "op": "invoice_review",
        "target": "invoice",
        "resource": "resource-m11",
        "role": None,
        "requested_cost": 1,
        "arguments_digest": digest,
        "status": "ASSIGNED",
        "created_at": "2026-01-01T00:00:00Z",
    }


def _agent(agent_id: str) -> dict:
    return {
        "id": agent_id,
        "name": agent_id,
        "owner_id": str(uuid.uuid4()),
        "public_key_ref": "pk-" + agent_id,
        "agent_commitment": None,
        "status": "ACTIVE",
        "created_at": "2026-01-01T00:00:00Z",
        "updated_at": "2026-01-01T00:00:00Z",
    }


class _StubService:
    """Compatibility stub for T3's staged RuntimeExecutionService interface.

    It still records the original ``execute`` call shape asserted by these
    legacy M11 contract tests, but drives the optional lifecycle hooks at their
    real boundaries so the Web authorization state machine reaches COMPLETED.
    """

    def __init__(self) -> None:
        self.calls: list[dict] = []

    def prepare_task(self, *, task):
        return {"task": dict(task), "operation_id": task["id"]}

    def bind_lease(self, prepared) -> None:
        return None

    def execute_prepared(self, prepared, *, arguments, proof_bundle, lifecycle=None,
                         preverified_budget_receipt=None):
        task = prepared["task"]
        if lifecycle is not None:
            lifecycle.on_gate_passed()
            lifecycle.before_budget_request()
            receipt = {"operation_id": task["id"], "receipt_digest": "aa" * 32}
            lifecycle.on_budget_applied(receipt)
            lifecycle.before_dispatch()
        outcome = self.execute(
            task=task, arguments=arguments, proof_bundle=proof_bundle,
        )
        if lifecycle is not None:
            lifecycle.after_dispatch(outcome)
        return outcome

    def execute_with_preverified_budget_receipt(self, prepared, *, arguments,
                                                proof_bundle, receipt, lifecycle=None):
        return self.execute_prepared(
            prepared, arguments=arguments, proof_bundle=proof_bundle,
            lifecycle=lifecycle, preverified_budget_receipt=receipt,
        )

    def lookup_budget_receipt(self, prepared):
        return {"operation_id": prepared["operation_id"], "receipt_digest": "aa" * 32}

    def execute(self, *, task, arguments, proof_bundle):
        self.calls.append({"task": dict(task), "arguments": dict(arguments)})
        return {
            "operation_id": task["id"],
            "agent_id": task["assigned_agent_id"],
            "root_id": "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
            "tool_name": task["op"],
            "result": {"decision": "APPROVED"},
        }


class WebTaskAuthorizeContractTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="m11-authorize-")
        self.addCleanup(self.tmp.cleanup)
        self.db_path = Path(self.tmp.name) / "gateway.sqlite3"
        self.service = _StubService()
        self.gateway = WebGateway(
            GatewayConfig(
                token=TOKEN,
                actor_id="actor-m11",
                db_path=self.db_path,
                app_dir=ROOT / "web" / "app",
                runtime_service=self.service,
            )
        )
        self.server = WebGatewayServer(("127.0.0.1", 0), self.gateway)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self._stop)
        self.host, self.port = self.server.server_address[:2]

    def _stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)

    def _post(self, path: str, body: dict):
        connection = HTTPConnection(self.host, self.port, timeout=10)
        connection.request(
            "POST",
            path,
            body=json.dumps(body).encode("utf-8"),
            headers={
                "Authorization": f"Bearer {TOKEN}",
                "Content-Type": "application/json",
            },
        )
        response = connection.getresponse()
        payload = json.loads(response.read().decode("utf-8"))
        status = response.status
        connection.close()
        return status, payload

    def _insert_task(self, task: dict) -> None:
        with self.gateway.store.connection() as connection:
            self.gateway.store.insert_agent(connection, _agent(task["assigned_agent_id"]))
            self.gateway.store.insert_task(connection, task)

    def test_authorize_requires_exact_body_fields(self) -> None:
        from online_budget.tool_binding import arguments_digest

        arguments = {"invoice_id": "INV-100"}
        digest_value = arguments_digest(arguments)[7:]
        task = _task(str(uuid.uuid4()), "agent-parent", digest_value)
        self._insert_task(task)
        status, payload = self._post(
            f"/tasks/{task['id']}/authorize",
            {"arguments": arguments, "proof_bundle": {}, "root_id": "forged"},
        )
        self.assertEqual(status, 400)
        self.assertEqual(payload["error"]["code"], "BAD_REQUEST")
        self.assertEqual(self.service.calls, [])

    def test_arguments_digest_mismatch_is_rejected_and_audited(self) -> None:
        task = _task(str(uuid.uuid4()), "agent-parent", "e" * 64)
        self._insert_task(task)
        status, payload = self._post(
            f"/tasks/{task['id']}/authorize",
            {"arguments": {"invoice_id": "INV-999"}, "proof_bundle": {}},
        )
        self.assertEqual(status, 400)
        self.assertEqual(self.service.calls, [])
        with self.gateway.store.connection() as connection:
            audit = self.gateway.store.list_audit(connection)
        self.assertEqual(audit[0]["result"], "DENIED")
        self.assertEqual(audit[0]["operation"], "AUTHORIZE_TASK")

    def test_successful_authorization_returns_status_and_audit(self) -> None:
        from online_budget.tool_binding import arguments_digest

        arguments = {"invoice_id": "INV-100"}
        task = _task(str(uuid.uuid4()), "agent-parent", arguments_digest(arguments)[7:])
        self._insert_task(task)
        status, payload = self._post(
            f"/tasks/{task['id']}/authorize",
            {"arguments": arguments, "proof_bundle": {"resource_edge_root_id": "x"}},
        )
        self.assertEqual(status, 200)
        self.assertEqual(payload["status"], "EXECUTED")
        self.assertEqual(payload["task_id"], task["id"])
        self.assertEqual(len(self.service.calls), 1)
        with self.gateway.store.connection() as connection:
            audit = self.gateway.store.list_audit(connection)
        self.assertEqual(audit[0]["result"], "EXECUTED")
        self.assertNotIn("proof_bundle", json.dumps(audit[0]))

    def test_missing_task_is_404(self) -> None:
        status, payload = self._post(
            f"/tasks/{uuid.uuid4()}/authorize",
            {"arguments": {"invoice_id": "INV-100"}, "proof_bundle": {}},
        )
        self.assertEqual(status, 404)

    def test_unconfigured_runtime_fails_closed(self) -> None:
        gateway = WebGateway(
            GatewayConfig(
                token=TOKEN,
                actor_id="actor-m11",
                db_path=Path(self.tmp.name) / "gateway-2.sqlite3",
                app_dir=ROOT / "web" / "app",
            )
        )
        server = WebGatewayServer(("127.0.0.1", 0), gateway)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            connection = HTTPConnection(*server.server_address[:2], timeout=10)
            connection.request(
                "POST",
                f"/tasks/{uuid.uuid4()}/authorize",
                body=b"{}",
                headers={"Authorization": f"Bearer {TOKEN}", "Content-Type": "application/json"},
            )
            response = connection.getresponse()
            payload = json.loads(response.read().decode("utf-8"))
            connection.close()
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)
        self.assertEqual(response.status, 501)
        self.assertEqual(payload["error"]["code"], "NOT_IMPLEMENTED")


if __name__ == "__main__":
    unittest.main()
