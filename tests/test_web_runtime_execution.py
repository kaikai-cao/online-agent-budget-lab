from __future__ import annotations

import hashlib
import sqlite3
import threading
import unittest
import uuid
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from online_budget.agent_runtime import terminal_arguments_commit, terminal_exec_agent_commit, terminal_resource_commit
from online_budget.coordinator import OnlineBudgetCoordinator
from online_budget.executor import ToolExecutionDenied
from online_budget.grants import ToolPermission, issue_online_lease_grant
from online_budget.http_api import CoordinatorHTTPServer
from online_budget.tool_binding import arguments_digest
from web.runtime_execution import RuntimeExecutionService, RuntimeProfile, RuntimeProfileError


class _Verifier:
    def __init__(self, outcome: str = "VALID") -> None:
        self.outcome = outcome
        self.calls = 0

    def verify(self, payload, request_id):
        self.calls += 1
        return type("Result", (), {"outcome": self.outcome})()


def _hex_private(key) -> str:
    from cryptography.hazmat.primitives import serialization
    raw = key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    return raw.hex()


def _hex_public(key) -> str:
    from cryptography.hazmat.primitives import serialization
    raw = key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return raw.hex()


def _proof_bundle(*, root_id: str, subject: str, resource_id: str, cost: int,
                  arguments: dict, vk_set_id: str) -> dict:
    return {
        "authorization_request_id": str(uuid.uuid4()),
        "vk_set_id": vk_set_id,
        "resource_edge_root_id": root_id,
        "o2_proof": "ZmFrZQ==",
        "r_auth_proof": "ZmFrZQ==",
        "b318_proof": "ZmFrZQ==",
        "o2_public_inputs": {"approval_tag": "0" * 64},
        "b318_public_inputs": {"expected_allocation_state_commit": "0" * 64},
        "r_auth_public_inputs": {
            "terminal_arguments_commit": terminal_arguments_commit(
                arguments_digest(arguments)
            ).hex(),
            "terminal_requested_cost": cost.to_bytes(32, "big").hex(),
            "terminal_exec_agent_commit": terminal_exec_agent_commit(subject).hex(),
            "terminal_resource_commit": terminal_resource_commit(resource_id).hex(),
        },
    }


class RuntimeExecutionServiceTests(unittest.TestCase):
    NOW = 1_800_000_000
    COORDINATOR_ID = "coordinator-m11-test"
    BUDGET_ID = "budget-m11-test"
    GATEWAY_ID = "gateway-m11-test"
    ROOT_ID = str(uuid.uuid4())
    VK_SET_ID = "vk-main-rauth17-v1"
    RESOURCE_ID = "resource-m11"

    def setUp(self) -> None:
        self.tmp = TemporaryDirectory(prefix="m11-runtime-", ignore_cleanup_errors=True)
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.issuer = Ed25519PrivateKey.generate()
        self.coordinator_key = Ed25519PrivateKey.generate()
        self.gateway_key = Ed25519PrivateKey.generate()
        self.now = [self.NOW]
        from online_budget.allocation_authority import authority_from_mapping

        authority = authority_from_mapping({
            "version": 1,
            "resource_owners": ["owner-m11"],
            "resource_roots": [
                {"resource_root_id": self.ROOT_ID, "resource_owner_id": "owner-m11"}
            ],
            "scopes": [
                {"scope_id": "scope-m11", "resource_root_id": self.ROOT_ID, "capacity": 10}
            ],
        })
        self.coordinator = OnlineBudgetCoordinator(
            coordinator_id=self.COORDINATOR_ID,
            global_budget_id=self.BUDGET_ID,
            global_quota_limit=20,
            issuer_public_key=self.issuer.public_key(),
            coordinator_private_key=self.coordinator_key,
            coordinator_key_id="coord-m11-key",
            database_path=self.root / "coordinator.sqlite3",
            gateways={self.GATEWAY_ID: self.gateway_key.public_key()},
            allocation_authority=authority,
            clock=lambda: self.now[0],
        )
        self.server = CoordinatorHTTPServer(("127.0.0.1", 0), self.coordinator)
        self.thread = threading.Thread(
            target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
        )
        self.thread.start()
        self.addCleanup(self._stop)
        self.base_url = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.verifier = _Verifier()
        self.profiles = {
            "agent-parent": self._profile("agent-parent", "op-parent"),
            "agent-child": self._profile("agent-child", "op-child"),
        }
        self.service = RuntimeExecutionService(profiles=self.profiles, verifier=self.verifier)

    def _stop(self) -> None:
        if getattr(self, "server", None) is not None:
            self.server.shutdown()
            self.server.server_close()
            self.thread.join(timeout=3)
            self.server = None

    def _profile(self, subject: str, grant_id: str) -> RuntimeProfile:
        lease = issue_online_lease_grant(
            self.issuer,
            issuer_id="issuer-m11",
            grant_id=grant_id,
            lease_id=f"lease-{subject}",
            nonce=f"nonce-{subject}",
            global_budget_id=self.BUDGET_ID,
            quota_limit=5,
            issued_at=0,
            expires_at=4102444800,
            coordinator_audience=self.COORDINATOR_ID,
            allowed_gateway_ids=(self.GATEWAY_ID,),
            subject_id=subject,
            context_digest="sha256:" + hashlib.sha256(subject.encode()).hexdigest(),
            allowed_tools=(ToolPermission("invoice_review", self._schema_hash()),),
        )
        template = {
            "issuer_id": "issuer-m11",
            "grant_id": grant_id,
            "context_digest": lease.context_digest,
            "issued_at": 0,
            "expires_at": 4102444800,
            "quota_limit": 5,
            "nonce": lease.nonce,
            "parent_authorization_digest": hashlib.sha256(subject.encode()).hexdigest(),
            "parent_authorization_nonce": f"parent-{subject}",
        }
        return RuntimeProfile.from_dict(
            {
                "agent_id": subject,
                "subject_id": subject,
                "executor_id": f"executor-{subject}",
                "root_id": self.ROOT_ID,
                "scope_id": "scope-m11",
                "resource_id": self.RESOURCE_ID,
                "vk_set_id": self.VK_SET_ID,
                "requested_cost": 1,
                "allowed_tools": ["invoice_review"],
                "coordinator_url": self.base_url,
                "coordinator_id": self.COORDINATOR_ID,
                "coordinator_key_id": "coord-m11-key",
                "global_budget_id": self.BUDGET_ID,
                "gateway_id": self.GATEWAY_ID,
                "gateway_private_key_hex": _hex_private(self.gateway_key),
                "coordinator_public_key_hex": _hex_public(self.coordinator_key.public_key()),
                "issuer_public_key_hex": _hex_public(self.issuer.public_key()),
                "issuer_private_key_hex": _hex_private(self.issuer),
                "executor_private_key_hex": _hex_private(Ed25519PrivateKey.generate()),
                "lease_grant": lease.as_dict(),
                "execution_grant": template,
                "database_dir": str(self.root / "runtime"),
            },
            base_dir=self.root,
        )

    def _schema_hash(self) -> str:
        from online_budget.executor import LocalToolRegistry

        return LocalToolRegistry().schema_hash("invoice_review")

    def _task(self, agent_id: str, args: dict | None = None) -> dict:
        arguments = args or {"invoice_id": "INV-100"}
        digest_value = arguments_digest(arguments)
        return {
            "id": str(uuid.uuid4()),
            "assigned_agent_id": agent_id,
            "op": "invoice_review",
            "resource": self.RESOURCE_ID,
            "requested_cost": 1,
            "arguments_digest": digest_value[7:] if digest_value.startswith("sha256:") else digest_value,
        }

    def _used(self) -> int:
        with sqlite3.connect(self.root / "coordinator.sqlite3") as connection:
            row = connection.execute("SELECT global_used_count FROM budget_meta").fetchone()
        return int(row[0])

    def test_parent_and_child_execute_through_real_runtime(self) -> None:
        parent_task = self._task("agent-parent")
        child_task = self._task("agent-child", {"invoice_id": "INV-200"})
        parent = self.service.execute(
            task=parent_task,
            arguments={"invoice_id": "INV-100"},
            proof_bundle=_proof_bundle(
                root_id=self.ROOT_ID, subject="agent-parent", resource_id=self.RESOURCE_ID,
                cost=1, arguments={"invoice_id": "INV-100"}, vk_set_id=self.VK_SET_ID,
            ),
        )
        child = self.service.execute(
            task=child_task,
            arguments={"invoice_id": "INV-200"},
            proof_bundle=_proof_bundle(
                root_id=self.ROOT_ID, subject="agent-child", resource_id=self.RESOURCE_ID,
                cost=1, arguments={"invoice_id": "INV-200"}, vk_set_id=self.VK_SET_ID,
            ),
        )
        self.assertEqual(parent["operation_id"], parent_task["id"])
        self.assertEqual(child["operation_id"], child_task["id"])
        self.assertEqual(
            parent["result"]["payload"]["result"]["decision"], "APPROVED", parent["result"]
        )
        self.assertEqual(child["result"]["payload"]["result"]["decision"], "APPROVED")
        self.assertEqual(self._used(), 2)

    def test_same_task_retry_does_not_consume_or_execute_twice(self) -> None:
        task = self._task("agent-parent")
        bundle = _proof_bundle(
            root_id=self.ROOT_ID, subject="agent-parent", resource_id=self.RESOURCE_ID,
            cost=1, arguments={"invoice_id": "INV-100"}, vk_set_id=self.VK_SET_ID,
        )
        first = self.service.execute(task=task, arguments={"invoice_id": "INV-100"}, proof_bundle=bundle)
        second = self.service.execute(task=task, arguments={"invoice_id": "INV-100"}, proof_bundle=bundle)
        self.assertEqual(first["result"], second["result"])
        self.assertEqual(self._used(), 1)

    def test_root_mismatch_is_rejected_before_proof_cli(self) -> None:
        task = self._task("agent-parent")
        bundle = _proof_bundle(
            root_id=str(uuid.uuid4()), subject="agent-parent", resource_id=self.RESOURCE_ID,
            cost=1, arguments={"invoice_id": "INV-100"}, vk_set_id=self.VK_SET_ID,
        )
        with self.assertRaises(ToolExecutionDenied):
            self.service.execute(task=task, arguments={"invoice_id": "INV-100"}, proof_bundle=bundle)
        self.assertEqual(self.verifier.calls, 0)
        self.assertEqual(self._used(), 0)

    def test_missing_root_id_is_rejected(self) -> None:
        task = self._task("agent-parent")
        bundle = _proof_bundle(
            root_id=self.ROOT_ID, subject="agent-parent", resource_id=self.RESOURCE_ID,
            cost=1, arguments={"invoice_id": "INV-100"}, vk_set_id=self.VK_SET_ID,
        )
        bundle.pop("resource_edge_root_id")
        with self.assertRaises(ToolExecutionDenied):
            self.service.execute(task=task, arguments={"invoice_id": "INV-100"}, proof_bundle=bundle)
        self.assertEqual(self._used(), 0)

    def test_invalid_proof_does_not_consume_budget(self) -> None:
        service = RuntimeExecutionService(
            profiles=self.profiles, verifier=_Verifier("PROOF_INVALID")
        )
        task = self._task("agent-parent")
        bundle = _proof_bundle(
            root_id=self.ROOT_ID, subject="agent-parent", resource_id=self.RESOURCE_ID,
            cost=1, arguments={"invoice_id": "INV-100"}, vk_set_id=self.VK_SET_ID,
        )
        with self.assertRaises(ToolExecutionDenied):
            service.execute(task=task, arguments={"invoice_id": "INV-100"}, proof_bundle=bundle)
        self.assertEqual(self._used(), 0)

    def test_unknown_profile_is_rejected(self) -> None:
        task = self._task("agent-unknown")
        with self.assertRaises(RuntimeProfileError):
            self.service.execute(
                task=task, arguments={"invoice_id": "INV-100"},
                proof_bundle={"resource_edge_root_id": self.ROOT_ID},
            )
        self.assertEqual(self._used(), 0)

    def test_allocation_root_and_gate_root_must_match(self) -> None:
        profile = self.profiles["agent-parent"]
        with self.assertRaises(ValueError):
            from online_budget.agent_runtime import AgentToolRuntime, RuntimeAllocationAdmission, RuntimeProofGate

            AgentToolRuntime(
                gateway_adapter=object(),
                executor=object(),
                online_lease_grant=profile.lease,
                execution_grant={"operation_id": "op-x"},
                executor_id=profile.executor_id,
                allocation_admission=RuntimeAllocationAdmission(
                    resource_root_id=str(uuid.uuid4()),
                    scope_id=profile.scope_id,
                    amount=1,
                ),
                proof_gate=RuntimeProofGate(
                    verifier=self.verifier,
                    resource_id=profile.resource_id,
                    requested_cost=1,
                    vk_set_id=profile.vk_set_id,
                    trusted_root_id=profile.root_id,
                ),
            )


if __name__ == "__main__":
    unittest.main()
