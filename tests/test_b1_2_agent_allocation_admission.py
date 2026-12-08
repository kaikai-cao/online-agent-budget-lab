from __future__ import annotations

import hashlib
import sqlite3
import tempfile
import threading
import types
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from online_budget import (
    CoordinatorHTTPServer, OnlineBudgetClient, OnlineBudgetCoordinator,
    OnlineBudgetExecutionAdapter, ToolPermission, issue_online_lease_grant,
)
from online_budget.agent_runtime import (
    AgentToolRuntime, RuntimeAllocationAdmission, RuntimeProofGate,
    terminal_arguments_commit,
)
from online_budget.allocation_authority import authority_from_mapping
from online_budget.canonical import b64encode, canonical_json_bytes, digest
from online_budget.client import CoordinatorUnavailable
from online_budget.errors import (
    AllocationBindingConflict, AllocationCapacityExceeded, GrantRejected,
    OperationBindingConflict,
)
from online_budget.executor import (
    LocalToolRegistry, ToolExecutionDenied, TrustedToolExecutor,
)
from online_budget.receipts import BudgetReceipt, verify_budget_receipt
from online_budget.runtime_commitments import (
    terminal_exec_agent_commit, terminal_resource_commit,
)
from online_budget.tool_binding import arguments_digest


class _ValidProofVerifier:
    def verify(self, payload, request_id):
        return types.SimpleNamespace(outcome="VALID")


def _proof_gate(requested_cost: int) -> RuntimeProofGate:
    return RuntimeProofGate(
        verifier=_ValidProofVerifier(),
        resource_id="resource-001",
        requested_cost=requested_cost,
        vk_set_id="vk-main-rauth17-v1",
    )


def _wire_fr(commitment: bytes) -> str:
    """Encode a Runtime big-endian commitment as CLI canonical little-endian hex."""
    return commitment[::-1].hex()


def _proof_bundle(arguments, requested_cost: int, subject_id: str = "agent-b12") -> dict:
    return {
        "authorization_request_id": "req-rauth-1",
        "vk_set_id": "vk-main-rauth17-v1",
        "resource_edge_root_id": "resource-edge-root-1",
        "o2_proof": "ZmFrZQ==",
        "r_auth_proof": "ZmFrZQ==",
        "b318_proof": "ZmFrZQ==",
        "o2_public_inputs": {"approval_tag": "0" * 64},
        "b318_public_inputs": {"expected_allocation_state_commit": "0" * 64},
        "r_auth_public_inputs": {
            "terminal_arguments_commit": _wire_fr(
                terminal_arguments_commit(arguments_digest(arguments))
            ),
            "terminal_requested_cost": _wire_fr(requested_cost.to_bytes(32, "big")),
            "terminal_exec_agent_commit": _wire_fr(terminal_exec_agent_commit(subject_id)),
            "terminal_resource_commit": _wire_fr(terminal_resource_commit("resource-001")),
        },
    }


def _authority_config(*, capacity: int = 10):
    return {
        "version": 1,
        "resource_owners": ["owner-1"],
        "resource_roots": [{"resource_root_id": "root-1", "resource_owner_id": "owner-1"}],
        "scopes": [{"scope_id": "scope-1", "resource_root_id": "root-1", "capacity": capacity}],
    }


class CountingRegistry(LocalToolRegistry):
    def __init__(self):
        super().__init__()
        self.dispatch_count = 0

    def dispatch(self, name, arguments):
        self.dispatch_count += 1
        return super().dispatch(name, arguments)


class B12AgentAllocationAdmissionTests(unittest.TestCase):
    NOW = 1_800_000_000
    COORDINATOR_ID = "coordinator-b12-test"
    BUDGET_ID = "budget-b12-test"
    GATEWAY_ID = "gateway-b12-test"
    EXECUTOR_ID = "executor-b12-test"
    OPERATION_ID = "op-b12-1"

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="b12-agent-allocation-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.issuer_key = Ed25519PrivateKey.generate()
        self.coordinator_key = Ed25519PrivateKey.generate()
        self.gateway_key = Ed25519PrivateKey.generate()
        self.executor_key = Ed25519PrivateKey.generate()
        self.now = [self.NOW]
        self.registry = CountingRegistry()
        self.schema_hash = self.registry.schema_hash("invoice_review")
        self.context_digest = digest({"tenant": "tenant-b12", "purpose": "allocation-admission"})
        self.lease = issue_online_lease_grant(
            self.issuer_key,
            issuer_id="issuer-b12", grant_id="grant-b12", lease_id="lease-b12", nonce="nonce-b12",
            global_budget_id=self.BUDGET_ID, quota_limit=20, issued_at=self.NOW - 10,
            expires_at=self.NOW + 3600, coordinator_audience=self.COORDINATOR_ID,
            allowed_gateway_ids=(self.GATEWAY_ID,), subject_id="agent-b12",
            context_digest=self.context_digest,
            allowed_tools=(ToolPermission("invoice_review", self.schema_hash),),
        )
        self.execution = self.make_execution(self.OPERATION_ID)
        authority = authority_from_mapping(_authority_config(capacity=10))
        self.authority_snapshot_id = authority.config_snapshot_id
        self.coordinator = OnlineBudgetCoordinator(
            coordinator_id=self.COORDINATOR_ID, global_budget_id=self.BUDGET_ID,
            global_quota_limit=20, issuer_public_key=self.issuer_key.public_key(),
            coordinator_private_key=self.coordinator_key, coordinator_key_id="coord-b12-key",
            database_path=self.root / "coordinator.sqlite3",
            gateways={self.GATEWAY_ID: self.gateway_key.public_key()},
            allocation_authority=authority, clock=lambda: self.now[0],
        )
        self.server = CoordinatorHTTPServer(("127.0.0.1", 0), self.coordinator)
        self.thread = threading.Thread(
            target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True,
        )
        self.thread.start()
        self.addCleanup(self.stop_server)
        client = OnlineBudgetClient(
            base_url=f"http://127.0.0.1:{self.server.server_address[1]}",
            gateway_id=self.GATEWAY_ID, gateway_private_key=self.gateway_key,
            coordinator_public_key=self.coordinator_key.public_key(),
            coordinator_id=self.COORDINATOR_ID, global_budget_id=self.BUDGET_ID,
            coordinator_key_id="coord-b12-key",
            trusted_coordinator_keys={"coord-b12-key": self.coordinator_key.public_key()},
        )
        self.adapter = OnlineBudgetExecutionAdapter(
            client=client, issuer_public_key=self.issuer_key.public_key(),
            global_budget_id=self.BUDGET_ID, global_quota_limit=20,
            coordinator_id=self.COORDINATOR_ID, receipt_cache_path=self.root / "gateway-cache.sqlite3",
        )
        self.adapter.bind_lease(self.execution, self.lease)
        self.executor = TrustedToolExecutor(
            executor_id=self.EXECUTOR_ID, issuer_public_key=self.issuer_key.public_key(),
            coordinator_public_key=self.coordinator_key.public_key(), executor_private_key=self.executor_key,
            database_path=self.root / "executor.sqlite3", registry=self.registry, clock=lambda: self.now[0],
        )

    def stop_server(self):
        if getattr(self, "server", None) is not None:
            self.server.shutdown()
            self.server.server_close()
            self.thread.join(timeout=3)
            self.server = None

    def make_execution(self, operation_id):
        unsigned = {
            "version": 2, "issuer_id": self.lease.issuer_id, "grant_id": self.lease.grant_id,
            "lease_id": self.lease.lease_id, "subject_id": self.lease.subject_id,
            "audience": self.GATEWAY_ID, "context_digest": self.lease.context_digest,
            "issued_at": self.lease.issued_at, "expires_at": self.lease.expires_at,
            "quota_limit": self.lease.quota_limit, "nonce": self.lease.nonce,
            "allowed_tools": [p.as_dict() for p in self.lease.allowed_tools],
            "parent_authorization_digest": hashlib.sha256(f"parent:{operation_id}".encode()).hexdigest(),
            "parent_authorization_nonce": f"parent-{operation_id}", "operation_id": operation_id,
        }
        return {**unsigned, "signature_b64": b64encode(self.issuer_key.sign(canonical_json_bytes(unsigned)))}

    def allocation(self, *, resource_root_id="root-1", scope_id="scope-1", amount=2):
        return RuntimeAllocationAdmission(
            resource_root_id=resource_root_id, scope_id=scope_id, amount=amount,
        )

    def make_runtime(self, *, execution=None, executor=None, allocation=None):
        admission = self.allocation() if allocation is None else allocation
        return AgentToolRuntime(
            gateway_adapter=self.adapter,
            executor=executor or self.executor,
            online_lease_grant=self.lease,
            execution_grant=execution or self.execution,
            executor_id=self.EXECUTOR_ID,
            allocation_admission=admission,
            proof_gate=_proof_gate(admission.amount),
        )

    def instrument_allocation_posts(self):
        posts = []
        original = self.adapter.client._post

        def tracked(path, payload):
            if path == "/v1/allocation/consume":
                posts.append(payload)
            return original(path, payload)

        self.adapter.client._post = tracked
        self.addCleanup(setattr, self.adapter.client, "_post", original)
        return posts

    def rows(self, path, table):
        con = sqlite3.connect(path)
        try:
            con.row_factory = sqlite3.Row
            return [dict(row) for row in con.execute(f"SELECT * FROM {table}").fetchall()]
        finally:
            con.close()

    def allocated(self):
        return int(self.rows(self.root / "coordinator.sqlite3", "allocation_scopes")[0]["allocated"])

    def test_a_normal_chain_persists_budget_receipt_and_allocation_intent(self):
        posts = self.instrument_allocation_posts()
        runtime = self.make_runtime()

        result = runtime.run_tool_call(
            tool_name="invoice_review", arguments={"invoice_id": "INV-100"},
            proof_bundle=_proof_bundle({"invoice_id": "INV-100"}, 2),
        )

        self.assertEqual(result["payload"]["status"], "SUCCEEDED")
        self.assertEqual(self.registry.dispatch_count, 1)
        self.assertEqual(len(posts), 1)
        self.assertEqual(posts[0]["operation_id"], self.OPERATION_ID)
        self.assertEqual(posts[0]["amount"], 2)
        intents = self.rows(self.root / "coordinator.sqlite3", "allocation_intents")
        operations = self.rows(self.root / "coordinator.sqlite3", "operations")
        receipts = self.rows(self.root / "coordinator.sqlite3", "receipts")
        self.assertEqual(len(intents), 1)
        self.assertEqual(intents[0]["operation_id"], self.OPERATION_ID)
        self.assertEqual(intents[0]["config_snapshot_id"], self.authority_snapshot_id)
        self.assertEqual(len(operations), 1)
        self.assertEqual(operations[0]["operation_id"], self.OPERATION_ID)
        self.assertEqual(len(receipts), 1)
        self.assertEqual(receipts[0]["operation_id"], self.OPERATION_ID)
        self.assertEqual(self.allocated(), 2)
        budget_receipt = self.adapter.coordinator_receipt_for_operation(self.OPERATION_ID)
        self.assertTrue(verify_budget_receipt(
            BudgetReceipt.from_dict(budget_receipt), self.coordinator_key.public_key(),
            expected={
                "coordinator_id": self.COORDINATOR_ID,
                "global_budget_id": self.BUDGET_ID,
                "gateway_id": self.GATEWAY_ID,
                "operation_id": self.OPERATION_ID,
                "request_digest": posts[0]["request_digest"],
            },
        ))

    def test_b_authorization_failure_sends_no_allocation_request(self):
        posts = self.instrument_allocation_posts()
        executor = TrustedToolExecutor(
            executor_id=self.EXECUTOR_ID, issuer_public_key=self.issuer_key.public_key(),
            coordinator_public_key=self.coordinator_key.public_key(), executor_private_key=self.executor_key,
            database_path=self.root / "executor-required.sqlite3", registry=self.registry,
            clock=lambda: self.now[0], authorization_policy="authorization_required",
        )
        runtime = self.make_runtime(executor=executor)

        with self.assertRaises(ToolExecutionDenied):
            runtime.run_tool_call(
                tool_name="invoice_review", arguments={"invoice_id": "INV-100"},
                proof_bundle=_proof_bundle({"invoice_id": "INV-100"}, 2),
            )

        self.assertEqual(posts, [])
        self.assertEqual(self.registry.dispatch_count, 0)
        self.assertEqual(self.rows(self.root / "coordinator.sqlite3", "allocation_intents"), [])
        self.assertEqual(self.allocated(), 0)
        self.assertEqual(self.coordinator.inspect()["global_used_count"], 0)

    def test_c_capacity_exhaustion_does_not_dispatch_or_persist(self):
        posts = self.instrument_allocation_posts()
        runtime = self.make_runtime(allocation=self.allocation(amount=11))

        with self.assertRaises(AllocationCapacityExceeded):
            runtime.run_tool_call(
                tool_name="invoice_review", arguments={"invoice_id": "INV-100"},
                proof_bundle=_proof_bundle({"invoice_id": "INV-100"}, 11),
            )

        self.assertEqual(len(posts), 1)
        self.assertEqual(self.registry.dispatch_count, 0)
        self.assertEqual(self.rows(self.root / "coordinator.sqlite3", "allocation_intents"), [])
        self.assertEqual(self.rows(self.root / "coordinator.sqlite3", "operations"), [])
        self.assertEqual(self.rows(self.root / "coordinator.sqlite3", "receipts"), [])
        self.assertEqual(self.allocated(), 0)

    def test_d_exact_retry_reuses_receipt_and_execution_store_result(self):
        posts = self.instrument_allocation_posts()
        runtime = self.make_runtime()
        args = {"invoice_id": "INV-100"}

        first = runtime.run_tool_call(
            tool_name="invoice_review", arguments=args,
            proof_bundle=_proof_bundle(args, 2),
        )
        second = runtime.run_tool_call(
            tool_name="invoice_review", arguments=args,
            proof_bundle=_proof_bundle(args, 2),
        )

        self.assertEqual(first, second)
        self.assertEqual(len(posts), 1)
        self.assertEqual(self.registry.dispatch_count, 1)
        self.assertEqual(self.allocated(), 2)
        self.assertEqual(len(self.rows(self.root / "coordinator.sqlite3", "allocation_intents")), 1)
        self.assertEqual(len(self.rows(self.root / "coordinator.sqlite3", "operations")), 1)
        self.assertEqual(len(self.rows(self.root / "coordinator.sqlite3", "receipts")), 1)

    def test_e_changed_allocation_binding_is_rejected_locally_and_by_coordinator(self):
        posts = self.instrument_allocation_posts()
        first_digest = None

        def tracked(path, payload):
            nonlocal first_digest
            if path == "/v1/allocation/consume" and first_digest is None:
                first_digest = payload["request_digest"]
            return original(path, payload)

        original = self.adapter.client._post
        self.adapter.client._post = tracked
        self.addCleanup(setattr, self.adapter.client, "_post", original)

        self.make_runtime().run_tool_call(
            tool_name="invoice_review", arguments={"invoice_id": "INV-100"},
            proof_bundle=_proof_bundle({"invoice_id": "INV-100"}, 2),
        )
        for allocation in (
            self.allocation(amount=3),
            self.allocation(scope_id="scope-2"),
            self.allocation(resource_root_id="root-2"),
        ):
            with self.assertRaises(OperationBindingConflict):
                self.make_runtime(allocation=allocation).run_tool_call(
                    tool_name="invoice_review", arguments={"invoice_id": "INV-100"},
                    proof_bundle=_proof_bundle(
                        {"invoice_id": "INV-100"}, allocation.amount,
                    ),
                )

        fresh_adapter = OnlineBudgetExecutionAdapter(
            client=self.adapter.client, issuer_public_key=self.issuer_key.public_key(),
            global_budget_id=self.BUDGET_ID, global_quota_limit=20,
            coordinator_id=self.COORDINATOR_ID, receipt_cache_path=self.root / "fresh-cache.sqlite3",
        )
        fresh_adapter.bind_lease(self.execution, self.lease)
        with self.assertRaises(AllocationBindingConflict):
            fresh_adapter.consume_with_allocation(
                self.execution, operation_id=self.OPERATION_ID, request_digest=first_digest,
                resource_root_id="root-1", scope_id="scope-1", amount=3,
            )

        self.assertEqual(self.registry.dispatch_count, 1)
        self.assertEqual(self.allocated(), 2)
        self.assertEqual(len(self.rows(self.root / "coordinator.sqlite3", "allocation_intents")), 1)

    def test_f_plain_receipt_cache_cannot_bypass_allocation_admission(self):
        posts = self.instrument_allocation_posts()
        plain_execution = self.make_execution("op-b12-plain")
        self.adapter.bind_lease(plain_execution, self.lease)
        self.adapter.consume_for_grant(
            plain_execution, operation_id="op-b12-plain", request_digest=digest({"op": "plain"}),
        )

        with self.assertRaises(OperationBindingConflict):
            self.make_runtime(execution=plain_execution).run_tool_call(
                tool_name="invoice_review", arguments={"invoice_id": "INV-100"},
                proof_bundle=_proof_bundle({"invoice_id": "INV-100"}, 2),
            )

        self.assertEqual(posts, [])
        self.assertEqual(self.registry.dispatch_count, 0)
        self.assertEqual(self.rows(self.root / "coordinator.sqlite3", "allocation_intents"), [])

    def test_f_tampered_cached_receipt_is_rejected_before_dispatch(self):
        self.make_runtime().run_tool_call(
            tool_name="invoice_review", arguments={"invoice_id": "INV-100"},
            proof_bundle=_proof_bundle({"invoice_id": "INV-100"}, 2),
        )
        con = sqlite3.connect(self.root / "gateway-cache.sqlite3")
        try:
            con.execute(
                "UPDATE coordinator_receipts SET signature_b64=? WHERE operation_id=?",
                ("tampered", self.OPERATION_ID),
            )
            con.commit()
        finally:
            con.close()

        with self.assertRaises(GrantRejected):
            self.make_runtime().run_tool_call(
                tool_name="invoice_review", arguments={"invoice_id": "INV-100"},
                proof_bundle=_proof_bundle({"invoice_id": "INV-100"}, 2),
            )

        self.assertEqual(self.registry.dispatch_count, 1)

    def test_g_lost_response_keeps_operation_id_and_does_not_redispatch(self):
        posts = self.instrument_allocation_posts()
        runtime = self.make_runtime()
        tracked = self.adapter.client._post

        def lose_response(path, payload):
            result = tracked(path, payload)
            if path == "/v1/allocation/consume":
                raise CoordinatorUnavailable("simulated lost HTTP response after Coordinator commit")
            return result

        self.adapter.client._post = lose_response
        try:
            with self.assertRaises(CoordinatorUnavailable):
                runtime.run_tool_call(
                    tool_name="invoice_review", arguments={"invoice_id": "INV-100"},
                    proof_bundle=_proof_bundle({"invoice_id": "INV-100"}, 2),
                )
        finally:
            self.adapter.client._post = tracked

        self.assertEqual(self.registry.dispatch_count, 0)
        self.assertEqual(self.allocated(), 2)
        self.assertEqual(len(self.rows(self.root / "coordinator.sqlite3", "allocation_intents")), 1)
        self.assertEqual(len(self.rows(self.root / "coordinator.sqlite3", "operations")), 1)

        result = runtime.run_tool_call(
            tool_name="invoice_review", arguments={"invoice_id": "INV-100"},
            proof_bundle=_proof_bundle({"invoice_id": "INV-100"}, 2),
        )

        self.assertEqual(result["payload"]["status"], "SUCCEEDED")
        self.assertEqual(len(posts), 2)
        self.assertEqual(posts[0]["operation_id"], posts[1]["operation_id"])
        self.assertEqual(self.registry.dispatch_count, 1)
        self.assertEqual(self.allocated(), 2)
        self.assertEqual(len(self.rows(self.root / "coordinator.sqlite3", "allocation_intents")), 1)
        self.assertEqual(len(self.rows(self.root / "coordinator.sqlite3", "operations")), 1)


if __name__ == "__main__":
    unittest.main()
