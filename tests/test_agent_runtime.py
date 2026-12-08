"""I1.2-A: two independent Agents through the real AgentToolRuntime path.

Each Agent owns its own subject identity, Online Lease Grant, Execution Grant
and Executor Authorization.  They share only deployment-level material: the
Coordinator, the Gateway/Executor keys and the tool registry.  No cryptographic
or budget material is interchangeable between Agents.
"""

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
    CoordinatorHTTPServer,
    OnlineBudgetClient,
    OnlineBudgetCoordinator,
    OnlineBudgetExecutionAdapter,
    ToolPermission,
    issue_online_lease_grant,
)
from online_budget.agent_runtime import (
    AgentToolRuntime, RuntimeProofGate, terminal_arguments_commit,
)
from online_budget.canonical import b64encode, canonical_json_bytes, digest
from online_budget.executor import LocalToolRegistry, ToolExecutionDenied, TrustedToolExecutor
from online_budget.executor_authorization import (
    ExecutorAuthorization,
    issue_executor_authorization,
)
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


def _proof_bundle(arguments, requested_cost: int, subject_id: str = "agent-a") -> dict:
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


class MultiAgentRuntimeAuthorizationTests(unittest.TestCase):
    NOW = 1_800_000_000
    COORDINATOR_ID = "coordinator-i12-test"
    BUDGET_ID = "budget-i12-test"
    GATEWAY_ID = "gateway-i12-test"
    EXECUTOR_ID = "executor-i12-1"
    AGENT_A = "agent-a"
    AGENT_B = "agent-b"

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="i12-multi-agent-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.issuer_key = Ed25519PrivateKey.generate()
        self.coordinator_key = Ed25519PrivateKey.generate()
        self.gateway_key = Ed25519PrivateKey.generate()
        self.executor_key = Ed25519PrivateKey.generate()
        self.now = [self.NOW]
        self.dispatches: list[tuple[str, str]] = []

        self.registry = LocalToolRegistry()
        self.registry._schemas["ledger_write"] = {
            "type": "object",
            "additionalProperties": False,
            "required": ["invoice_id"],
            "properties": {"invoice_id": {"type": "string", "minLength": 1}},
        }
        self.registry._tools["ledger_write"] = self._record("ledger_write", "invoice_id")
        self.registry._tools["invoice_review"] = self._record("invoice_review", "invoice_id")
        self.schema_hash = {
            name: self.registry.schema_hash(name)
            for name in ("invoice_review", "ledger_write")
        }

        self.coordinator = OnlineBudgetCoordinator(
            coordinator_id=self.COORDINATOR_ID,
            global_budget_id=self.BUDGET_ID,
            global_quota_limit=20,
            issuer_public_key=self.issuer_key.public_key(),
            coordinator_private_key=self.coordinator_key,
            coordinator_key_id="coord-i12-key",
            database_path=self.root / "coordinator.sqlite3",
            gateways={self.GATEWAY_ID: self.gateway_key.public_key()},
            clock=lambda: self.now[0],
        )
        self.server = CoordinatorHTTPServer(("127.0.0.1", 0), self.coordinator)
        self.thread = threading.Thread(
            target=self.server.serve_forever,
            kwargs={"poll_interval": 0.05},
            daemon=True,
        )
        self.thread.start()
        self.addCleanup(self._stop_server)

        self.executor = TrustedToolExecutor(
            executor_id=self.EXECUTOR_ID,
            issuer_public_key=self.issuer_key.public_key(),
            coordinator_public_key=self.coordinator_key.public_key(),
            executor_private_key=self.executor_key,
            database_path=self.root / "executor.sqlite3",
            registry=self.registry,
            clock=lambda: self.now[0],
            authorization_policy="authorization_required",
        )
        self.legacy_executor = TrustedToolExecutor(
            executor_id=self.EXECUTOR_ID,
            issuer_public_key=self.issuer_key.public_key(),
            coordinator_public_key=self.coordinator_key.public_key(),
            executor_private_key=self.executor_key,
            database_path=self.root / "executor-legacy.sqlite3",
            registry=self.registry,
            clock=lambda: self.now[0],
            authorization_policy="legacy_allowed",
        )

    def _stop_server(self) -> None:
        if getattr(self, "server", None) is not None:
            self.server.shutdown()
            self.server.server_close()
            self.thread.join(timeout=3)
            self.server = None

    def _record(self, tool_name: str, key: str):
        def handler(arguments):
            value = arguments[key]
            self.dispatches.append((tool_name, value))
            return {key: value}

        return handler

    def _client(self) -> OnlineBudgetClient:
        return OnlineBudgetClient(
            base_url=f"http://127.0.0.1:{self.server.server_address[1]}",
            gateway_id=self.GATEWAY_ID,
            gateway_private_key=self.gateway_key,
            coordinator_public_key=self.coordinator_key.public_key(),
            coordinator_id=self.COORDINATOR_ID,
            global_budget_id=self.BUDGET_ID,
        )

    def _make_execution(self, lease, operation_id: str) -> dict:
        unsigned = {
            "version": 2,
            "issuer_id": lease.issuer_id,
            "grant_id": lease.grant_id,
            "lease_id": lease.lease_id,
            "subject_id": lease.subject_id,
            "audience": self.GATEWAY_ID,
            "context_digest": lease.context_digest,
            "issued_at": lease.issued_at,
            "expires_at": lease.expires_at,
            "quota_limit": lease.quota_limit,
            "nonce": lease.nonce,
            "allowed_tools": [p.as_dict() for p in lease.allowed_tools],
            "parent_authorization_digest": hashlib.sha256(
                f"parent:{operation_id}".encode()
            ).hexdigest(),
            "parent_authorization_nonce": f"parent-{operation_id}",
            "operation_id": operation_id,
        }
        return {
            **unsigned,
            "signature_b64": b64encode(
                self.issuer_key.sign(canonical_json_bytes(unsigned))
            ),
        }

    def _make_lease(self, agent_id: str, granted_tools: tuple[str, ...]):
        return issue_online_lease_grant(
            self.issuer_key,
            issuer_id="issuer-i12",
            grant_id=f"grant-{agent_id}",
            lease_id=f"lease-{agent_id}",
            nonce=f"nonce-{agent_id}",
            global_budget_id=self.BUDGET_ID,
            quota_limit=5,
            issued_at=self.NOW - 10,
            expires_at=self.NOW + 3600,
            coordinator_audience=self.COORDINATOR_ID,
            allowed_gateway_ids=(self.GATEWAY_ID,),
            subject_id=agent_id,
            context_digest=digest({"tenant": "tenant-i12", "purpose": agent_id}),
            allowed_tools=tuple(
                ToolPermission(name, self.schema_hash[name]) for name in granted_tools
            ),
        )

    def _make_authorization(
        self,
        lease,
        execution,
        *,
        tool_name: str,
        arguments: dict,
        expires_at: int | None = None,
    ) -> ExecutorAuthorization:
        return issue_executor_authorization(
            self.issuer_key,
            issuer_id=lease.issuer_id,
            authorization_id=f"auth-{execution['operation_id']}-{tool_name}",
            online_lease_grant=lease,
            execution_grant=execution,
            gateway_id=self.GATEWAY_ID,
            coordinator_id=self.COORDINATOR_ID,
            executor_id=self.EXECUTOR_ID,
            executor_public_key=self.executor_key.public_key(),
            tool_name=tool_name,
            tool_schema_hash=self.schema_hash[tool_name],
            issued_at=self.NOW - 5,
            expires_at=self.NOW + 300 if expires_at is None else expires_at,
            arguments=arguments,
        )

    def _make_agent(
        self,
        agent_id: str,
        *,
        granted_tools: tuple[str, ...],
        tool_name: str,
        arguments: dict,
        with_authorization: bool = True,
        expires_at: int | None = None,
    ):
        lease = self._make_lease(agent_id, granted_tools)
        execution = self._make_execution(lease, f"op-{agent_id}-{tool_name}")
        adapter = OnlineBudgetExecutionAdapter(
            client=self._client(),
            issuer_public_key=self.issuer_key.public_key(),
            global_budget_id=self.BUDGET_ID,
            global_quota_limit=20,
            coordinator_id=self.COORDINATOR_ID,
            receipt_cache_path=self.root / f"gateway-cache-{agent_id}.sqlite3",
        )
        adapter.bind_lease(execution, lease)
        authorization = (
            self._make_authorization(
                lease,
                execution,
                tool_name=tool_name,
                arguments=arguments,
                expires_at=expires_at,
            )
            if with_authorization
            else None
        )
        runtime = AgentToolRuntime(
            gateway_adapter=adapter,
            executor=self.executor,
            online_lease_grant=lease,
            execution_grant=execution,
            executor_id=self.EXECUTOR_ID,
            executor_authorization=authorization,
            proof_gate=_proof_gate(1),
        )
        return {
            "lease": lease,
            "execution": execution,
            "adapter": adapter,
            "authorization": authorization,
            "runtime": runtime,
        }

    def _used(self) -> int:
        return self.coordinator.assert_invariants()["global_used_count"]

    def _lease_usage(self) -> dict[str, int]:
        conn = sqlite3.connect(str(self.root / "coordinator.sqlite3"))
        try:
            return {
                row[0]: int(row[1])
                for row in conn.execute(
                    "SELECT lease_id, used_count FROM leases"
                ).fetchall()
            }
        finally:
            conn.close()

    def _agent_a(self, tool_name="invoice_review", arguments=None, **kwargs):
        arguments = arguments or {"invoice_id": "INV-A"}
        return self._make_agent(
            self.AGENT_A,
            granted_tools=("invoice_review",),
            tool_name=tool_name,
            arguments=arguments,
            **kwargs,
        )

    def _agent_b(self, tool_name="invoice_review", arguments=None, **kwargs):
        arguments = arguments or {"invoice_id": "INV-B"}
        return self._make_agent(
            self.AGENT_B,
            granted_tools=("invoice_review",),
            tool_name=tool_name,
            arguments=arguments,
            **kwargs,
        )

    # --- positive path ---------------------------------------------------------

    def test_both_agents_execute_through_real_runtime(self):
        agent_a = self._agent_a()
        agent_b = self._agent_b()

        receipt_a = agent_a["runtime"].run_tool_call(
            tool_name="invoice_review", arguments={"invoice_id": "INV-A"},
            proof_bundle=_proof_bundle({"invoice_id": "INV-A"}, 1),
        )
        receipt_b = agent_b["runtime"].run_tool_call(
            tool_name="invoice_review", arguments={"invoice_id": "INV-B"},
            proof_bundle=_proof_bundle({"invoice_id": "INV-B"}, 1, "agent-b"),
        )

        self.assertEqual(receipt_a["payload"]["status"], "SUCCEEDED")
        self.assertEqual(receipt_b["payload"]["status"], "SUCCEEDED")
        self.assertEqual(
            self.dispatches,
            [("invoice_review", "INV-A"), ("invoice_review", "INV-B")],
        )
        self.assertEqual(self._used(), 2)
        receipt_record = agent_a["adapter"].coordinator_receipt_for_operation(
            agent_a["execution"]["operation_id"]
        )
        self.assertIsNotNone(receipt_record)
        self.assertEqual(
            receipt_record["payload"]["lease_id"], agent_a["lease"].lease_id
        )
        self.assertIsNone(
            agent_a["adapter"].coordinator_receipt_for_operation(
                agent_b["execution"]["operation_id"]
            )
        )
        self.assertIsNone(
            agent_b["adapter"].coordinator_receipt_for_operation(
                agent_a["execution"]["operation_id"]
            )
        )

    def test_same_arguments_do_not_imply_same_identity(self):
        arguments = {"invoice_id": "INV-SHARED"}
        agent_a = self._agent_a(arguments=arguments)
        agent_b = self._agent_b(tool_name="invoice_review", arguments=arguments)

        receipt_a = agent_a["runtime"].run_tool_call(
            tool_name="invoice_review", arguments=arguments,
            proof_bundle=_proof_bundle(arguments, 1),
        )
        receipt_b = agent_b["runtime"].run_tool_call(
            tool_name="invoice_review", arguments=arguments,
            proof_bundle=_proof_bundle(arguments, 1, "agent-b"),
        )

        self.assertEqual(receipt_a["payload"]["status"], "SUCCEEDED")
        self.assertEqual(receipt_b["payload"]["status"], "SUCCEEDED")
        self.assertEqual(len(self.dispatches), 2)
        self.assertEqual(self._used(), 2)
        self.assertNotEqual(
            receipt_a["payload"]["binding_digest"],
            receipt_b["payload"]["binding_digest"],
        )
        request_a = agent_a["adapter"].coordinator_receipt_for_operation(
            agent_a["execution"]["operation_id"]
        )["payload"]["request_digest"]
        request_b = agent_b["adapter"].coordinator_receipt_for_operation(
            agent_b["execution"]["operation_id"]
        )["payload"]["request_digest"]
        self.assertNotEqual(request_a, request_b)

    # --- negative paths --------------------------------------------------------

    def test_agent_a_cannot_use_agent_b_authorization(self):
        agent_a = self._agent_a()
        agent_b = self._agent_b(tool_name="invoice_review",
                                arguments={"invoice_id": "INV-A"})
        runtime = AgentToolRuntime(
            gateway_adapter=agent_a["adapter"],
            executor=self.executor,
            online_lease_grant=agent_a["lease"],
            execution_grant=agent_a["execution"],
            executor_id=self.EXECUTOR_ID,
            executor_authorization=agent_b["authorization"],
            proof_gate=_proof_gate(1),
        )
        with self.assertRaises(ToolExecutionDenied):
            runtime.run_tool_call(
                tool_name="invoice_review", arguments={"invoice_id": "INV-A"},
                proof_bundle=_proof_bundle({"invoice_id": "INV-A"}, 1),
            )
        self.assertEqual(self._used(), 0)
        self.assertEqual(self.dispatches, [])

    def test_agent_a_cannot_use_agent_b_lease_and_grant(self):
        agent_a = self._agent_a()
        agent_b = self._agent_b()
        runtime = AgentToolRuntime(
            gateway_adapter=agent_a["adapter"],
            executor=self.executor,
            online_lease_grant=agent_b["lease"],
            execution_grant=agent_b["execution"],
            executor_id=self.EXECUTOR_ID,
            executor_authorization=agent_a["authorization"],
            proof_gate=_proof_gate(1),
        )
        with self.assertRaises(ToolExecutionDenied):
            runtime.run_tool_call(
                tool_name="invoice_review", arguments={"invoice_id": "INV-A"},
                proof_bundle=_proof_bundle({"invoice_id": "INV-A"}, 1, "agent-b"),
            )
        self.assertEqual(self._used(), 0)
        self.assertEqual(self.dispatches, [])

    def test_agent_a_with_agent_b_execution_grant_is_denied_before_budget(self):
        agent_a = self._agent_a()
        agent_b = self._agent_b()
        runtime = AgentToolRuntime(
            gateway_adapter=agent_a["adapter"],
            executor=self.executor,
            online_lease_grant=agent_a["lease"],
            execution_grant=agent_b["execution"],
            executor_id=self.EXECUTOR_ID,
            executor_authorization=agent_a["authorization"],
            proof_gate=_proof_gate(1),
        )
        with self.assertRaises(ToolExecutionDenied):
            runtime.run_tool_call(
                tool_name="invoice_review", arguments={"invoice_id": "INV-A"},
                proof_bundle=_proof_bundle({"invoice_id": "INV-A"}, 1, "agent-b"),
            )
        self.assertEqual(self._used(), 0)
        self.assertEqual(self.dispatches, [])
        usage = self._lease_usage()
        self.assertEqual(usage[f"lease-{self.AGENT_A}"], 0)
        self.assertEqual(usage[f"lease-{self.AGENT_B}"], 0)

    def test_agent_a_requesting_unauthorized_tool_is_denied_before_dispatch(self):
        agent_a = self._agent_a()
        runtime = AgentToolRuntime(
            gateway_adapter=agent_a["adapter"],
            executor=self.legacy_executor,
            online_lease_grant=agent_a["lease"],
            execution_grant=agent_a["execution"],
            executor_id=self.EXECUTOR_ID,
            proof_gate=_proof_gate(1),
        )
        with self.assertRaises(ToolExecutionDenied):
            runtime.run_tool_call(
                tool_name="ledger_write", arguments={"invoice_id": "INV-A"},
                proof_bundle=_proof_bundle({"invoice_id": "INV-A"}, 1),
            )
        self.assertEqual(self._used(), 0)
        self.assertEqual(self.dispatches, [])

    def test_tampered_authorization_signature_is_denied(self):
        agent_a = self._agent_a()
        authorization = agent_a["authorization"]
        tampered = ExecutorAuthorization(
            payload=dict(authorization.payload),
            signature_b64="A" * len(authorization.signature_b64),
        )
        runtime = AgentToolRuntime(
            gateway_adapter=agent_a["adapter"],
            executor=self.executor,
            online_lease_grant=agent_a["lease"],
            execution_grant=agent_a["execution"],
            executor_id=self.EXECUTOR_ID,
            executor_authorization=tampered,
            proof_gate=_proof_gate(1),
        )
        with self.assertRaises(ToolExecutionDenied):
            runtime.run_tool_call(
                tool_name="invoice_review", arguments={"invoice_id": "INV-A"},
                proof_bundle=_proof_bundle({"invoice_id": "INV-A"}, 1),
            )
        self.assertEqual(self._used(), 0)
        self.assertEqual(self.dispatches, [])

    def test_expired_authorization_is_denied(self):
        agent_a = self._agent_a(expires_at=self.NOW - 1)
        with self.assertRaises(ToolExecutionDenied):
            agent_a["runtime"].run_tool_call(
                tool_name="invoice_review", arguments={"invoice_id": "INV-A"},
                proof_bundle=_proof_bundle({"invoice_id": "INV-A"}, 1),
            )
        self.assertEqual(self._used(), 0)
        self.assertEqual(self.dispatches, [])

    def test_agent_a_authorization_cannot_authorize_agent_b(self):
        agent_a = self._agent_a()
        agent_b = self._agent_b(tool_name="invoice_review",
                                arguments={"invoice_id": "INV-A"})
        runtime = AgentToolRuntime(
            gateway_adapter=agent_b["adapter"],
            executor=self.executor,
            online_lease_grant=agent_b["lease"],
            execution_grant=agent_b["execution"],
            executor_id=self.EXECUTOR_ID,
            executor_authorization=agent_a["authorization"],
            proof_gate=_proof_gate(1),
        )
        with self.assertRaises(ToolExecutionDenied):
            runtime.run_tool_call(
                tool_name="invoice_review", arguments={"invoice_id": "INV-A"},
                proof_bundle=_proof_bundle({"invoice_id": "INV-A"}, 1, "agent-b"),
            )
        self.assertEqual(self._used(), 0)
        self.assertEqual(self.dispatches, [])

    # --- state isolation -------------------------------------------------------

    def test_operations_leases_and_budgets_are_isolated(self):
        agent_a = self._agent_a()
        agent_b = self._agent_b()

        agent_a["runtime"].run_tool_call(
            tool_name="invoice_review", arguments={"invoice_id": "INV-A"},
            proof_bundle=_proof_bundle({"invoice_id": "INV-A"}, 1),
        )
        self.assertEqual(self._used(), 1)
        usage_after_a = self._lease_usage()
        self.assertEqual(usage_after_a[f"lease-{self.AGENT_A}"], 1)
        self.assertEqual(usage_after_a[f"lease-{self.AGENT_B}"], 0)

        agent_b["runtime"].run_tool_call(
            tool_name="invoice_review", arguments={"invoice_id": "INV-B"},
            proof_bundle=_proof_bundle({"invoice_id": "INV-B"}, 1, "agent-b"),
        )
        usage = self._lease_usage()
        self.assertEqual(usage[f"lease-{self.AGENT_A}"], 1)
        self.assertEqual(usage[f"lease-{self.AGENT_B}"], 1)
        self.assertEqual(self._used(), 2)

        self.assertNotEqual(
            agent_a["execution"]["operation_id"],
            agent_b["execution"]["operation_id"],
        )
        self.assertEqual(agent_a["lease"].subject_id, self.AGENT_A)
        self.assertEqual(agent_b["lease"].subject_id, self.AGENT_B)
        self.assertEqual(agent_a["execution"]["subject_id"], self.AGENT_A)
        self.assertEqual(agent_b["execution"]["subject_id"], self.AGENT_B)

        replay = AgentToolRuntime(
            gateway_adapter=agent_b["adapter"],
            executor=self.executor,
            online_lease_grant=agent_b["lease"],
            execution_grant=agent_b["execution"],
            executor_id=self.EXECUTOR_ID,
            executor_authorization=agent_a["authorization"],
            proof_gate=_proof_gate(1),
        )
        with self.assertRaises(ToolExecutionDenied):
            replay.run_tool_call(
                tool_name="invoice_review", arguments={"invoice_id": "INV-A"},
                proof_bundle=_proof_bundle({"invoice_id": "INV-A"}, 1, "agent-b"),
            )
        self.assertEqual(self._used(), 2)
        self.assertEqual(self._lease_usage()[f"lease-{self.AGENT_B}"], 1)
        self.assertEqual(len(self.dispatches), 2)


if __name__ == "__main__":
    unittest.main()
