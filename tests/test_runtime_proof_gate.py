"""I1.3-C-004-002: Runtime Proof Gate integration tests.

The gate runs inside the real ``AgentToolRuntime`` path before executor
authorization, budget admission and tool dispatch. Proof verification is
delegated to a ``ProofCliRunner``-compatible verifier interface; these tests
use a fake verifier plus real C-004-001 commitment helpers. No test key or
fixture generated here is a production key.
"""

from __future__ import annotations

import sys
import types
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from online_budget.agent_runtime import (  # noqa: E402
    AgentToolRuntime,
    RuntimeAllocationAdmission,
    RuntimeProofGate,
    terminal_arguments_commit,
)
from online_budget.executor import ToolExecutionDenied  # noqa: E402
from online_budget.runtime_commitments import (  # noqa: E402
    terminal_exec_agent_commit,
    terminal_resource_commit,
)
from online_budget.tool_binding import arguments_digest  # noqa: E402

VK_SET_ID = "vk-main-rauth17-v1"
SUBJECT_ID = "agent-b12"
RESOURCE_ID = "resource-001"
REQUESTED_COST = 1
TOOL_NAME = "invoice_review"
ARGUMENTS = {"invoice_id": "INV-100"}
OPERATION_ID = "op-1"

EXECUTION_GRANT = {
    "version": 2,
    "operation_id": OPERATION_ID,
    "subject_id": SUBJECT_ID,
    "quota_limit": 10,
}


class FakeLease:
    global_budget_id = "budget-1"
    lease_id = "lease-1"
    context_digest = "sha256:" + "b" * 64

    @property
    def grant_digest(self) -> str:
        return "sha256:" + "c" * 64


class FakeExecutor:
    authorization_policy = "none"

    def __init__(self) -> None:
        self.registry = types.SimpleNamespace(
            schema_hash=lambda name: "sha256:" + "d" * 64
        )
        self.prepared: list[dict] = []
        self.executed: list[dict] = []

    def clock(self) -> int:
        return 1_700_000_000

    def prepare_tool_call(self, **kwargs):
        self.prepared.append(kwargs)
        return kwargs["arguments"]

    def execute(self, **kwargs):
        self.executed.append(kwargs)
        return {"payload": {"status": "SUCCEEDED"}}


class FakeGateway:
    def __init__(self) -> None:
        self.client = types.SimpleNamespace(gateway_id="gateway-1")
        self.coordinator_id = "coordinator-1"
        self.consumed: list[str] = []
        self.allocations: list[dict] = []
        self.receipt = object()

    def consume_for_grant(self, execution_grant, *, operation_id, request_digest) -> None:
        self.consumed.append(operation_id)

    def consume_with_allocation(
        self,
        execution_grant,
        *,
        operation_id,
        request_digest,
        resource_root_id,
        scope_id,
        amount,
    ) -> None:
        self.allocations.append(
            {
                "operation_id": operation_id,
                "resource_root_id": resource_root_id,
                "scope_id": scope_id,
                "amount": amount,
            }
        )

    def coordinator_receipt_for_operation(self, operation_id):
        if self.consumed or self.allocations:
            return self.receipt
        return None


class FakeVerifier:
    def __init__(self, outcome: str = "VALID", error: Exception | None = None) -> None:
        self.outcome = outcome
        self.error = error
        self.calls: list[tuple[dict, str]] = []

    def verify(self, payload, request_id):
        self.calls.append((payload, request_id))
        if self.error is not None:
            raise self.error
        return types.SimpleNamespace(outcome=self.outcome)


def _wire_fr(commitment: bytes) -> str:
    """Encode a Runtime big-endian commitment as CLI canonical little-endian hex."""
    return commitment[::-1].hex()


def build_payload(
    *,
    vk_set_id: str = VK_SET_ID,
    subject_id: str = SUBJECT_ID,
    resource_id: str = RESOURCE_ID,
    requested_cost: int = REQUESTED_COST,
) -> dict:
    return {
        "authorization_request_id": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        "vk_set_id": vk_set_id,
        "resource_edge_root_id": "bbbbbbbb-bbbb-4bbb-8bbb-" + "b" * 12,
        "o2_proof": "ZmFrZS1vMi1wcm9vZg==",
        "r_auth_proof": "ZmFrZS1yLWF1dGgtcHJvb2Y=",
        "b318_proof": "ZmFrZS1iMzE4LXByb29m",
        "o2_public_inputs": {"approval_tag": "0" * 64},
        "b318_public_inputs": {"expected_allocation_state_commit": "0" * 64},
        "r_auth_public_inputs": {
            "terminal_arguments_commit": _wire_fr(
                terminal_arguments_commit(arguments_digest(ARGUMENTS))
            ),
            "terminal_requested_cost": _wire_fr(requested_cost.to_bytes(32, "big")),
            "terminal_exec_agent_commit": _wire_fr(terminal_exec_agent_commit(subject_id)),
            "terminal_resource_commit": _wire_fr(terminal_resource_commit(resource_id)),
        },
    }


class RuntimeProofGateTests(unittest.TestCase):
    def make_runtime(
        self, verifier: FakeVerifier, allocation_admission=None, requested_cost=REQUESTED_COST
    ):
        gateway = FakeGateway()
        executor = FakeExecutor()
        gate = RuntimeProofGate(
            verifier=verifier,
            resource_id=RESOURCE_ID,
            requested_cost=requested_cost,
            vk_set_id=VK_SET_ID,
        )
        runtime = AgentToolRuntime(
            gateway_adapter=gateway,
            executor=executor,
            online_lease_grant=FakeLease(),
            execution_grant=EXECUTION_GRANT,
            executor_id="executor-1",
            allocation_admission=allocation_admission,
            proof_gate=gate,
        )
        return runtime, gateway, executor

    def assert_rejected_without_side_effects(self, runtime, gateway, executor, payload):
        with self.assertRaises(ToolExecutionDenied):
            runtime.run_tool_call(
                tool_name=TOOL_NAME, arguments=ARGUMENTS, proof_bundle=payload
            )
        self.assertEqual(gateway.consumed, [])
        self.assertEqual(executor.prepared, [])
        self.assertEqual(executor.executed, [])

    def test_valid_bundle_passes_gate_then_budget_and_execution(self) -> None:
        verifier = FakeVerifier("VALID")
        runtime, gateway, executor = self.make_runtime(verifier)

        result = runtime.run_tool_call(
            tool_name=TOOL_NAME, arguments=ARGUMENTS, proof_bundle=build_payload()
        )

        self.assertEqual(result["payload"]["status"], "SUCCEEDED")
        self.assertEqual(gateway.consumed, [OPERATION_ID])
        self.assertEqual(len(executor.prepared), 1)
        self.assertEqual(len(executor.executed), 1)
        self.assertEqual(len(verifier.calls), 1)
        self.assertEqual(verifier.calls[0][1], OPERATION_ID)

    def test_arguments_commit_mismatch_is_rejected(self) -> None:
        verifier = FakeVerifier("VALID")
        runtime, gateway, executor = self.make_runtime(verifier)
        payload = build_payload()
        payload["r_auth_public_inputs"]["terminal_arguments_commit"] = _wire_fr(
            terminal_arguments_commit(arguments_digest({"invoice_id": "INV-999"}))
        )
        self.assert_rejected_without_side_effects(runtime, gateway, executor, payload)
        self.assertEqual(verifier.calls, [])

    def test_requested_cost_mismatch_is_rejected(self) -> None:
        verifier = FakeVerifier("VALID")
        runtime, gateway, executor = self.make_runtime(verifier)
        payload = build_payload()
        payload["r_auth_public_inputs"]["terminal_requested_cost"] = _wire_fr(
            (REQUESTED_COST + 1).to_bytes(32, "big")
        )
        self.assert_rejected_without_side_effects(runtime, gateway, executor, payload)
        self.assertEqual(verifier.calls, [])

    def test_agent_commit_mismatch_is_rejected(self) -> None:
        verifier = FakeVerifier("VALID")
        runtime, gateway, executor = self.make_runtime(verifier)
        payload = build_payload()
        payload["r_auth_public_inputs"]["terminal_exec_agent_commit"] = _wire_fr(
            terminal_exec_agent_commit("agent-attacker")
        )
        self.assert_rejected_without_side_effects(runtime, gateway, executor, payload)
        self.assertEqual(verifier.calls, [])

    def test_resource_commit_mismatch_is_rejected(self) -> None:
        verifier = FakeVerifier("VALID")
        runtime, gateway, executor = self.make_runtime(verifier)
        payload = build_payload()
        payload["r_auth_public_inputs"]["terminal_resource_commit"] = _wire_fr(
            terminal_resource_commit("resource-002")
        )
        self.assert_rejected_without_side_effects(runtime, gateway, executor, payload)
        self.assertEqual(verifier.calls, [])

    def test_noncanonical_or_uppercase_fr_is_rejected(self) -> None:
        verifier = FakeVerifier("VALID")
        runtime, gateway, executor = self.make_runtime(verifier)
        payload = build_payload()
        payload["r_auth_public_inputs"]["terminal_exec_agent_commit"] = _wire_fr(
            terminal_exec_agent_commit(SUBJECT_ID)
        ).upper()
        self.assert_rejected_without_side_effects(runtime, gateway, executor, payload)
        self.assertEqual(verifier.calls, [])

    def test_every_non_valid_proof_outcome_is_rejected(self) -> None:
        for outcome in (
            "PROOF_INVALID",
            "ROOT_UNTRUSTED",
            "UNKNOWN_VK_SET",
            "WIRE_ERROR",
        ):
            with self.subTest(outcome=outcome):
                verifier = FakeVerifier(outcome)
                runtime, gateway, executor = self.make_runtime(verifier)
                self.assert_rejected_without_side_effects(
                    runtime, gateway, executor, build_payload()
                )
                self.assertEqual(len(verifier.calls), 1)

    def test_verifier_exception_is_rejected(self) -> None:
        verifier = FakeVerifier(error=RuntimeError("adapter crashed"))
        runtime, gateway, executor = self.make_runtime(verifier)
        self.assert_rejected_without_side_effects(
            runtime, gateway, executor, build_payload()
        )

    def test_wrong_vk_set_is_rejected_before_verification(self) -> None:
        verifier = FakeVerifier("VALID")
        runtime, gateway, executor = self.make_runtime(verifier)
        payload = build_payload(vk_set_id="vk-main")
        self.assert_rejected_without_side_effects(runtime, gateway, executor, payload)
        self.assertEqual(verifier.calls, [])

    def test_missing_or_malformed_bundle_is_rejected(self) -> None:
        verifier = FakeVerifier("VALID")
        runtime, gateway, executor = self.make_runtime(verifier)
        for payload in (None, "not-an-object", {}, {"vk_set_id": VK_SET_ID}):
            with self.subTest(payload=repr(payload)):
                self.assert_rejected_without_side_effects(
                    runtime, gateway, executor, payload
                )
        self.assertEqual(verifier.calls, [])

    def test_forged_agent_identity_cannot_change_trusted_subject(self) -> None:
        verifier = FakeVerifier("VALID")
        runtime, gateway, executor = self.make_runtime(verifier)
        # A frontend tries to swap in its own identity/resource both in the
        # arguments and in the R_auth public inputs.
        forged_arguments = {
            "invoice_id": "INV-100",
            "agent_id": "agent-attacker",
            "resource_id": "resource-forged",
        }
        payload = build_payload(subject_id="agent-attacker")
        payload["agent_id"] = "agent-attacker"
        payload["resource_id"] = "resource-forged"
        with self.assertRaises(ToolExecutionDenied):
            runtime.run_tool_call(
                tool_name=TOOL_NAME,
                arguments=forged_arguments,
                proof_bundle=payload,
            )
        self.assertEqual(gateway.consumed, [])
        self.assertEqual(executor.prepared, [])
        self.assertEqual(executor.executed, [])
        self.assertEqual(verifier.calls, [])
        # The trusted identity still comes from the Execution Grant.
        self.assertEqual(runtime.execution_grant["subject_id"], SUBJECT_ID)

    def test_execution_grant_without_subject_is_rejected(self) -> None:
        verifier = FakeVerifier("VALID")
        gateway = FakeGateway()
        executor = FakeExecutor()
        gate = RuntimeProofGate(
            verifier=verifier,
            resource_id=RESOURCE_ID,
            requested_cost=REQUESTED_COST,
            vk_set_id=VK_SET_ID,
        )
        runtime = AgentToolRuntime(
            gateway_adapter=gateway,
            executor=executor,
            online_lease_grant=FakeLease(),
            execution_grant={"operation_id": OPERATION_ID},
            executor_id="executor-1",
            proof_gate=gate,
        )
        self.assert_rejected_without_side_effects(
            runtime, gateway, executor, build_payload()
        )
        self.assertEqual(verifier.calls, [])


    def test_runtime_without_proof_gate_cannot_be_created(self) -> None:
        gateway = FakeGateway()
        executor = FakeExecutor()
        with self.assertRaises(TypeError):
            AgentToolRuntime(
                gateway_adapter=gateway,
                executor=executor,
                online_lease_grant=FakeLease(),
                execution_grant=EXECUTION_GRANT,
                executor_id="executor-1",
            )
        with self.assertRaises(ValueError):
            AgentToolRuntime(
                gateway_adapter=gateway,
                executor=executor,
                online_lease_grant=FakeLease(),
                execution_grant=EXECUTION_GRANT,
                executor_id="executor-1",
                proof_gate=None,
            )

    def test_requested_cost_must_equal_allocation_amount(self) -> None:
        allocation_amount = 2
        allocation = RuntimeAllocationAdmission(
            resource_root_id="root-1", scope_id="scope-1", amount=allocation_amount
        )
        verifier = FakeVerifier("VALID")
        runtime, gateway, executor = self.make_runtime(
            verifier,
            allocation_admission=allocation,
            requested_cost=allocation_amount,
        )
        result = runtime.run_tool_call(
            tool_name=TOOL_NAME,
            arguments=ARGUMENTS,
            proof_bundle=build_payload(requested_cost=allocation_amount),
        )
        self.assertEqual(result["payload"]["status"], "SUCCEEDED")
        self.assertEqual(
            gateway.allocations,
            [
                {
                    "operation_id": OPERATION_ID,
                    "resource_root_id": "root-1",
                    "scope_id": "scope-1",
                    "amount": allocation_amount,
                }
            ],
        )
        self.assertEqual(gateway.consumed, [])
        self.assertEqual(len(executor.executed), 1)

    def test_mismatched_requested_cost_blocks_runtime_creation(self) -> None:
        allocation = RuntimeAllocationAdmission(
            resource_root_id="root-1", scope_id="scope-1", amount=REQUESTED_COST
        )
        verifier = FakeVerifier("VALID")
        gateway = FakeGateway()
        executor = FakeExecutor()
        with self.assertRaises(ValueError):
            AgentToolRuntime(
                gateway_adapter=gateway,
                executor=executor,
                online_lease_grant=FakeLease(),
                execution_grant=EXECUTION_GRANT,
                executor_id="executor-1",
                allocation_admission=allocation,
                proof_gate=RuntimeProofGate(
                    verifier=verifier,
                    resource_id=RESOURCE_ID,
                    requested_cost=REQUESTED_COST + 1,
                    vk_set_id=VK_SET_ID,
                ),
            )
        self.assertEqual(verifier.calls, [])
        self.assertEqual(gateway.consumed, [])
        self.assertEqual(gateway.allocations, [])
        self.assertEqual(executor.prepared, [])
        self.assertEqual(executor.executed, [])

    def test_plain_budget_requires_unit_cost(self) -> None:
        verifier = FakeVerifier("VALID")
        runtime, gateway, executor = self.make_runtime(verifier)
        result = runtime.run_tool_call(
            tool_name=TOOL_NAME, arguments=ARGUMENTS, proof_bundle=build_payload()
        )
        self.assertEqual(result["payload"]["status"], "SUCCEEDED")
        self.assertEqual(gateway.consumed, [OPERATION_ID])
        self.assertEqual(gateway.allocations, [])
        self.assertEqual(len(executor.executed), 1)

    def test_plain_budget_rejects_non_unit_cost(self) -> None:
        for cost in (2, 0, -1, True, "1", None):
            with self.subTest(cost=repr(cost)):
                verifier = FakeVerifier("VALID")
                gateway = FakeGateway()
                executor = FakeExecutor()
                with self.assertRaises(ValueError):
                    AgentToolRuntime(
                        gateway_adapter=gateway,
                        executor=executor,
                        online_lease_grant=FakeLease(),
                        execution_grant=EXECUTION_GRANT,
                        executor_id="executor-1",
                        proof_gate=RuntimeProofGate(
                            verifier=verifier,
                            resource_id=RESOURCE_ID,
                            requested_cost=cost,
                            vk_set_id=VK_SET_ID,
                        ),
                    )
                self.assertEqual(verifier.calls, [])
                self.assertEqual(gateway.consumed, [])
                self.assertEqual(gateway.allocations, [])
                self.assertEqual(executor.prepared, [])
                self.assertEqual(executor.executed, [])

    def test_invalid_allocation_amount_is_rejected(self) -> None:
        for amount in (0, -1, True, "2", None):
            with self.subTest(amount=repr(amount)):
                with self.assertRaises(ValueError):
                    RuntimeAllocationAdmission(
                        resource_root_id="root-1", scope_id="scope-1", amount=amount
                    )

    def test_gate_runs_for_every_successful_tool_call(self) -> None:
        verifier = FakeVerifier("VALID")
        runtime, gateway, executor = self.make_runtime(verifier)
        runtime.run_tool_call(
            tool_name=TOOL_NAME, arguments=ARGUMENTS, proof_bundle=build_payload()
        )
        runtime.run_tool_call(
            tool_name=TOOL_NAME, arguments=ARGUMENTS, proof_bundle=build_payload()
        )
        self.assertEqual(len(verifier.calls), 2)
        self.assertEqual(len(executor.prepared), 2)
        self.assertEqual(len(executor.executed), 2)

    def test_second_call_without_bundle_is_rejected(self) -> None:
        verifier = FakeVerifier("VALID")
        runtime, gateway, executor = self.make_runtime(verifier)
        runtime.run_tool_call(
            tool_name=TOOL_NAME, arguments=ARGUMENTS, proof_bundle=build_payload()
        )
        with self.assertRaises(ToolExecutionDenied):
            runtime.run_tool_call(tool_name=TOOL_NAME, arguments=ARGUMENTS)
        self.assertEqual(len(verifier.calls), 1)
        self.assertEqual(len(executor.executed), 1)


class RuntimeRootIdGateTests(unittest.TestCase):
    """PAPER-M1.1: trusted Runtime Root ID is checked before the proof CLI."""

    ROOT = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
    OTHER = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"

    def _runtime(self, verifier, *, trusted_root=ROOT, allocation_admission=None):
        gate = RuntimeProofGate(
            verifier=verifier,
            resource_id=RESOURCE_ID,
            requested_cost=REQUESTED_COST,
            vk_set_id=VK_SET_ID,
            trusted_root_id=trusted_root,
        )
        runtime = AgentToolRuntime(
            gateway_adapter=FakeGateway(),
            executor=FakeExecutor(),
            online_lease_grant=FakeLease(),
            execution_grant=EXECUTION_GRANT,
            executor_id="executor-1",
            allocation_admission=allocation_admission,
            proof_gate=gate,
        )
        return runtime, runtime.gateway_adapter, runtime.executor

    def test_matching_root_reaches_verifier(self):
        verifier = FakeVerifier()
        runtime, gateway, executor = self._runtime(verifier)
        runtime.run_tool_call(
            tool_name=TOOL_NAME, arguments=ARGUMENTS, proof_bundle=build_payload()
        )
        self.assertEqual(len(verifier.calls), 1)
        self.assertEqual(len(gateway.allocations), 0)
        self.assertEqual(len(gateway.consumed), 1)
        self.assertEqual(len(executor.executed), 1)

    def test_proof_root_mismatch_rejected_before_verifier_and_budget(self):
        verifier = FakeVerifier()
        runtime, gateway, executor = self._runtime(verifier)
        payload = build_payload()
        payload["resource_edge_root_id"] = self.OTHER
        with self.assertRaises(ToolExecutionDenied):
            runtime.run_tool_call(
                tool_name=TOOL_NAME, arguments=ARGUMENTS, proof_bundle=payload
            )
        self.assertEqual(verifier.calls, [])
        self.assertEqual(gateway.consumed, [])
        self.assertEqual(executor.prepared, [])
        self.assertEqual(executor.executed, [])

    def test_missing_invalid_and_non_uuid_root_are_rejected(self):
        for value in (None, "", "not-a-uuid"):
            with self.subTest(value=value):
                verifier = FakeVerifier()
                runtime, _, _ = self._runtime(verifier)
                payload = build_payload()
                if value is None:
                    payload.pop("resource_edge_root_id")
                else:
                    payload["resource_edge_root_id"] = value
                with self.assertRaises(ToolExecutionDenied):
                    runtime.run_tool_call(
                        tool_name=TOOL_NAME, arguments=ARGUMENTS, proof_bundle=payload
                    )
                self.assertEqual(verifier.calls, [])

    def test_allocation_root_must_equal_gate_root(self):
        verifier = FakeVerifier()
        admission = RuntimeAllocationAdmission(
            resource_root_id=self.OTHER, scope_id="scope-1", amount=REQUESTED_COST
        )
        with self.assertRaises(ValueError):
            self._runtime(verifier, allocation_admission=admission)


if __name__ == "__main__":
    unittest.main()
