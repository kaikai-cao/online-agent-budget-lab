from __future__ import annotations

import hashlib
import uuid
from dataclasses import dataclass
from typing import Any, Mapping

from .adapter import OnlineBudgetExecutionAdapter
from .executor import ToolExecutionDenied, TrustedToolExecutor
from .executor_authorization import (
    ExecutorAuthorization, executor_admission_digest, verify_executor_authorization,
)
from .grants import OnlineLeaseGrant
from .canonical import public_key_bytes
from .runtime_commitments import (
    FR_MODULUS, terminal_exec_agent_commit, terminal_resource_commit,
)
from .tool_binding import ToolCallBinding, build_tool_call_binding, snapshot_arguments


@dataclass(frozen=True)
class RuntimeAllocationAdmission:
    """Trusted deployment-supplied Allocation parameters for this Runtime.

    These values are never read from Planner arguments or tool parameters.
    """

    resource_root_id: str
    scope_id: str
    amount: int

    def __post_init__(self) -> None:
        if not isinstance(self.resource_root_id, str) or not self.resource_root_id.strip():
            raise ValueError("resource_root_id must be a non-empty string")
        if not isinstance(self.scope_id, str) or not self.scope_id.strip():
            raise ValueError("scope_id must be a non-empty string")
        if isinstance(self.amount, bool) or not isinstance(self.amount, int) or self.amount <= 0:
            raise ValueError("amount must be a positive integer")


# ---- I1.3-C-004-002 Runtime Proof Gate -------------------------------------

# R_auth identifier mapping domain (same string as Rust ``DOMAIN_ID``).
_ARGS_COMMIT_DOMAIN = "P2_5_1_ID_V1"


def terminal_arguments_commit(arguments_digest: str) -> bytes:
    """Trusted Runtime Arguments Commitment for the Proof Gate.

    The identifier is the canonical ``sha256:<hex>`` ToolCallBinding arguments
    digest. It is mapped with the B.1 formula
    ``SHA256(domain || 0x00 || identifier_utf8)``, reduced little-endian into
    BLS12-381 ``Fr`` and returned as a 32-byte big-endian canonical Fr.
    ``domain`` is the R_auth identifier domain ``P2_5_1_ID_V1``.
    """

    if (
        not isinstance(arguments_digest, str)
        or len(arguments_digest) != 71
        or not arguments_digest.startswith("sha256:")
        or any(character not in "0123456789abcdef" for character in arguments_digest[7:])
    ):
        raise ValueError(
            "arguments_digest must be a 'sha256:<64 lowercase hex>' digest"
        )
    digest = hashlib.sha256(
        _ARGS_COMMIT_DOMAIN.encode("utf-8")
        + b"\x00"
        + arguments_digest.encode("utf-8")
    ).digest()
    value = int.from_bytes(digest, "little") % FR_MODULUS
    return value.to_bytes(32, "big")


def _canonical_cost_bytes(requested_cost: int) -> bytes:
    if isinstance(requested_cost, bool) or not isinstance(requested_cost, int):
        raise ValueError("requested_cost must be an integer")
    if not 0 < requested_cost < FR_MODULUS:
        raise ValueError("requested_cost is outside the canonical Fr range")
    return requested_cost.to_bytes(32, "big")


def _decode_cli_wire_fr_hex(value: Any, field: str) -> bytes:
    """Decode an official CLI wire Fr field into Runtime big-endian bytes.

    The proof CLI wire codec is the canonical 32-byte **little-endian** Fr
    encoding, while Runtime commitments are canonical 32-byte **big-endian**.
    The Gate therefore validates the wire string, reverses it into the Runtime
    representation and compares that. The original payload is never rewritten,
    because the CLI still consumes the little-endian form.

    A pure byte reversal is not sufficient: the reversed value is still checked
    against the BLS12-381 Fr modulus so non-canonical wire values are rejected.
    """

    if not isinstance(value, str):
        raise ToolExecutionDenied(
            f"Runtime Proof Gate rejected: {field} must be a hexadecimal string"
        )
    if len(value) != 64 or any(character not in "0123456789abcdef" for character in value):
        raise ToolExecutionDenied(
            f"Runtime Proof Gate rejected: {field} must be 64 lowercase hexadecimal characters"
        )
    wire_le = bytes.fromhex(value)
    runtime_be = wire_le[::-1]
    if int.from_bytes(runtime_be, "big") >= FR_MODULUS:
        raise ToolExecutionDenied(
            f"Runtime Proof Gate rejected: {field} is not a canonical Fr value"
        )
    return runtime_be


@dataclass(frozen=True)
class DelegatedAgentIdentity:
    """Trusted PI2/PI7/PI16 values produced by the Runtime delegation preflight.

    All three values are 32-byte big-endian canonical Fr encoded commitments:

    * ``parent_agent_commitment`` (PI7) comes from the verified Registry
      Parent AgentRecord;
    * ``child_agent_commitment`` (PI16) comes from the verified Registry Child
      AgentRecord;
    * ``child_terminal_credential_commitment`` (PI2) comes from the Parent-signed
      ``VerifiedParentDelegationContext.verified_envelope``.

    They must come from those verified structures only, never from the Proof
    Bundle, HTTP request, Web CRUD state, Agent ID string or a delegation digest.
    """

    parent_agent_commitment: bytes
    child_agent_commitment: bytes
    child_terminal_credential_commitment: bytes

    def __post_init__(self) -> None:
        for field in (
            "parent_agent_commitment",
            "child_agent_commitment",
            "child_terminal_credential_commitment",
        ):
            value = getattr(self, field)
            if not isinstance(value, bytes) or len(value) != 32:
                raise ValueError(f"{field} must be exactly 32 bytes")
            if int.from_bytes(value, "big") >= FR_MODULUS:
                raise ValueError(f"{field} must be a canonical BLS12-381 Fr value")


@dataclass(frozen=True)
class RuntimeProofGate:
    """Fail-closed Proof Gate executed before budget admission and dispatch.

    The gate recomputes the four terminal bindings from trusted backend
    context, compares them with the R_auth public inputs at logical positions
    14..17, and only then delegates proof verification to the existing proof
    runtime adapter (``verify(payload, request_id) -> result.outcome``, as
    exposed by ``web.proof_cli.ProofCliRunner``).

    ``requested_cost`` is the trusted per-call cost. When the Runtime is
    configured with ``RuntimeAllocationAdmission``, it must equal the trusted
    ``amount``; the value never comes from a Proof Bundle or frontend field.
    """

    verifier: Any
    resource_id: str
    requested_cost: int
    vk_set_id: str
    trusted_root_id: str | None = None
    delegated_identity: DelegatedAgentIdentity | None = None

    def __post_init__(self) -> None:
        if not callable(getattr(self.verifier, "verify", None)):
            raise ValueError("verifier must expose verify(payload, request_id)")
        if not isinstance(self.resource_id, str) or not self.resource_id:
            raise ValueError("resource_id must be a non-empty string")
        _canonical_cost_bytes(self.requested_cost)
        if not isinstance(self.vk_set_id, str) or not self.vk_set_id:
            raise ValueError("vk_set_id must be a non-empty string")
        if self.trusted_root_id is not None:
            if not isinstance(self.trusted_root_id, str) or not self.trusted_root_id:
                raise ValueError("trusted_root_id must be a non-empty string")
            try:
                uuid.UUID(self.trusted_root_id)
            except (ValueError, AttributeError, TypeError):
                raise ValueError("trusted_root_id must be a UUID") from None
        if self.delegated_identity is not None and not isinstance(
            self.delegated_identity, DelegatedAgentIdentity
        ):
            raise ValueError("delegated_identity must be DelegatedAgentIdentity or None")

    def enforce(
        self,
        *,
        payload: Any,
        request_id: str,
        subject_id: str,
        arguments_digest: str,
    ) -> None:
        """Reject unless proofs verify and all four terminal bindings match."""

        if not isinstance(payload, Mapping):
            raise ToolExecutionDenied(
                "Runtime Proof Gate rejected: proof bundle is missing or not an object"
            )
        if not isinstance(request_id, str) or not request_id:
            raise ToolExecutionDenied(
                "Runtime Proof Gate rejected: authorization request id is unavailable"
            )
        self._check_root_id(payload)
        if payload.get("vk_set_id") != self.vk_set_id:
            raise ToolExecutionDenied(
                "Runtime Proof Gate rejected: vk_set_id is not the pinned Runtime VK set"
            )
        r_auth_inputs = payload.get("r_auth_public_inputs")
        if not isinstance(r_auth_inputs, Mapping):
            raise ToolExecutionDenied(
                "Runtime Proof Gate rejected: R_auth public inputs are missing"
            )
        try:
            expected = {
                "terminal_arguments_commit": terminal_arguments_commit(arguments_digest),
                "terminal_requested_cost": _canonical_cost_bytes(self.requested_cost),
                "terminal_exec_agent_commit": terminal_exec_agent_commit(subject_id),
                "terminal_resource_commit": terminal_resource_commit(self.resource_id),
            }
        except ValueError as exc:
            raise ToolExecutionDenied(
                f"Runtime Proof Gate rejected: trusted binding cannot be derived: {exc}"
            ) from exc

        delegated = self.delegated_identity
        if delegated is not None:
            # PI2: the Proof's terminal credential commitment must equal the
            # Parent-signed Envelope target commitment. The wire value is
            # little-endian and the Envelope value is big-endian canonical Fr.
            actual_pi2 = self._decode_pi(
                r_auth_inputs, "terminal_credential_commitment", "PI2_MISMATCH"
            )
            if actual_pi2 != delegated.child_terminal_credential_commitment:
                raise ToolExecutionDenied(
                    "Runtime Proof Gate rejected: PI2_MISMATCH: "
                    "terminal_credential_commitment does not match the "
                    "Parent-signed Envelope"
                )
            # PI7: direct Parent Agent Commitment from the verified Registry.
            actual_pi7 = self._decode_pi(
                r_auth_inputs, "parent_agent_commit", "PI7_MISMATCH"
            )
            if actual_pi7 != delegated.parent_agent_commitment:
                raise ToolExecutionDenied(
                    "Runtime Proof Gate rejected: PI7_MISMATCH: parent_agent_commit "
                    "does not match the verified Registry Parent AgentRecord"
                )
            # PI16: the Runtime Profile subject must map to the verified Child
            # Agent Commitment; the wire value must equal that same commitment.
            if expected["terminal_exec_agent_commit"] != delegated.child_agent_commitment:
                raise ToolExecutionDenied(
                    "Runtime Proof Gate rejected: PI16_MISMATCH: Runtime Profile "
                    "subject commitment does not match the verified Child AgentRecord"
                )
            expected["terminal_exec_agent_commit"] = delegated.child_agent_commitment

        for field, expected_bytes in expected.items():
            try:
                actual = _decode_cli_wire_fr_hex(r_auth_inputs.get(field), field)
            except ToolExecutionDenied as exc:
                if delegated is not None and field == "terminal_exec_agent_commit":
                    raise ToolExecutionDenied(
                        f"Runtime Proof Gate rejected: PI16_MISMATCH: {exc}"
                    ) from None
                raise
            if actual != expected_bytes:
                if delegated is not None and field == "terminal_exec_agent_commit":
                    raise ToolExecutionDenied(
                        "Runtime Proof Gate rejected: PI16_MISMATCH: "
                        "terminal_exec_agent_commit does not match the verified Child AgentRecord"
                    )
                raise ToolExecutionDenied(
                    f"Runtime Proof Gate rejected: {field} does not match trusted runtime binding"
                )
        try:
            result = self.verifier.verify(dict(payload), request_id)
        except ToolExecutionDenied:
            raise
        except Exception as exc:
            raise ToolExecutionDenied(
                "Runtime Proof Gate rejected: proof verification failed"
            ) from exc
        outcome = getattr(result, "outcome", None)
        if outcome != "VALID":
            raise ToolExecutionDenied(
                f"Runtime Proof Gate rejected: proof verification outcome {outcome}"
            )

    def _decode_pi(
        self, r_auth_inputs: Mapping[str, Any], field: str, code: str
    ) -> bytes:
        """Decode a delegated PI field, mapping wire defects to its stable code."""

        try:
            return _decode_cli_wire_fr_hex(r_auth_inputs.get(field), field)
        except ToolExecutionDenied as exc:
            raise ToolExecutionDenied(
                f"Runtime Proof Gate rejected: {code}: {exc}"
            ) from None

    def _check_root_id(self, payload: Mapping[str, Any]) -> None:
        """Bind the proof bundle to the server-configured Runtime Root ID.

        The check runs before the proof runtime is invoked, so a mismatched
        Root can never reach the official Rust CLI, the Coordinator or the
        Executor. PI13 itself is still verified by that CLI.
        """

        if self.trusted_root_id is None:
            return
        supplied = payload.get("resource_edge_root_id")
        if not isinstance(supplied, str) or not supplied:
            raise ToolExecutionDenied(
                "Runtime Proof Gate rejected: proof bundle resource_edge_root_id is missing"
            )
        try:
            canonical = str(uuid.UUID(supplied))
        except (ValueError, AttributeError, TypeError):
            raise ToolExecutionDenied(
                "Runtime Proof Gate rejected: proof bundle resource_edge_root_id is not a UUID"
            ) from None
        if canonical != str(uuid.UUID(self.trusted_root_id)):
            raise ToolExecutionDenied(
                "Runtime Proof Gate rejected: proof bundle resource_edge_root_id does not match trusted Runtime Root"
            )


@dataclass(frozen=True)
class RuntimeLifecycleHooks:
    """Optional callbacks fired at the real external-effect boundaries.

    Every field defaults to ``None``: an AgentToolRuntime created without hooks
    keeps its exact prior behaviour. Hooks are injected only by the Web state
    machine, which persists intent/evidence at the precise consume/dispatch
    boundary. Hooks must not raise on the success path in a way that changes
    safety semantics; failures are the caller's responsibility to fail closed.
    """

    on_gate_passed: Any = None
    before_budget_request: Any = None
    on_budget_applied: Any = None
    before_dispatch: Any = None
    after_dispatch: Any = None


class AgentToolRuntime:
    """Minimal Planner -> Gateway/Coordinator -> trusted local Executor path.

    The planner input is data only. All identities, grants and execution
    boundaries are supplied by trusted runtime configuration.
    """

    def __init__(self, *, gateway_adapter: OnlineBudgetExecutionAdapter, executor: TrustedToolExecutor,
                 online_lease_grant: OnlineLeaseGrant, execution_grant: Mapping[str, Any], executor_id: str,
                 allocation_admission: RuntimeAllocationAdmission | None = None,
                 executor_authorization: ExecutorAuthorization | Mapping[str, Any] | None = None,
                 proof_gate: RuntimeProofGate,
                 lifecycle: RuntimeLifecycleHooks | None = None,
                 preverified_budget_receipt: Mapping[str, Any] | None = None) -> None:
        if not isinstance(proof_gate, RuntimeProofGate):
            raise ValueError("proof_gate is mandatory for AgentToolRuntime")
        if allocation_admission is None:
            # Plain budget path: consume_for_grant() is a single-operation
            # count, so the trusted per-call cost is exactly one unit.
            if proof_gate.requested_cost != 1:
                raise ValueError(
                    "proof_gate.requested_cost must be 1 without allocation_admission"
                )
        else:
            if not isinstance(allocation_admission, RuntimeAllocationAdmission):
                raise ValueError("allocation_admission must be RuntimeAllocationAdmission")
            if proof_gate.requested_cost != allocation_admission.amount:
                raise ValueError(
                    "proof_gate.requested_cost must equal allocation_admission.amount"
                )
            if (
                proof_gate.trusted_root_id is not None
                and allocation_admission.resource_root_id != proof_gate.trusted_root_id
            ):
                raise ValueError(
                    "allocation_admission.resource_root_id must equal proof_gate.trusted_root_id"
                )
        self.gateway_adapter = gateway_adapter
        self.executor = executor
        self.online_lease_grant = online_lease_grant
        self.execution_grant = dict(execution_grant)
        self.executor_id = executor_id
        self.executor_authorization = executor_authorization
        self.allocation_admission = allocation_admission
        self.proof_gate = proof_gate
        self.lifecycle = lifecycle or RuntimeLifecycleHooks()
        if preverified_budget_receipt is not None and not isinstance(
            preverified_budget_receipt, Mapping
        ):
            raise ValueError("preverified_budget_receipt must be a mapping or None")
        self.preverified_budget_receipt = (
            dict(preverified_budget_receipt)
            if preverified_budget_receipt is not None else None
        )

    def run_tool_call(self, *, tool_name: str, arguments: Mapping[str, Any],
                      proof_bundle: Mapping[str, Any] | None = None,
                      preverified_budget_receipt: Mapping[str, Any] | None = None) -> dict[str, Any]:
        if (
            self.executor.authorization_policy == "authorization_required"
            and self.executor_authorization is None
        ):
            raise ToolExecutionDenied(
                "Executor Authorization is required by executor policy"
            )
        operation_id = self.execution_grant["operation_id"]
        # Detach planner-owned nested objects before any network call. This exact
        # snapshot is used to build the binding and later passed to dispatch.
        safe_arguments = snapshot_arguments(arguments)
        schema_hash = self.executor.registry.schema_hash(tool_name)
        binding = build_tool_call_binding(
            operation_id=operation_id,
            gateway_id=self.gateway_adapter.client.gateway_id,
            coordinator_id=self.gateway_adapter.coordinator_id,
            online_lease_grant=self.online_lease_grant,
            execution_grant=self.execution_grant,
            tool_name=tool_name,
            tool_schema_hash=schema_hash,
            arguments=safe_arguments,
            executor_id=self.executor_id,
        )
        admission_digest = binding.binding_digest
        # I1.3-C-004-002-R1: the Proof Gate is mandatory and runs on trusted
        # runtime context before any executor authorization, budget admission
        # or tool dispatch. There is no bypass path.
        subject_id = self.execution_grant.get("subject_id")
        if not isinstance(subject_id, str) or not subject_id:
            raise ToolExecutionDenied(
                "Runtime Proof Gate rejected: Agent identity cannot be confirmed"
            )
        self.proof_gate.enforce(
            payload=proof_bundle,
            request_id=operation_id,
            subject_id=subject_id,
            arguments_digest=binding.arguments_digest,
        )
        if self.executor_authorization is not None:
            try:
                # D10.6: verify against this exact binding's argument digest and
                # canonicalization version BEFORE budget admission. A v2
                # authorization signed for INV-100 cannot authorize INV-999.
                authorized_key = verify_executor_authorization(
                    self.executor_authorization, self.gateway_adapter.issuer_public_key,
                    online_lease_grant=self.online_lease_grant, execution_grant=self.execution_grant,
                    gateway_id=self.gateway_adapter.client.gateway_id,
                    coordinator_id=self.gateway_adapter.coordinator_id, executor_id=self.executor_id,
                    tool_name=tool_name, tool_schema_hash=schema_hash, now=int(self.executor.clock()),
                    expected_arguments_digest=binding.arguments_digest,
                    canonicalization_version=binding.canonicalization_version,
                    require_argument_binding=(
                        self.executor.authorization_policy == "authorization_required"
                    ),
                )
                if public_key_bytes(authorized_key) != public_key_bytes(self.executor.executor_private_key.public_key()):
                    raise ToolExecutionDenied("Executor Authorization names a different Executor key")
                admission_digest = executor_admission_digest(binding.binding_digest, self.executor_authorization)
            except ToolExecutionDenied:
                raise
            except Exception as exc:
                raise ToolExecutionDenied(f"Executor Authorization rejected before budget admission: {exc}") from exc

        safe_arguments = self.executor.prepare_tool_call(
            binding=binding, arguments=safe_arguments, online_lease_grant=self.online_lease_grant,
            execution_grant=self.execution_grant, executor_authorization=self.executor_authorization,
        )
        # PAPER-PC-1A-T3 gate hook: the proof gate and executor preflight both
        # passed, and no budget request has been sent yet. This is the precise
        # boundary for persisting GATE_PASSED (not a proof or budget success).
        gate_hook = self.lifecycle.on_gate_passed
        if gate_hook is not None:
            gate_hook()

        # Budget admission commits before any tool dispatch. A preverified
        # receipt (from a read-only Coordinator Lookup recovery) skips *all*
        # consume requests; the Executor still performs its full verification.
        effective_receipt = preverified_budget_receipt
        if effective_receipt is None:
            effective_receipt = self.preverified_budget_receipt
        if effective_receipt is None:
            before_budget = self.lifecycle.before_budget_request
            # Budget admission commits before any tool dispatch. The request
            # digest commits to both the ToolCallBinding and the signed Executor
            # Authorization. A Runtime configured with trusted Allocation
            # parameters MUST use the Allocation Admission path; no fallback.
            hook_kwargs = {} if before_budget is None else {
                "before_budget_request": before_budget,
            }
            if self.allocation_admission is None:
                self.gateway_adapter.consume_for_grant(
                    self.execution_grant, operation_id=operation_id,
                    request_digest=admission_digest, **hook_kwargs,
                )
            else:
                allocation = self.allocation_admission
                self.gateway_adapter.consume_with_allocation(
                    self.execution_grant, operation_id=operation_id,
                    request_digest=admission_digest,
                    resource_root_id=allocation.resource_root_id, scope_id=allocation.scope_id,
                    amount=allocation.amount, **hook_kwargs,
                )
            budget_receipt = self.gateway_adapter.coordinator_receipt_for_operation(operation_id)
        else:
            budget_receipt = dict(effective_receipt)
        if budget_receipt is None:
            raise RuntimeError("verified Coordinator Budget Receipt is unavailable")
        applied_hook = self.lifecycle.on_budget_applied
        if applied_hook is not None:
            applied_hook(budget_receipt)

        # Dispatch hook fires after the verified budget receipt, immediately
        # before the real Executor external effect.
        before_dispatch = self.lifecycle.before_dispatch
        if before_dispatch is not None:
            before_dispatch()
        result = self.executor.execute(
            binding=binding, arguments=safe_arguments, online_lease_grant=self.online_lease_grant,
            execution_grant=self.execution_grant, budget_receipt=budget_receipt,
            executor_authorization=self.executor_authorization,
        )
        after_dispatch = self.lifecycle.after_dispatch
        if after_dispatch is not None:
            after_dispatch(result)
        return result
