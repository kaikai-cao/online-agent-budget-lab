from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any, Mapping

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from online_budget.canonical import digest
from online_budget.e1_encoding import canonical_digest
from online_budget.execution_receipts import (
    ExecutionReceipt,
    sign_execution_receipt,
    verify_execution_receipt,
)

from .approval import ApprovalAuthority, ApprovalContext, SignedApproval, VerifyApprovalBeforeDispatch
from .faults import FaultSpec, JournalResultCrash, ProviderCrashBeforeCommit, ProviderResponseLost
from .journal_adapter import EXECUTOR_ID, JournalHarness
from .model import COMMAND_BINDING_DOMAIN, MutationRequest, sha_marker
from .provider import ProviderResponse, ProviderSimulator
from .provider_events import (
    DECISION_EVIDENCE,
    STATE_CHANGE_SET,
    ProviderEvent,
    verify_provider_event,
)
from .provider_store import ApprovalConsumptionConflict, ProviderStore


class ProviderEvidenceBindingError(ValueError):
    """Provider evidence is signed but does not bind to the requested instance."""


class JournalCrossBindingError(ValueError):
    """Journal RESULT and its signed ExecutionReceipt are not the same result instance."""


def _require_equal(field: str, expected: Any, actual: Any) -> None:
    if actual != expected:
        raise ProviderEvidenceBindingError(
            f"provider evidence {field} mismatch: expected {expected!r}, got {actual!r}"
        )


def _require_cross_equal(field: str, expected: Any, actual: Any) -> None:
    if actual != expected:
        raise JournalCrossBindingError(
            f"journal/receipt cross-binding {field} mismatch: expected {expected!r}, got {actual!r}"
        )


def VerifyProviderEvidenceForRequest(
    *,
    event: ProviderEvent | Mapping[str, Any],
    provider_verify_key: Ed25519PublicKey,
    request: MutationRequest,
    approval: SignedApproval,
    response: ProviderResponse,
    expected_txn: str,
    expected_jti: str,
) -> ProviderEvent:
    """Verify a Provider signature *and* its exact request/approval instance binding.

    This function is fail-closed.  Any mismatch prevents a Journal RESULT from being
    prepared, because callers invoke it before receipt signing and append.
    """
    if not verify_provider_event(event, provider_verify_key):
        raise ProviderEvidenceBindingError("provider event signature invalid")
    parsed = event if isinstance(event, ProviderEvent) else ProviderEvent.from_dict(event)
    payload = parsed.payload

    if response.outcome == "APPLIED":
        expected_event_type = STATE_CHANGE_SET
    elif response.outcome in {"NO_CHANGE", "CONFLICT", "REJECTED"}:
        expected_event_type = DECISION_EVIDENCE
    else:
        raise ProviderEvidenceBindingError(f"unsupported provider outcome: {response.outcome!r}")

    expected_payload = {
        "event_type": expected_event_type,
        "provider_id": request.provider_id,
        "tenant_id": request.tenant_id,
        "client_id": request.client_id,
        "endpoint_scope": request.endpoint_scope,
        "request_ref": request.request_ref,
        "request_digest": request.request_digest,
        "txn": expected_txn,
        "jti": expected_jti,
        "operation": request.operation,
        "member_id": request.member_id,
        "group_id": request.group_id,
        "outcome": response.outcome,
        "reason_code": response.reason_code,
        "version_before": response.version_before,
        "version_after": response.version_after,
    }
    for field, expected in expected_payload.items():
        _require_equal(field, expected, payload.get(field))

    expected_response = {
        "request_ref": request.request_ref,
        "request_digest": request.request_digest,
        "txn": expected_txn,
        "jti": expected_jti,
        "outcome": payload["outcome"],
        "reason_code": payload["reason_code"],
        "version_before": payload["version_before"],
        "version_after": payload["version_after"],
    }
    for field, expected in expected_response.items():
        _require_equal(f"response.{field}", expected, getattr(response, field))
    _require_equal("response.event", parsed.as_dict(), response.event.as_dict())
    _require_equal("response.result", dict(payload["result"]), dict(response.as_result()))

    approval_payload = approval.payload
    expected_approval = {
        "provider_id": request.provider_id,
        "tenant_id": request.tenant_id,
        "member_id": request.member_id,
        "group_id": request.group_id,
        "operation": request.operation,
        "request_ref": request.request_ref,
        "request_digest": request.request_digest,
    }
    for field, expected in expected_approval.items():
        if approval_payload.get(field) != expected:
            raise ProviderEvidenceBindingError(f"approval {field} does not bind to this request")
    return parsed


@dataclass(frozen=True)
class ExecutionAttempt:
    status: str
    outcome: str
    operation_id: str
    request_ref: str
    request_digest: str
    approval_consumed: bool
    journal_intent_count: int
    journal_result_count: int
    response: ProviderResponse | None = None
    recovery_needed: bool = False
    error_code: str | None = None
    provider_event_digest: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "outcome": self.outcome,
            "operation_id": self.operation_id,
            "request_ref": self.request_ref,
            "request_digest": self.request_digest,
            "approval_consumed": self.approval_consumed,
            "journal_intent_count": self.journal_intent_count,
            "journal_result_count": self.journal_result_count,
            "provider_txn": self.response.txn if self.response else None,
            "provider_jti": self.response.jti if self.response else None,
            "provider_event_digest": self.provider_event_digest,
            "recovery_needed": self.recovery_needed,
            "error_code": self.error_code,
        }


class RemoteIamCommandExecutor:
    """Transaction-outside orchestration for a remote IAM mutation Provider."""

    def __init__(self, *, journal: JournalHarness, provider: ProviderSimulator,
                 provider_verify_key: Ed25519PublicKey, approval_authority: ApprovalAuthority,
                 store: ProviderStore, agent_id: str = "agent-iam-1",
                 current_policy_version: int = 1) -> None:
        self.journal = journal
        self.provider = provider
        self._provider_verify_key = provider_verify_key
        self._authority = approval_authority
        self._store = store
        self._agent_id = agent_id
        self._policy_version = current_policy_version

    def operation_id(self, approval: SignedApproval, request: MutationRequest) -> str:
        return canonical_digest(
            "iam-mutation-operation-v1",
            {"approval_digest": approval.approval_digest, "request_ref": request.request_ref},
        )

    def binding_digest(self, approval: SignedApproval, request: MutationRequest,
                       operation_id: str | None = None) -> str:
        op = operation_id or self.operation_id(approval, request)
        return canonical_digest(
            COMMAND_BINDING_DOMAIN,
            {
                "operation_id": op,
                "approval_digest": approval.approval_digest,
                "request_ref": request.request_ref,
                "request_digest": request.request_digest,
                "operation": request.operation,
                "member_id": request.member_id,
                "group_id": request.group_id,
            },
        )

    def _approval_context(self, request: MutationRequest) -> ApprovalContext:
        return ApprovalContext(
            agent_id=self._agent_id,
            provider_id=request.provider_id,
            tenant_id=request.tenant_id,
            member_id=request.member_id,
            group_id=request.group_id,
            operation=request.operation,
            request_ref=request.request_ref,
            request_digest=request.request_digest,
            policy_version=self._policy_version,
        )

    def _evidence_result(self, *, operation_id: str, binding_digest: str,
                         response: ProviderResponse, provider_event: ProviderEvent) -> dict[str, Any]:
        """Journal RESULT value carrying the full Provider signed evidence."""
        event_dict = provider_event.as_dict()
        result = dict(response.as_result())
        result["provider_event"] = event_dict
        result["provider_event_digest"] = digest(event_dict)
        result["operation_id"] = operation_id
        result["binding_digest"] = binding_digest
        return result

    def _receipt_payload(self, *, operation_id: str, binding_digest: str,
                         evidence_result: Mapping[str, Any], completed_at: int) -> dict[str, Any]:
        return {
            "receipt_version": 2,
            "executor_id": EXECUTOR_ID,
            "coordinator_id": "iam-experiment-coordinator",
            "global_budget_id": "NOT_APPLICABLE",
            "gateway_id": "iam-experiment-gateway",
            "lease_id": "NOT_APPLICABLE",
            "operation_id": operation_id,
            "binding_digest": binding_digest,
            "budget_receipt_digest": sha_marker("BUDGET_NOT_USED"),
            "tool_name": "SCIM.GroupMembership",
            "tool_schema_hash": sha_marker("SCIM_SCHEMA"),
            "arguments_digest": sha_marker("IAM_ARGS"),
            "executor_authorization_digest": sha_marker("EXEC_AUTH_NOT_USED"),
            "status": "SUCCEEDED",
            "result_digest": digest({"domain": "agent-tool-result-v1", "result": dict(evidence_result)}),
            "result": dict(evidence_result),
            "completed_at": completed_at,
        }

    def _counts(self, operation_id: str) -> tuple[int, int]:
        return (
            self.journal.journal_intent_count(operation_id),
            self.journal.journal_result_count(operation_id),
        )

    def recover_result(self, operation_id: str, binding_digest: str,
                       approval: SignedApproval, request: MutationRequest) -> tuple[dict[str, Any], ProviderEvent]:
        """Independently recover and re-verify the Provider evidence stored in Journal RESULT."""
        entry = self.journal.client.get_entry(operation_id=operation_id, phase="RESULT")
        if entry is None:
            raise JournalCrossBindingError("Journal RESULT not found")
        envelope = entry.get("envelope")
        if not isinstance(envelope, Mapping):
            raise JournalCrossBindingError("Journal RESULT envelope is malformed")
        if not isinstance(envelope.get("result"), Mapping):
            raise JournalCrossBindingError("Journal RESULT result is malformed")

        _require_cross_equal("journal.operation_id vs recovery", operation_id, envelope.get("operation_id"))
        _require_cross_equal("journal.binding_digest vs recovery", binding_digest, envelope.get("binding_digest"))
        receipt = ExecutionReceipt.from_dict(envelope["execution_receipt"])
        receipt_payload = receipt.payload
        _require_cross_equal(
            "receipt.operation_id vs journal", envelope.get("operation_id"),
            receipt_payload.get("operation_id"),
        )
        _require_cross_equal(
            "receipt.binding_digest vs journal", envelope.get("binding_digest"),
            receipt_payload.get("binding_digest"),
        )
        _require_cross_equal(
            "receipt.result vs journal.result", envelope["result"], receipt_payload.get("result")
        )
        if not verify_execution_receipt(
            receipt,
            self.journal.executor_verify_key,
            expected={"operation_id": operation_id, "binding_digest": binding_digest},
        ):
            raise JournalCrossBindingError("journal RESULT contains an invalid ExecutionReceipt")
        result = dict(envelope["result"])
        provider_event = ProviderEvent.from_dict(result["provider_event"])
        _require_equal(
            "journal.provider_event_digest", digest(provider_event.as_dict()),
            result.get("provider_event_digest"),
        )
        reconstructed = ProviderResponse(
            request_ref=provider_event.payload["request_ref"],
            request_digest=provider_event.payload["request_digest"],
            txn=provider_event.payload["txn"],
            jti=provider_event.payload["jti"],
            outcome=provider_event.payload["outcome"],
            reason_code=provider_event.payload["reason_code"],
            version_before=provider_event.payload["version_before"],
            version_after=provider_event.payload["version_after"],
            event=provider_event,
            result=dict(provider_event.payload["result"]),
            recovered=True,
        )
        expected_txn, expected_jti = self.provider.expected_txn_and_jti(
            request, provider_event.payload["outcome"]
        )
        VerifyProviderEvidenceForRequest(
            event=provider_event,
            provider_verify_key=self._provider_verify_key,
            request=request,
            approval=approval,
            response=reconstructed,
            expected_txn=expected_txn,
            expected_jti=expected_jti,
        )
        return result, provider_event

    def execute(self, approval: SignedApproval, request: MutationRequest, *,
                fault: FaultSpec | None = None, now: int | None = None) -> ExecutionAttempt:
        fault = fault or FaultSpec()
        timestamp = int(time.time()) if now is None else int(now)
        op = self.operation_id(approval, request)
        binding = self.binding_digest(approval, request, op)

        # Signature/context verification is separated from registry status.  Registry
        # status is checked together with nonce consumption in one SQLite transaction.
        VerifyApprovalBeforeDispatch(
            approval, self._authority, self._approval_context(request),
            now=timestamp, check_registry=False,
        )
        consumed = self._store.consume_approval(
            issuer=approval.payload["issuer"],
            approval_nonce=approval.approval_nonce,
            approval_digest=approval.approval_digest,
            operation_id=op,
            request_ref=request.request_ref,
            request_digest=request.request_digest,
            created_at=timestamp,
        )

        if self.journal.client.get_entry(operation_id=op, phase="RESULT") is not None:
            result, provider_event = self.recover_result(op, binding, approval, request)
            intent_count, result_count = self._counts(op)
            return ExecutionAttempt(
                status="RECOVERED",
                outcome=str(result.get("outcome", provider_event.outcome)),
                operation_id=op,
                request_ref=request.request_ref,
                request_digest=request.request_digest,
                approval_consumed=consumed,
                journal_intent_count=intent_count,
                journal_result_count=result_count,
                provider_event_digest=digest(provider_event.as_dict()),
            )

        self.journal.client.append_intent(operation_id=op, binding_digest=binding)
        try:
            response = self.provider.dispatch(request, approved=True, fault=fault, now=timestamp)
        except ProviderResponseLost:
            intent_count, result_count = self._counts(op)
            return ExecutionAttempt(
                status="UNKNOWN",
                outcome="UNKNOWN",
                operation_id=op,
                request_ref=request.request_ref,
                request_digest=request.request_digest,
                approval_consumed=consumed,
                journal_intent_count=intent_count,
                journal_result_count=result_count,
                recovery_needed=True,
                error_code="PROVIDER_RESPONSE_LOST",
            )
        except ProviderCrashBeforeCommit:
            intent_count, result_count = self._counts(op)
            return ExecutionAttempt(
                status="UNKNOWN",
                outcome="UNKNOWN",
                operation_id=op,
                request_ref=request.request_ref,
                request_digest=request.request_digest,
                approval_consumed=consumed,
                journal_intent_count=intent_count,
                journal_result_count=result_count,
                recovery_needed=True,
                error_code="PROVIDER_PRECOMMIT_CRASH",
            )

        expected_txn, expected_jti = self.provider.expected_txn_and_jti(request, response.outcome)
        verified_event = VerifyProviderEvidenceForRequest(
            event=response.event,
            provider_verify_key=self._provider_verify_key,
            request=request,
            approval=approval,
            response=response,
            expected_txn=expected_txn,
            expected_jti=expected_jti,
        )
        provider_event_digest = digest(verified_event.as_dict())
        evidence_result = self._evidence_result(
            operation_id=op, binding_digest=binding,
            response=response, provider_event=verified_event,
        )
        payload = self._receipt_payload(
            operation_id=op, binding_digest=binding,
            evidence_result=evidence_result, completed_at=timestamp,
        )
        receipt = sign_execution_receipt(payload, self.journal.executor_signing_key)

        if fault.fail_before_journal_result:
            raise JournalResultCrash(request.request_ref, response.as_result())

        self.journal.client.append_result(
            operation_id=op,
            binding_digest=binding,
            result_value=evidence_result,
            execution_receipt=receipt.as_dict(),
        )
        intent_count, result_count = self._counts(op)
        return ExecutionAttempt(
            status="SUCCEEDED",
            outcome=response.outcome,
            operation_id=op,
            request_ref=request.request_ref,
            request_digest=request.request_digest,
            approval_consumed=consumed,
            journal_intent_count=intent_count,
            journal_result_count=result_count,
            response=response,
            provider_event_digest=provider_event_digest,
        )

    def try_consume_only(self, approval: SignedApproval, request: MutationRequest,
                         operation_id: str, *, now: int) -> bool:
        """Concurrency test helper: consume a nonce without dispatch."""
        return self._store.consume_approval(
            issuer=approval.payload["issuer"],
            approval_nonce=approval.approval_nonce,
            approval_digest=approval.approval_digest,
            operation_id=operation_id,
            request_ref=request.request_ref,
            request_digest=request.request_digest,
            created_at=now,
        )
