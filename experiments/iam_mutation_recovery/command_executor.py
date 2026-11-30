from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from online_budget.canonical import digest
from online_budget.e1_encoding import canonical_digest
from online_budget.execution_receipts import sign_execution_receipt, verify_execution_receipt

from .approval import ApprovalAuthority, ApprovalContext, SignedApproval, VerifyApprovalBeforeDispatch
from .faults import FaultSpec, JournalResultCrash, ProviderCrashBeforeCommit, ProviderResponseLost
from .journal_adapter import EXECUTOR_ID, JournalHarness
from .model import COMMAND_BINDING_DOMAIN, MutationRequest, sha_marker
from .provider import ProviderResponse, ProviderSimulator
from .provider_events import verify_provider_event
from .provider_store import ApprovalConsumptionConflict, ProviderStore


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

    def _receipt_payload(self, *, operation_id: str, binding_digest: str,
                         response: ProviderResponse, completed_at: int) -> dict[str, Any]:
        result = response.as_result()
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
            "result_digest": digest({"domain": "agent-tool-result-v1", "result": result}),
            "result": result,
            "completed_at": completed_at,
        }

    def _counts(self, operation_id: str) -> tuple[int, int]:
        return (
            self.journal.journal_intent_count(operation_id),
            self.journal.journal_result_count(operation_id),
        )

    def execute(self, approval: SignedApproval, request: MutationRequest, *,
                fault: FaultSpec | None = None, now: int | None = None) -> ExecutionAttempt:
        fault = fault or FaultSpec()
        timestamp = int(time.time()) if now is None else int(now)
        op = self.operation_id(approval, request)
        binding = self.binding_digest(approval, request, op)

        VerifyApprovalBeforeDispatch(
            approval, self._authority, self._approval_context(request), now=timestamp
        )
        consumed = self._store.consume_approval(
            issuer=approval.payload["issuer"],
            approval_nonce=approval.approval_nonce,
            operation_id=op,
            request_ref=request.request_ref,
            request_digest=request.request_digest,
            created_at=timestamp,
        )

        result_entry = self.journal.client.get_entry(operation_id=op, phase="RESULT")
        if result_entry is not None:
            intent_count, result_count = self._counts(op)
            envelope = result_entry["envelope"]
            receipt = envelope["execution_receipt"]
            if not verify_execution_receipt(receipt, self.journal.executor_verify_key):
                raise ValueError("journal RESULT contains an invalid ExecutionReceipt")
            result = envelope["result"]
            return ExecutionAttempt(
                status="RECOVERED",
                outcome=str(result.get("outcome", "UNKNOWN")),
                operation_id=op,
                request_ref=request.request_ref,
                request_digest=request.request_digest,
                approval_consumed=consumed,
                journal_intent_count=intent_count,
                journal_result_count=result_count,
                recovery_needed=False,
            )

        self.journal.client.append_intent(operation_id=op, binding_digest=binding)
        try:
            response = self.provider.dispatch(request, approved=True, fault=fault, now=timestamp)
        except ProviderResponseLost as exc:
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
        except ProviderCrashBeforeCommit as exc:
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

        if not verify_provider_event(response.event, self._provider_verify_key):
            raise ValueError("Provider evidence signature invalid")

        payload = self._receipt_payload(
            operation_id=op, binding_digest=binding, response=response, completed_at=timestamp
        )
        receipt = sign_execution_receipt(payload, self.journal.executor_signing_key)

        if fault.fail_before_journal_result:
            raise JournalResultCrash(request.request_ref, response.as_result())

        self.journal.client.append_result(
            operation_id=op,
            binding_digest=binding,
            result_value=response.as_result(),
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
        )

    def try_consume_only(self, approval: SignedApproval, request: MutationRequest,
                         operation_id: str, *, now: int) -> bool:
        """Concurrency test helper: consume a nonce without dispatch."""
        return self._store.consume_approval(
            issuer=approval.payload["issuer"],
            approval_nonce=approval.approval_nonce,
            operation_id=operation_id,
            request_ref=request.request_ref,
            request_digest=request.request_digest,
            created_at=now,
        )
