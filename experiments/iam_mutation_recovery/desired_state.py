from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .approval import ApprovalVerificationError, SignedApproval, VerifyApprovalBeforeDispatch
from .command_executor import ExecutionAttempt, RemoteIamCommandExecutor
from .faults import FaultSpec
from .model import MutationRequest
from .provider import ProviderSimulator
from .provider_store import ProviderStore


@dataclass(frozen=True)
class DesiredState:
    kind: str
    member_id: str
    group_id: str

    def __post_init__(self) -> None:
        if self.kind not in {"MemberPresent", "MemberAbsent"}:
            raise ValueError(f"unsupported desired state kind: {self.kind!r}")

    def satisfied(self, members: list[str]) -> bool:
        present = self.member_id in members
        return present if self.kind == "MemberPresent" else not present


@dataclass(frozen=True)
class ReconcileResult:
    target_satisfied: bool
    approval_caused_mutation: bool
    outcome: str
    observations: int
    dispatches: int
    attempts: list[ExecutionAttempt]


class DesiredStateReconciler:
    """Desired-state coordination; never claims that satisfaction implies causation."""

    def __init__(self, *, provider: ProviderSimulator, store: ProviderStore,
                 executor: RemoteIamCommandExecutor) -> None:
        self.provider = provider
        self.store = store
        self.executor = executor

    def reconcile(self, target: DesiredState, approval: SignedApproval,
                  request_base: MutationRequest, *, now: int, max_retries: int = 3,
                  fault: FaultSpec | None = None) -> ReconcileResult:
        ctx = self.executor._approval_context(request_base)
        VerifyApprovalBeforeDispatch(approval, self.executor._authority, ctx, now=now)

        observations = 0
        attempts: list[ExecutionAttempt] = []
        dispatches = 0
        for _ in range(max_retries + 1):
            with self.store.connection() as con:
                state = self.provider.store.read_group(
                    con, provider_id=request_base.provider_id,
                    tenant_id=request_base.tenant_id, group_id=request_base.group_id,
                )
            observations += 1
            members = list(state["members"])
            if target.satisfied(members):
                return ReconcileResult(
                    target_satisfied=True,
                    approval_caused_mutation=False,
                    outcome="TARGET_ALREADY_SATISFIED",
                    observations=observations,
                    dispatches=dispatches,
                    attempts=attempts,
                )

            operation = "AddMember" if target.kind == "MemberPresent" else "RemoveMember"
            request = MutationRequest(
                provider_id=request_base.provider_id,
                tenant_id=request_base.tenant_id,
                client_id=request_base.client_id,
                endpoint_scope=request_base.endpoint_scope,
                request_ref=request_base.request_ref,
                member_id=target.member_id,
                group_id=target.group_id,
                operation=operation,
                if_match=state["etag"],
            )
            attempt = self.executor.execute(approval, request, now=now, fault=fault)
            attempts.append(attempt)
            dispatches = self.provider.dispatch_counts.get(request.request_ref, 0)
            if attempt.status == "SUCCEEDED" and attempt.outcome in {"APPLIED", "NO_CHANGE"}:
                with self.store.connection() as con:
                    final_state = self.provider.store.read_group(
                        con, provider_id=request.provider_id,
                        tenant_id=request.tenant_id, group_id=request.group_id,
                    )
                return ReconcileResult(
                    target_satisfied=target.satisfied(final_state["members"]),
                    approval_caused_mutation=attempt.outcome == "APPLIED",
                    outcome=attempt.outcome,
                    observations=observations + 1,
                    dispatches=dispatches,
                    attempts=attempts,
                )
            if attempt.status == "UNKNOWN":
                return ReconcileResult(
                    target_satisfied=False,
                    approval_caused_mutation=False,
                    outcome="UNKNOWN",
                    observations=observations,
                    dispatches=dispatches,
                    attempts=attempts,
                )

        return ReconcileResult(
            target_satisfied=False,
            approval_caused_mutation=False,
            outcome="RETRY_EXHAUSTED",
            observations=observations,
            dispatches=dispatches,
            attempts=attempts,
        )
