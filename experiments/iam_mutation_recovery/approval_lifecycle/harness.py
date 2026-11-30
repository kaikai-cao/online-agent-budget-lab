from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any

from .. import scenarios as sc
from ..approval import ApprovalVerificationError, SignedApproval
from ..desired_state import DesiredState, DesiredStateReconciler
from ..model import MutationRequest
from ..provider_store import ApprovalStateError


@dataclass
class LifecycleRecord:
    stage: str
    case_id: str
    outcome: str
    target_satisfied: bool
    approval_caused_mutation: bool
    approval_status: str
    approval_consumed: bool
    approval_nonce: str
    request_ref: str
    request_digest: str
    old_request_ref: str
    old_request_digest: str
    old_request_ref_retained: bool
    old_request_digest_retained: bool
    etag_before: str
    etag_after: str
    members_before: list[str]
    members_after: list[str]
    provider_dispatch_count: int
    state_mutation_count: int
    journal_intent_count: int
    journal_result_count: int
    error_type: str
    error_message: str
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)


def close_case(case: sc.Case) -> None:
    case.executor.journal.close()
    for _ in range(25):
        try:
            case.tmp.cleanup()
            return
        except PermissionError:
            time.sleep(0.02)
    case.tmp.cleanup()


def _group_state(case: sc.Case) -> dict[str, Any]:
    with case.store.connection() as con:
        return case.store.read_group(
            con,
            provider_id=sc.PROVIDER_ID,
            tenant_id=sc.TENANT_ID,
            group_id=sc.GROUP_ID,
        )


def _approval_view(case: sc.Case, approval: SignedApproval) -> dict[str, Any]:
    with case.store.connection() as con:
        row = con.execute(
            "SELECT status FROM approvals WHERE issuer=? AND approval_nonce=?",
            (approval.payload["issuer"], approval.approval_nonce),
        ).fetchone()
        consumption = con.execute(
            """SELECT operation_id, request_ref, request_digest
               FROM approval_consumption WHERE issuer=? AND approval_nonce=?""",
            (approval.payload["issuer"], approval.approval_nonce),
        ).fetchone()
    if row is None:
        raise AssertionError("approval registry row missing")
    return {
        "status": str(row["status"]),
        "consumed": consumption is not None,
        "consumption": (
            {
                "operation_id": str(consumption["operation_id"]),
                "request_ref": str(consumption["request_ref"]),
                "request_digest": str(consumption["request_digest"]),
            }
            if consumption is not None
            else None
        ),
    }


def _count(case: sc.Case, *, request_ref: str) -> tuple[int, int]:
    return (
        int(case.provider.dispatch_counts.get(request_ref, 0)),
        int(case.provider.mutation_counts.get(request_ref, 0)),
    )


def _record(*, stage: str, case: sc.Case, approval: SignedApproval,
            old_approval: SignedApproval,
            request: MutationRequest, old_request: MutationRequest,
            etag_before: str, etag_after: str,
            members_before: list[str], members_after: list[str],
            target: DesiredState, outcome: str, journal_op: str,
            error_type: str = "", error_message: str = "",
            approval_caused_mutation: bool = False,
            details: dict[str, Any] | None = None) -> LifecycleRecord:
    view = _approval_view(case, approval)
    dispatch_count, mutation_count = _count(case, request_ref=request.request_ref)
    return LifecycleRecord(
        stage=stage,
        case_id=f"{case.root.name}",
        outcome=outcome,
        target_satisfied=target.satisfied(members_after),
        approval_caused_mutation=approval_caused_mutation,
        approval_status=view["status"],
        approval_consumed=view["consumed"],
        approval_nonce=approval.approval_nonce,
        request_ref=request.request_ref,
        request_digest=request.request_digest,
        old_request_ref=old_request.request_ref,
        old_request_digest=old_request.request_digest,
        old_request_ref_retained=(
            old_request.request_ref == old_approval.payload["request_ref"]
        ),
        old_request_digest_retained=(
            old_request.request_digest == old_approval.payload["request_digest"]
        ),
        etag_before=etag_before,
        etag_after=etag_after,
        members_before=list(members_before),
        members_after=list(members_after),
        provider_dispatch_count=dispatch_count,
        state_mutation_count=mutation_count,
        journal_intent_count=case.executor.journal.journal_intent_count(journal_op),
        journal_result_count=case.executor.journal.journal_result_count(journal_op),
        error_type=error_type,
        error_message=error_message,
        details=details or {},
    )


def run_lifecycle(case_id: str = "e2-1-lifecycle") -> dict[str, Any]:
    """Run the three-stage approval lifecycle closure in one isolated case."""
    case = sc.make_case(
        case_id,
        member_id="member-1",
        operation="AddMember",
        request_ref="req-e2-1-original",
        if_match='"v2"',
    )
    records: list[LifecycleRecord] = []
    try:
        target = DesiredState("MemberPresent", "member-1", sc.GROUP_ID)
        old_request = case.request
        old_approval = case.approval
        old_approval_digest = old_approval.approval_digest
        case.store.bootstrap_group(
            provider_id=sc.PROVIDER_ID,
            tenant_id=sc.TENANT_ID,
            group_id=sc.GROUP_ID,
            members=["member-1"],
            version=2,
        )
        initial_state = _group_state(case)
        if not target.satisfied(initial_state["members"]):
            raise AssertionError("initial target setup failed")
        old_journal_op = case.executor.operation_id(old_approval, old_request)

        reconciler = DesiredStateReconciler(
            provider=case.provider, store=case.store, executor=case.executor
        )
        first = reconciler.reconcile(target, old_approval, old_request, now=sc.NOW)
        if first.outcome != "TARGET_ALREADY_SATISFIED":
            raise AssertionError(f"unexpected first outcome: {first.outcome}")
        state_after_skip = _group_state(case)
        old_view_after_skip = _approval_view(case, old_approval)
        if old_view_after_skip["consumed"] or old_view_after_skip["status"] != "ACTIVE":
            raise AssertionError("target-satisfied skip consumed or deactivated the approval")
        if any(case.provider.dispatch_counts.values()) or any(case.provider.mutation_counts.values()):
            raise AssertionError("target-satisfied skip dispatched to the Provider")
        records.append(_record(
            stage="TARGET_SATISFIED_SKIPPED", case=case, approval=old_approval,
            old_approval=old_approval,
            request=old_request, old_request=old_request,
            etag_before=initial_state["etag"], etag_after=state_after_skip["etag"],
            members_before=initial_state["members"], members_after=state_after_skip["members"],
            target=target, outcome=first.outcome, journal_op=old_journal_op,
            details={
                "reconciler_observations": first.observations,
                "reconciler_dispatches": first.dispatches,
                "approval_caused_mutation": first.approval_caused_mutation,
            },
        ))

        external_request = MutationRequest(
            provider_id=sc.PROVIDER_ID,
            tenant_id=sc.TENANT_ID,
            client_id=sc.CLIENT_ID,
            endpoint_scope=sc.ENDPOINT_SCOPE,
            request_ref="req-e2-1-external-drift",
            member_id="member-1",
            group_id=sc.GROUP_ID,
            operation="RemoveMember",
            if_match=state_after_skip["etag"],
        )
        external_response = case.provider.dispatch(external_request, now=sc.NOW + 1)
        if external_response.outcome != "APPLIED":
            raise AssertionError(f"external drift did not apply: {external_response.outcome}")
        drifted_state = _group_state(case)
        if target.satisfied(drifted_state["members"]):
            raise AssertionError("external drift did not make the target unsatisfied")
        if drifted_state["etag"] == state_after_skip["etag"]:
            raise AssertionError("external drift did not update ETag")

        stale_request = MutationRequest(
            provider_id=old_request.provider_id,
            tenant_id=old_request.tenant_id,
            client_id=old_request.client_id,
            endpoint_scope=old_request.endpoint_scope,
            request_ref=old_request.request_ref,
            member_id=target.member_id,
            group_id=target.group_id,
            operation="AddMember",
            if_match=drifted_state["etag"],
        )
        stale_journal_op = case.executor.operation_id(old_approval, stale_request)
        stale_error_type = ""
        stale_error_message = ""
        try:
            reconciler.reconcile(target, old_approval, old_request, now=sc.NOW + 2)
        except (ApprovalVerificationError, ApprovalStateError) as exc:
            stale_error_type = type(exc).__name__
            stale_error_message = str(exc)
        else:
            raise AssertionError("stale approval unexpectedly succeeded after ETag drift")

        state_after_stale = _group_state(case)
        old_view_after_stale = _approval_view(case, old_approval)
        if state_after_stale != drifted_state:
            raise AssertionError("stale approval attempt changed Provider state")
        if old_view_after_stale["consumed"] or old_view_after_stale["status"] != "ACTIVE":
            raise AssertionError("stale approval attempt consumed or deactivated the old approval")
        stale_dispatch, stale_mutation = _count(case, request_ref=old_request.request_ref)
        if stale_dispatch != 0 or stale_mutation != 0:
            raise AssertionError("stale approval reached Provider dispatch or state mutation")
        if (
            case.executor.journal.journal_intent_count(stale_journal_op) != 0
            or case.executor.journal.journal_result_count(stale_journal_op) != 0
        ):
            raise AssertionError("stale approval wrote a Journal INTENT or RESULT")
        if stale_error_type != "ApprovalVerificationError":
            raise AssertionError(f"unexpected stale rejection type: {stale_error_type}")
        if old_approval.approval_digest != old_approval_digest:
            raise AssertionError("old approval digest changed")
        if old_approval.payload["request_ref"] != old_request.request_ref:
            raise AssertionError("old approval request_ref changed")
        if old_approval.payload["request_digest"] != old_request.request_digest:
            raise AssertionError("old approval request_digest changed")

        records.append(_record(
            stage="STALE_APPROVAL_REJECTED_AFTER_DRIFT", case=case, approval=old_approval,
            old_approval=old_approval,
            request=stale_request, old_request=old_request,
            etag_before=drifted_state["etag"], etag_after=state_after_stale["etag"],
            members_before=drifted_state["members"], members_after=state_after_stale["members"],
            target=target, outcome="FAIL_CLOSED", journal_op=stale_journal_op,
            error_type=stale_error_type, error_message=stale_error_message,
            details={
                "old_request_ref": old_request.request_ref,
                "old_request_digest": old_request.request_digest,
                "attempted_request_ref": stale_request.request_ref,
                "attempted_request_digest": stale_request.request_digest,
                "old_approval_rebound": False,
                "direct_db_write_for_drift": False,
            },
        ))

        fresh_request = MutationRequest(
            provider_id=old_request.provider_id,
            tenant_id=old_request.tenant_id,
            client_id=old_request.client_id,
            endpoint_scope=old_request.endpoint_scope,
            request_ref="req-e2-1-fresh-current-etag",
            member_id=target.member_id,
            group_id=target.group_id,
            operation="AddMember",
            if_match=state_after_stale["etag"],
        )
        fresh_approval = case.authority.issue(
            agent_id="agent-iam-1",
            provider_id=sc.PROVIDER_ID,
            tenant_id=sc.TENANT_ID,
            member_id=fresh_request.member_id,
            group_id=fresh_request.group_id,
            operation=fresh_request.operation,
            request_ref=fresh_request.request_ref,
            request_digest=fresh_request.request_digest,
            approval_nonce="nonce-e2-1-fresh-current-etag",
            policy_version=1,
            issued_at=sc.NOW + 3,
            expires_at=sc.EXPIRES,
        )
        fresh_journal_op = case.executor.operation_id(fresh_approval, fresh_request)
        fresh = reconciler.reconcile(target, fresh_approval, fresh_request, now=sc.NOW + 3)
        final_state = _group_state(case)
        fresh_view = _approval_view(case, fresh_approval)
        fresh_dispatch, fresh_mutation = _count(case, request_ref=fresh_request.request_ref)
        if fresh.outcome != "APPLIED" or not fresh.approval_caused_mutation:
            raise AssertionError(f"fresh approval did not cause the mutation: {fresh.outcome}")
        if not target.satisfied(final_state["members"]):
            raise AssertionError("final target is not satisfied")
        if fresh_dispatch != 1 or fresh_mutation != 1:
            raise AssertionError(f"unexpected fresh counts: {fresh_dispatch}/{fresh_mutation}")
        if not fresh_view["consumed"]:
            raise AssertionError("fresh approval nonce was not consumed")
        if (
            case.executor.journal.journal_intent_count(fresh_journal_op) != 1
            or case.executor.journal.journal_result_count(fresh_journal_op) != 1
        ):
            raise AssertionError("fresh approval did not write exactly one INTENT and RESULT")
        final_old_view = _approval_view(case, old_approval)
        if final_old_view["consumed"]:
            raise AssertionError("old approval was consumed by the fresh approval path")

        records.append(_record(
            stage="FRESH_APPROVAL_CURRENT_ETAG", case=case, approval=fresh_approval,
            old_approval=old_approval,
            request=fresh_request, old_request=old_request,
            etag_before=state_after_stale["etag"], etag_after=final_state["etag"],
            members_before=state_after_stale["members"], members_after=final_state["members"],
            target=target, outcome=fresh.outcome, journal_op=fresh_journal_op,
            approval_caused_mutation=True,
            details={
                "fresh_nonce": fresh_approval.approval_nonce,
                "fresh_request_digest": fresh_request.request_digest,
                "fresh_if_match": fresh_request.if_match,
                "reconciler_observations": fresh.observations,
                "reconciler_dispatches": fresh.dispatches,
                "old_approval_still_unconsumed": not final_old_view["consumed"],
            },
        ))

        return {
            "schema_version": "s5-2-e2-1-approval-lifecycle-v1",
            "case_id": case_id,
            "old_approval": {
                "approval_nonce": old_approval.approval_nonce,
                "approval_digest": old_approval_digest,
                "request_ref": old_request.request_ref,
                "request_digest": old_request.request_digest,
                "if_match": old_request.if_match,
                "status_after_skip": old_view_after_skip["status"],
                "consumed_after_skip": old_view_after_skip["consumed"],
                "status_after_stale": old_view_after_stale["status"],
                "consumed_after_stale": old_view_after_stale["consumed"],
                "status_final": final_old_view["status"],
                "consumed_final": final_old_view["consumed"],
                "payload_unchanged": (
                    old_approval.payload["request_ref"] == old_request.request_ref
                    and old_approval.payload["request_digest"] == old_request.request_digest
                    and old_approval.approval_digest == old_approval_digest
                ),
            },
            "external_drift": {
                "request_ref": external_request.request_ref,
                "request_digest": external_request.request_digest,
                "operation": external_request.operation,
                "if_match": external_request.if_match,
                "outcome": external_response.outcome,
                "version_before": external_response.version_before,
                "version_after": external_response.version_after,
                "etag_before": state_after_skip["etag"],
                "etag_after": drifted_state["etag"],
                "via_provider_dispatch": True,
                "direct_db_write": False,
            },
            "records": [record.to_dict() for record in records],
        }
    finally:
        close_case(case)
