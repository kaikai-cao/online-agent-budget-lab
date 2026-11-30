from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any

from online_budget.canonical import digest

from .. import scenarios as sc
from ..approval import ApprovalVerificationError, SignedApproval
from ..desired_state import DesiredState, DesiredStateReconciler
from ..faults import FaultSpec
from ..model import MutationRequest
from ..provider_store import ApprovalStateError
from .boundary import BoundaryRecorder, audit_source_boundary


@dataclass
class HybridRecord:
    scenario: str
    phase: str
    case_id: str
    outcome: str
    target_satisfied: bool
    approval_caused_mutation: bool
    approval_consumed: bool
    approval_status: str
    provider_dispatch: int
    state_mutation: int
    journal_intent: int
    journal_result: int
    provider_evidence: bool
    provider_event_digest: str
    provider_txn: str
    provider_jti: str
    executor_calls: list[dict[str, Any]]
    dispatch_stacks: list[dict[str, Any]]
    all_dispatches_via_executor: bool
    etag_before: str
    etag_after: str
    members_before: list[str]
    members_after: list[str]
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
        consumed = con.execute(
            """SELECT COUNT(*) AS n FROM approval_consumption
               WHERE issuer=? AND approval_nonce=?""",
            (approval.payload["issuer"], approval.approval_nonce),
        ).fetchone()
    if row is None:
        raise AssertionError("approval registry row missing")
    return {"status": str(row["status"]), "consumed": int(consumed["n"]) > 0}


def _evidence(case: sc.Case, approval: SignedApproval, request: MutationRequest,
              operation_id: str) -> dict[str, Any]:
    binding = case.executor.binding_digest(approval, request, operation_id)
    result, event = case.executor.recover_result(operation_id, binding, approval, request)
    return {
        "verified": True,
        "event_digest": digest(event.as_dict()),
        "txn": event.payload["txn"],
        "jti": event.jti,
        "outcome": event.outcome,
        "journal_result_present": bool(result),
    }


def _record(*, scenario: str, phase: str, case: sc.Case, approval: SignedApproval,
            request: MutationRequest, target: DesiredState, recorder: BoundaryRecorder,
            state_before: dict[str, Any], state_after: dict[str, Any],
            outcome: str, journal_op: str, provider_evidence: dict[str, Any] | None = None,
            approval_caused_mutation: bool = False,
            error_type: str = "", error_message: str = "",
            details: dict[str, Any] | None = None) -> HybridRecord:
    view = _approval_view(case, approval)
    evidence = provider_evidence or {}
    return HybridRecord(
        scenario=scenario,
        phase=phase,
        case_id=case.root.name,
        outcome=outcome,
        target_satisfied=target.satisfied(state_after["members"]),
        approval_caused_mutation=approval_caused_mutation,
        approval_consumed=view["consumed"],
        approval_status=view["status"],
        provider_dispatch=int(case.provider.dispatch_counts.get(request.request_ref, 0)),
        state_mutation=int(case.provider.mutation_counts.get(request.request_ref, 0)),
        journal_intent=case.executor.journal.journal_intent_count(journal_op),
        journal_result=case.executor.journal.journal_result_count(journal_op),
        provider_evidence=bool(evidence.get("verified", False)),
        provider_event_digest=str(evidence.get("event_digest", "")),
        provider_txn=str(evidence.get("txn", "")),
        provider_jti=str(evidence.get("jti", "")),
        executor_calls=list(recorder.executor_calls),
        dispatch_stacks=list(recorder.dispatch_stacks),
        all_dispatches_via_executor=recorder.all_dispatches_via_executor,
        etag_before=state_before["etag"],
        etag_after=state_after["etag"],
        members_before=list(state_before["members"]),
        members_after=list(state_after["members"]),
        error_type=error_type,
        error_message=error_message,
        details=details or {},
    )


def run_h1() -> HybridRecord:
    case = sc.make_case("e3-h1", request_ref="req-e3-h1", if_match='"v2"')
    try:
        case.store.bootstrap_group(
            provider_id=sc.PROVIDER_ID,
            tenant_id=sc.TENANT_ID,
            group_id=sc.GROUP_ID,
            members=["member-1"],
            version=2,
        )
        target = DesiredState("MemberPresent", "member-1", sc.GROUP_ID)
        state_before = _group_state(case)
        journal_op = case.executor.operation_id(case.approval, case.request)
        reconciler = DesiredStateReconciler(
            provider=case.provider, store=case.store, executor=case.executor
        )
        with BoundaryRecorder(case) as recorder:
            result = reconciler.reconcile(target, case.approval, case.request, now=sc.NOW)
        state_after = _group_state(case)
        if result.outcome != "TARGET_ALREADY_SATISFIED":
            raise AssertionError(f"H1 unexpected outcome: {result.outcome}")
        if recorder.executor_calls or recorder.dispatch_stacks:
            raise AssertionError("H1 called the executor or Provider")
        if case.executor.journal.client.get_entry(operation_id=journal_op, phase="RESULT") is not None:
            raise AssertionError("H1 produced a false Journal RESULT")
        return _record(
            scenario="H1", phase="TARGET_SATISFIED", case=case, approval=case.approval,
            request=case.request, target=target, recorder=recorder,
            state_before=state_before, state_after=state_after,
            outcome=result.outcome, journal_op=journal_op,
            details={"reconciler_observations": result.observations},
        )
    finally:
        close_case(case)


def run_h2() -> HybridRecord:
    case = sc.make_case("e3-h2", request_ref="req-e3-h2", if_match='"v1"')
    try:
        target = DesiredState("MemberPresent", "member-1", sc.GROUP_ID)
        state_before = _group_state(case)
        journal_op = case.executor.operation_id(case.approval, case.request)
        reconciler = DesiredStateReconciler(
            provider=case.provider, store=case.store, executor=case.executor
        )
        with BoundaryRecorder(case) as recorder:
            result = reconciler.reconcile(target, case.approval, case.request, now=sc.NOW)
        state_after = _group_state(case)
        if result.outcome != "APPLIED" or not result.approval_caused_mutation:
            raise AssertionError(f"H2 did not cause an applied mutation: {result.outcome}")
        if len(recorder.executor_calls) != 1 or len(recorder.dispatch_stacks) != 1:
            raise AssertionError("H2 did not have exactly one executor-mediated dispatch")
        if not recorder.all_dispatches_via_executor:
            raise AssertionError("H2 dispatch bypassed the Command Executor")
        evidence = _evidence(case, case.approval, case.request, journal_op)
        return _record(
            scenario="H2", phase="TARGET_UNSATISFIED", case=case, approval=case.approval,
            request=case.request, target=target, recorder=recorder,
            state_before=state_before, state_after=state_after,
            outcome=result.outcome, journal_op=journal_op, provider_evidence=evidence,
            approval_caused_mutation=True,
            details={"attempt_status": result.attempts[0].status if result.attempts else ""},
        )
    finally:
        close_case(case)


def run_h3() -> HybridRecord:
    case = sc.make_case("e3-h3", request_ref="req-e3-h3", if_match='"v1"')
    try:
        target = DesiredState("MemberPresent", "member-1", sc.GROUP_ID)
        state_before = _group_state(case)
        concrete_request = MutationRequest(
            provider_id=case.request.provider_id,
            tenant_id=case.request.tenant_id,
            client_id=case.request.client_id,
            endpoint_scope=case.request.endpoint_scope,
            request_ref=case.request.request_ref,
            member_id=target.member_id,
            group_id=target.group_id,
            operation="AddMember",
            if_match=state_before["etag"],
        )
        journal_op = case.executor.operation_id(case.approval, concrete_request)
        reconciler = DesiredStateReconciler(
            provider=case.provider, store=case.store, executor=case.executor
        )
        with BoundaryRecorder(case) as recorder:
            first = reconciler.reconcile(
                target, case.approval, case.request, now=sc.NOW,
                fault=FaultSpec(after_commit_before_response=True),
            )
            if first.outcome != "UNKNOWN":
                raise AssertionError(f"H3 first attempt was not UNKNOWN: {first.outcome}")
            state_after_commit = _group_state(case)
            if not target.satisfied(state_after_commit["members"]):
                raise AssertionError("H3 Provider did not commit the target mutation")
            retry = case.executor.execute(case.approval, concrete_request, now=sc.NOW + 1)
            if retry.status not in {"SUCCEEDED", "RECOVERED"} or retry.outcome != "APPLIED":
                raise AssertionError(f"H3 command retry failed: {retry.status}/{retry.outcome}")
            observation = reconciler.reconcile(
                target, case.approval, concrete_request, now=sc.NOW + 2
            )
            if observation.outcome != "TARGET_ALREADY_SATISFIED":
                raise AssertionError(f"H3 follow-up observation mutated state: {observation.outcome}")
            state_after = _group_state(case)
            if len(recorder.executor_calls) != 2 or len(recorder.dispatch_stacks) != 2:
                raise AssertionError("H3 expected one coordinator execute plus one command retry")
            if not recorder.all_dispatches_via_executor:
                raise AssertionError("H3 dispatch bypassed the Command Executor")
            evidence = _evidence(case, case.approval, concrete_request, journal_op)
        return _record(
            scenario="H3", phase="RESPONSE_LOST_RECOVERY", case=case, approval=case.approval,
            request=concrete_request, target=target, recorder=recorder,
            state_before=state_before, state_after=state_after,
            outcome=retry.outcome, journal_op=journal_op, provider_evidence=evidence,
            approval_caused_mutation=True,
            details={
                "first_outcome": first.outcome,
                "retry_status": retry.status,
                "observation_outcome": observation.outcome,
                "journal_intent_reused_same_operation": True,
                "second_state_mutation_created": case.provider.mutation_counts.get(
                    concrete_request.request_ref, 0
                ) != 1,
            },
        )
    finally:
        close_case(case)


def run_h4() -> tuple[HybridRecord, HybridRecord, dict[str, Any]]:
    case = sc.make_case("e3-h4", request_ref="req-e3-h4-original", if_match='"v1"')
    try:
        target = DesiredState("MemberPresent", "member-1", sc.GROUP_ID)
        state_before = _group_state(case)
        old_approval = case.approval
        old_request = case.request
        old_journal_op = case.executor.operation_id(old_approval, old_request)

        external_request = MutationRequest(
            provider_id=sc.PROVIDER_ID,
            tenant_id=sc.TENANT_ID,
            client_id=sc.CLIENT_ID,
            endpoint_scope=sc.ENDPOINT_SCOPE,
            request_ref="req-e3-h4-external",
            member_id="external-actor",
            group_id=sc.GROUP_ID,
            operation="AddMember",
            if_match=state_before["etag"],
        )
        external_response = case.provider.dispatch(external_request, now=sc.NOW + 1)
        if external_response.outcome != "APPLIED":
            raise AssertionError("H4 external drift did not apply")
        drifted_state = _group_state(case)

        stale_error_type = ""
        stale_error_message = ""
        with BoundaryRecorder(case) as stale_recorder:
            try:
                reconciler = DesiredStateReconciler(
                    provider=case.provider, store=case.store, executor=case.executor
                )
                reconciler.reconcile(target, old_approval, old_request, now=sc.NOW + 2)
            except (ApprovalVerificationError, ApprovalStateError) as exc:
                stale_error_type = type(exc).__name__
                stale_error_message = str(exc)
            else:
                raise AssertionError("H4 stale approval unexpectedly succeeded")
        state_after_stale = _group_state(case)
        if state_after_stale != drifted_state:
            raise AssertionError("H4 stale attempt changed Provider state")
        if stale_recorder.dispatch_stacks:
            raise AssertionError("H4 stale approval reached Provider dispatch")
        if len(stale_recorder.executor_calls) != 1:
            raise AssertionError("H4 stale attempt did not reach the executor gate")
        stale_record = _record(
            scenario="H4", phase="STALE_APPROVAL_REJECTED", case=case,
            approval=old_approval, request=old_request, target=target,
            recorder=stale_recorder, state_before=drifted_state,
            state_after=state_after_stale, outcome="FAIL_CLOSED",
            journal_op=old_journal_op, error_type=stale_error_type,
            error_message=stale_error_message,
            details={"external_ref": external_request.request_ref},
        )

        fresh_request = MutationRequest(
            provider_id=old_request.provider_id,
            tenant_id=old_request.tenant_id,
            client_id=old_request.client_id,
            endpoint_scope=old_request.endpoint_scope,
            request_ref="req-e3-h4-fresh",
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
            approval_nonce="nonce-e3-h4-fresh",
            policy_version=1,
            issued_at=sc.NOW + 3,
            expires_at=sc.EXPIRES,
        )
        fresh_journal_op = case.executor.operation_id(fresh_approval, fresh_request)
        with BoundaryRecorder(case) as fresh_recorder:
            result = reconciler.reconcile(
                target, fresh_approval, fresh_request, now=sc.NOW + 3
            )
        final_state = _group_state(case)
        if result.outcome != "APPLIED" or not result.approval_caused_mutation:
            raise AssertionError(f"H4 fresh approval failed: {result.outcome}")
        if len(fresh_recorder.executor_calls) != 1 or len(fresh_recorder.dispatch_stacks) != 1:
            raise AssertionError("H4 fresh approval did not use exactly one executor dispatch")
        if not fresh_recorder.all_dispatches_via_executor:
            raise AssertionError("H4 fresh dispatch bypassed the Command Executor")
        evidence = _evidence(case, fresh_approval, fresh_request, fresh_journal_op)
        fresh_record = _record(
            scenario="H4", phase="FRESH_APPROVAL_EXECUTED", case=case,
            approval=fresh_approval, request=fresh_request, target=target,
            recorder=fresh_recorder, state_before=state_after_stale,
            state_after=final_state, outcome=result.outcome,
            journal_op=fresh_journal_op, provider_evidence=evidence,
            approval_caused_mutation=True,
            details={"fresh_nonce": fresh_approval.approval_nonce},
        )
        external = {
            "request_ref": external_request.request_ref,
            "operation": external_request.operation,
            "outcome": external_response.outcome,
            "etag_before": state_before["etag"],
            "etag_after": drifted_state["etag"],
            "via_provider_dispatch": True,
            "direct_db_write": False,
        }
        return stale_record, fresh_record, external
    finally:
        close_case(case)


def run_all() -> dict[str, Any]:
    h1 = run_h1()
    h2 = run_h2()
    h3 = run_h3()
    h4_stale, h4_fresh, external = run_h4()
    return {
        "schema_version": "s5-2-e3-hybrid-validation-v1",
        "boundary": audit_source_boundary(),
        "external_drift": external,
        "records": [h1.to_dict(), h2.to_dict(), h3.to_dict(),
                    h4_stale.to_dict(), h4_fresh.to_dict()],
    }
