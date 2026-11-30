from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any

from ..approval import ApprovalVerificationError, SignedApproval
from ..desired_state import DesiredState, DesiredStateReconciler
from ..faults import FaultSpec
from ..model import MutationRequest
from ..provider_store import ApprovalStateError
from .. import scenarios as sc


@dataclass
class FairRecord:
    scenario: str
    pair_id: str
    sample: int
    strategy: str
    target_kind: str
    target_member: str
    initial_members: list[str]
    final_members: list[str]
    target_satisfied: bool
    approval_caused_mutation: bool
    provider_dispatch_count: int
    state_mutation_count: int
    journal_intent_count: int
    journal_result_count: int
    approval_consumed: bool
    approval_status: str
    duplicate_change: bool
    recovery_success: bool
    recovery_path: str
    error: str
    total_ms: float
    setup_and_issue_ms: float
    attempt_1_ms: float
    attempt_2_ms: float
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)


def _elapsed_ms(start: float) -> float:
    return round((time.perf_counter() - start) * 1000, 3)


def _close_case(case: sc.Case) -> None:
    case.executor.journal.close()
    for _ in range(25):
        try:
            case.tmp.cleanup()
            return
        except PermissionError:
            time.sleep(0.02)
    case.tmp.cleanup()


def _new_case(case_id: str, *, request_ref: str,
              if_match: str | None = '"v1"',
              initial_members: list[str] | None = None,
              version: int = 1) -> tuple[sc.Case, float]:
    started = time.perf_counter()
    case = sc.make_case(case_id, if_match=if_match, request_ref=request_ref)
    if initial_members or version != 1:
        case.store.bootstrap_group(
            provider_id=sc.PROVIDER_ID,
            tenant_id=sc.TENANT_ID,
            group_id=sc.GROUP_ID,
            members=list(initial_members or []),
            version=version,
        )
    return case, _elapsed_ms(started)


def _group_state(case: sc.Case) -> dict[str, Any]:
    with case.store.connection() as con:
        return case.store.read_group(
            con,
            provider_id=sc.PROVIDER_ID,
            tenant_id=sc.TENANT_ID,
            group_id=sc.GROUP_ID,
        )


def _approval_state(case: sc.Case, approval: SignedApproval) -> tuple[bool, str]:
    with case.store.connection() as con:
        row = con.execute(
            "SELECT status FROM approvals WHERE issuer=? AND approval_nonce=?",
            (approval.payload["issuer"], approval.approval_nonce),
        ).fetchone()
        consumed = con.execute(
            "SELECT COUNT(*) AS n FROM approval_consumption WHERE issuer=? AND approval_nonce=?",
            (approval.payload["issuer"], approval.approval_nonce),
        ).fetchone()
    return int(consumed["n"]) > 0, str(row["status"])


def _own_mutation_count(case: sc.Case, *, excluded_refs: tuple[str, ...] = ()) -> int:
    return sum(
        count for ref, count in case.provider.mutation_counts.items()
        if ref not in excluded_refs
    )


def _build_record(*, scenario: str, pair_id: str, sample: int, strategy: str,
                  case: sc.Case, approval: SignedApproval, target: DesiredState,
                  setup_ms: float, total_ms: float, attempt_1_ms: float,
                  attempt_2_ms: float, recovery_path: str, recovery_success: bool,
                  error: str, excluded_refs: tuple[str, ...] = (),
                  details: dict[str, Any] | None = None) -> FairRecord:
    final_state = _group_state(case)
    consumed, approval_status = _approval_state(case, approval)
    operation_id = case.executor.operation_id(approval, case.request)
    mutations = _own_mutation_count(case, excluded_refs=excluded_refs)
    return FairRecord(
        scenario=scenario,
        pair_id=pair_id,
        sample=sample,
        strategy=strategy,
        target_kind=target.kind,
        target_member=target.member_id,
        initial_members=list(details.get("initial_members", []) if details else []),
        final_members=list(final_state["members"]),
        target_satisfied=target.satisfied(final_state["members"]),
        approval_caused_mutation=mutations > 0,
        provider_dispatch_count=sum(
            count for ref, count in case.provider.dispatch_counts.items()
            if ref not in excluded_refs
        ),
        state_mutation_count=mutations,
        journal_intent_count=case.executor.journal.journal_intent_count(operation_id),
        journal_result_count=case.executor.journal.journal_result_count(operation_id),
        approval_consumed=consumed,
        approval_status=approval_status,
        duplicate_change=mutations > 1,
        recovery_success=recovery_success,
        recovery_path=recovery_path,
        error=error,
        total_ms=round(total_ms, 3),
        setup_and_issue_ms=round(setup_ms, 3),
        attempt_1_ms=round(attempt_1_ms, 3),
        attempt_2_ms=round(attempt_2_ms, 3),
        details=details or {},
    )


def _run_command(case: sc.Case, approval: SignedApproval, target: DesiredState,
                 *, scenario: str, pair_id: str, sample: int, setup_ms: float,
                 faults: tuple[FaultSpec | None, FaultSpec | None],
                 excluded_refs: tuple[str, ...] = (),
                 initial_members: list[str] | None = None) -> FairRecord:
    started = time.perf_counter()
    first_start = time.perf_counter()
    first = case.executor.execute(approval, case.request, now=sc.NOW, fault=faults[0])
    attempt_1_ms = _elapsed_ms(first_start)
    attempt_2_ms = 0.0
    recovery_path = "DIRECT"
    recovery_success = first.status in {"SUCCEEDED", "RECOVERED"}
    error = first.error_code or ""
    if first.status == "UNKNOWN":
        second_start = time.perf_counter()
        second = case.executor.execute(approval, case.request, now=sc.NOW + 1)
        attempt_2_ms = _elapsed_ms(second_start)
        recovery_path = "COMMAND_RETRY"
        recovery_success = second.status in {"SUCCEEDED", "RECOVERED"}
        error = second.error_code or ""
    total_ms = _elapsed_ms(started)
    return _build_record(
        scenario=scenario, pair_id=pair_id, sample=sample, strategy="COMMAND",
        case=case, approval=approval, target=target, setup_ms=setup_ms,
        total_ms=total_ms, attempt_1_ms=attempt_1_ms, attempt_2_ms=attempt_2_ms,
        recovery_path=recovery_path, recovery_success=recovery_success, error=error,
        excluded_refs=excluded_refs,
        details={"initial_members": initial_members or [], "first_status": first.status},
    )


def _run_desired(case: sc.Case, approval: SignedApproval, target: DesiredState,
                 *, scenario: str, pair_id: str, sample: int, setup_ms: float,
                 faults: tuple[FaultSpec | None, FaultSpec | None],
                 excluded_refs: tuple[str, ...] = (),
                 initial_members: list[str] | None = None) -> FairRecord:
    reconciler = DesiredStateReconciler(
        provider=case.provider, store=case.store, executor=case.executor
    )
    started = time.perf_counter()
    first_start = time.perf_counter()
    first = reconciler.reconcile(
        target, approval, case.request, now=sc.NOW, fault=faults[0]
    )
    attempt_1_ms = _elapsed_ms(first_start)
    attempt_2_ms = 0.0
    recovery_path = "DIRECT"
    recovery_success = first.outcome in {"APPLIED", "NO_CHANGE", "TARGET_ALREADY_SATISFIED"}
    error = "" if recovery_success else first.outcome
    if first.outcome == "UNKNOWN":
        second_start = time.perf_counter()
        second = reconciler.reconcile(
            target, approval, case.request, now=sc.NOW + 1
        )
        attempt_2_ms = _elapsed_ms(second_start)
        recovery_path = "STATE_OBSERVATION"
        recovery_success = second.outcome in {"APPLIED", "NO_CHANGE", "TARGET_ALREADY_SATISFIED"}
        error = "" if recovery_success else second.outcome
    total_ms = _elapsed_ms(started)
    return _build_record(
        scenario=scenario, pair_id=pair_id, sample=sample, strategy="DESIRED",
        case=case, approval=approval, target=target, setup_ms=setup_ms,
        total_ms=total_ms, attempt_1_ms=attempt_1_ms, attempt_2_ms=attempt_2_ms,
        recovery_path=recovery_path, recovery_success=recovery_success, error=error,
        excluded_refs=excluded_refs,
        details={
            "initial_members": initial_members or [],
            "first_outcome": first.outcome,
            "first_caused_mutation": first.approval_caused_mutation,
            "observations": first.observations,
        },
    )


def _pair_case(scenario: str, sample: int, strategy: str, *, if_match: str | None,
               initial_members: list[str] | None, version: int):
    suffix = "cmd" if strategy == "COMMAND" else "desired"
    pair_id = f"{scenario}-{sample:03d}"
    return _new_case(
        f"{pair_id}-{suffix}",
        request_ref=f"req-{pair_id}-{suffix}",
        if_match=if_match,
        initial_members=initial_members,
        version=version,
    )


def run_target_satisfied_pair(sample: int) -> list[FairRecord]:
    scenario = "TARGET_SATISFIED"
    target = DesiredState("MemberPresent", "member-1", sc.GROUP_ID)
    records: list[FairRecord] = []
    for strategy in ("COMMAND", "DESIRED"):
        case, setup_ms = _pair_case(
            scenario, sample, strategy, if_match='"v2"',
            initial_members=["member-1"], version=2,
        )
        try:
            if strategy == "COMMAND":
                records.append(_run_command(
                    case, case.approval, target, scenario=scenario,
                    pair_id=f"{scenario}-{sample:03d}", sample=sample, setup_ms=setup_ms,
                    faults=(None, None), initial_members=["member-1"],
                ))
            else:
                records.append(_run_desired(
                    case, case.approval, target, scenario=scenario,
                    pair_id=f"{scenario}-{sample:03d}", sample=sample, setup_ms=setup_ms,
                    faults=(None, None), initial_members=["member-1"],
                ))
        finally:
            _close_case(case)
    return records


def run_normal_add_pair(sample: int) -> list[FairRecord]:
    scenario = "NORMAL_ADD"
    target = DesiredState("MemberPresent", "member-1", sc.GROUP_ID)
    records: list[FairRecord] = []
    for strategy in ("COMMAND", "DESIRED"):
        case, setup_ms = _pair_case(
            scenario, sample, strategy, if_match='"v1"',
            initial_members=None, version=1,
        )
        try:
            runner = _run_command if strategy == "COMMAND" else _run_desired
            records.append(runner(
                case, case.approval, target, scenario=scenario,
                pair_id=f"{scenario}-{sample:03d}", sample=sample, setup_ms=setup_ms,
                faults=(None, None),
            ))
        finally:
            _close_case(case)
    return records


def run_response_lost_pair(sample: int) -> list[FairRecord]:
    scenario = "RESPONSE_LOST"
    target = DesiredState("MemberPresent", "member-1", sc.GROUP_ID)
    lost = FaultSpec(after_commit_before_response=True)
    records: list[FairRecord] = []
    for strategy in ("COMMAND", "DESIRED"):
        case, setup_ms = _pair_case(
            scenario, sample, strategy, if_match='"v1"',
            initial_members=None, version=1,
        )
        try:
            runner = _run_command if strategy == "COMMAND" else _run_desired
            records.append(runner(
                case, case.approval, target, scenario=scenario,
                pair_id=f"{scenario}-{sample:03d}", sample=sample, setup_ms=setup_ms,
                faults=(lost, None),
            ))
        finally:
            _close_case(case)
    return records


def run_precommit_crash_pair(sample: int) -> list[FairRecord]:
    scenario = "PRECOMMIT_CRASH"
    target = DesiredState("MemberPresent", "member-1", sc.GROUP_ID)
    crash = FaultSpec(before_commit=True)
    records: list[FairRecord] = []
    for strategy in ("COMMAND", "DESIRED"):
        case, setup_ms = _pair_case(
            scenario, sample, strategy, if_match='"v1"',
            initial_members=None, version=1,
        )
        try:
            runner = _run_command if strategy == "COMMAND" else _run_desired
            records.append(runner(
                case, case.approval, target, scenario=scenario,
                pair_id=f"{scenario}-{sample:03d}", sample=sample, setup_ms=setup_ms,
                faults=(crash, None),
            ))
        finally:
            _close_case(case)
    return records


def _external_mutation(case: sc.Case, sample: int) -> str:
    external_ref = f"external-etag-{sample:03d}"
    external = MutationRequest(
        provider_id=sc.PROVIDER_ID,
        tenant_id=sc.TENANT_ID,
        client_id=sc.CLIENT_ID,
        endpoint_scope=sc.ENDPOINT_SCOPE,
        request_ref=external_ref,
        member_id="external-actor",
        group_id=sc.GROUP_ID,
        operation="AddMember",
        if_match='"v1"',
    )
    case.provider.dispatch(external, now=sc.NOW)
    return external_ref


def run_etag_changed_pair(sample: int) -> list[FairRecord]:
    scenario = "ETAG_CHANGED"
    pair_id = f"{scenario}-{sample:03d}"
    target = DesiredState("MemberPresent", "member-1", sc.GROUP_ID)
    records: list[FairRecord] = []

    case, setup_ms = _pair_case(
        scenario, sample, "COMMAND", if_match='"v1"',
        initial_members=None, version=1,
    )
    try:
        external_ref = _external_mutation(case, sample)
        started = time.perf_counter()
        attempt = case.executor.execute(case.approval, case.request, now=sc.NOW)
        attempts_ms = _elapsed_ms(started)
        records.append(_build_record(
            scenario=scenario, pair_id=pair_id, sample=sample,
            strategy="COMMAND_ORIGINAL_APPROVAL", case=case,
            approval=case.approval, target=target, setup_ms=setup_ms,
            total_ms=round(setup_ms + attempts_ms, 3),
            attempt_1_ms=attempts_ms, attempt_2_ms=0.0,
            recovery_path="ORIGINAL_REQUEST_CONFLICT",
            recovery_success=False, error=attempt.outcome,
            excluded_refs=(external_ref,),
            details={
                "initial_members": [], "external_ref": external_ref,
                "external_mutation": "external-actor added, ETag v1 -> v2",
                "command_outcome": attempt.outcome,
            },
        ))
    finally:
        _close_case(case)

    case, setup_ms = _pair_case(
        scenario, sample, "DESIRED", if_match='"v1"',
        initial_members=None, version=1,
    )
    try:
        external_ref = _external_mutation(case, sample)
        state = _group_state(case)
        new_request = MutationRequest(
            provider_id=case.request.provider_id,
            tenant_id=case.request.tenant_id,
            client_id=case.request.client_id,
            endpoint_scope=case.request.endpoint_scope,
            request_ref=case.request.request_ref,
            member_id=case.request.member_id,
            group_id=case.request.group_id,
            operation=case.request.operation,
            if_match=state["etag"],
        )
        reconciler = DesiredStateReconciler(
            provider=case.provider, store=case.store, executor=case.executor
        )
        started = time.perf_counter()
        error = ""
        try:
            reconciler.reconcile(target, case.approval, case.request, now=sc.NOW)
        except (ApprovalVerificationError, ApprovalStateError) as exc:
            error = type(exc).__name__
        attempts_ms = _elapsed_ms(started)
        records.append(_build_record(
            scenario=scenario, pair_id=pair_id, sample=sample,
            strategy="DESIRED_ORIGINAL_APPROVAL", case=case,
            approval=case.approval, target=target, setup_ms=setup_ms,
            total_ms=round(setup_ms + attempts_ms, 3),
            attempt_1_ms=attempts_ms, attempt_2_ms=0.0,
            recovery_path="APPROVAL_BOUND_TO_OLD_DIGEST",
            recovery_success=False, error=error,
            excluded_refs=(external_ref,),
            details={
                "initial_members": [], "external_ref": external_ref,
                "new_etag": state["etag"],
                "new_request_digest": new_request.request_digest,
                "old_request_digest": case.request.request_digest,
                "needs_reauthorization": True,
            },
        ))
    finally:
        _close_case(case)

    case, setup_ms = _pair_case(
        scenario, sample, "DESIRED", if_match='"v1"',
        initial_members=None, version=1,
    )
    try:
        external_ref = _external_mutation(case, sample)
        state = _group_state(case)
        reauth_request = MutationRequest(
            provider_id=case.request.provider_id,
            tenant_id=case.request.tenant_id,
            client_id=case.request.client_id,
            endpoint_scope=case.request.endpoint_scope,
            request_ref=case.request.request_ref,
            member_id=case.request.member_id,
            group_id=case.request.group_id,
            operation=case.request.operation,
            if_match=state["etag"],
        )
        reauth_approval = case.authority.issue(
            agent_id="agent-iam-1",
            provider_id=sc.PROVIDER_ID,
            tenant_id=sc.TENANT_ID,
            member_id=reauth_request.member_id,
            group_id=reauth_request.group_id,
            operation=reauth_request.operation,
            request_ref=reauth_request.request_ref,
            request_digest=reauth_request.request_digest,
            approval_nonce=f"nonce-etag-reauth-{sample:03d}",
            policy_version=1,
            issued_at=sc.NOW,
            expires_at=sc.EXPIRES,
        )
        reconciler = DesiredStateReconciler(
            provider=case.provider, store=case.store, executor=case.executor
        )
        started = time.perf_counter()
        result = reconciler.reconcile(
            target, reauth_approval, reauth_request, now=sc.NOW
        )
        attempts_ms = _elapsed_ms(started)
        success = result.outcome == "APPLIED" and target.satisfied(_group_state(case)["members"])
        records.append(_build_record(
            scenario=scenario, pair_id=pair_id, sample=sample,
            strategy="DESIRED_REAUTHORIZED", case=case,
            approval=reauth_approval, target=target, setup_ms=setup_ms,
            total_ms=round(setup_ms + attempts_ms, 3),
            attempt_1_ms=attempts_ms, attempt_2_ms=0.0,
            recovery_path="FRESH_APPROVAL_FOR_CURRENT_ETAG",
            recovery_success=success,
            error="" if success else result.outcome,
            excluded_refs=(external_ref,),
            details={
                "initial_members": [], "external_ref": external_ref,
                "new_etag": state["etag"], "needs_reauthorization": True,
                "reauthorized_nonce": reauth_approval.approval_nonce,
                "second_outcome": result.outcome,
            },
        ))
    finally:
        _close_case(case)
    return records


SCENARIO_RUNNERS = {
    "TARGET_SATISFIED": run_target_satisfied_pair,
    "NORMAL_ADD": run_normal_add_pair,
    "RESPONSE_LOST": run_response_lost_pair,
    "PRECOMMIT_CRASH": run_precommit_crash_pair,
    "ETAG_CHANGED": run_etag_changed_pair,
}


def run_all(samples_per_scenario: int = 30) -> list[FairRecord]:
    records: list[FairRecord] = []
    for runner in SCENARIO_RUNNERS.values():
        for sample in range(1, samples_per_scenario + 1):
            records.extend(runner(sample))
    return records
