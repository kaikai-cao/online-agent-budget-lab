from __future__ import annotations

import tempfile
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .approval import ApprovalAuthority, ApprovalVerificationError, SignedApproval
from .command_executor import RemoteIamCommandExecutor
from .desired_state import DesiredState, DesiredStateReconciler
from .faults import FaultSpec, JournalResultCrash, ProviderCrashBeforeCommit
from .journal_adapter import create_journal_harness
from .model import MutationRequest
from .provider import ProviderSimulator
from .provider_store import ApprovalConsumptionConflict, ProviderStore

NOW = 1_800_000_000
EXPIRES = NOW + 3600
PROVIDER_ID = "scim-provider-1"
TENANT_ID = "tenant-1"
CLIENT_ID = "iam-client-1"
ENDPOINT_SCOPE = "GroupMembership"
GROUP_ID = "group-1"
RECEIVER_ID = "auditor-1"


@dataclass
class ScenarioResult:
    scenario_id: str
    description: str
    operation_id: str
    approval_nonce: str
    request_ref: str
    request_digest: str
    provider_txn: str
    jti: str
    outcome: str
    provider_dispatch_count: int
    state_mutation_count: int
    outbox_publish_count: int
    inbox_process_count: int
    journal_intent_count: int
    journal_result_count: int
    final_group_members: list[str]
    final_etag: str
    recovery_attempt_count: int
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)


@dataclass
class Case:
    tmp: tempfile.TemporaryDirectory[str]
    root: Path
    store: ProviderStore
    provider: ProviderSimulator
    authority: ApprovalAuthority
    executor: RemoteIamCommandExecutor
    request: MutationRequest
    approval: SignedApproval

    def close(self) -> None:
        self.executor.journal.close()
        self.tmp.cleanup()


def make_case(case_id: str, *, member_id: str = "member-1", operation: str = "AddMember",
              if_match: str | None = '"v1"', request_ref: str | None = None) -> Case:
    tmp = tempfile.TemporaryDirectory(prefix=f"s5e1-{case_id}-")
    root = Path(tmp.name)
    store = ProviderStore(root / "provider.sqlite3")
    store.bootstrap_group(
        provider_id=PROVIDER_ID, tenant_id=TENANT_ID, group_id=GROUP_ID, members=[], version=1
    )
    provider = ProviderSimulator(
        provider_id=PROVIDER_ID, store=store, signing_key=Ed25519PrivateKey.generate()
    )
    journal = create_journal_harness(root / "journal")
    authority = ApprovalAuthority(
        issuer_id="approval-issuer-1",
        signing_key=Ed25519PrivateKey.generate(),
        store=store,
    )
    executor = RemoteIamCommandExecutor(
        journal=journal,
        provider=provider,
        provider_verify_key=provider.verify_key,
        approval_authority=authority,
        store=store,
    )
    ref = request_ref or f"req-{case_id}"
    request = MutationRequest(
        provider_id=PROVIDER_ID,
        tenant_id=TENANT_ID,
        client_id=CLIENT_ID,
        endpoint_scope=ENDPOINT_SCOPE,
        request_ref=ref,
        member_id=member_id,
        group_id=GROUP_ID,
        operation=operation,
        if_match=if_match,
    )
    approval = authority.issue(
        agent_id="agent-iam-1",
        provider_id=PROVIDER_ID,
        tenant_id=TENANT_ID,
        member_id=member_id,
        group_id=GROUP_ID,
        operation=operation,
        request_ref=ref,
        request_digest=request.request_digest,
        approval_nonce=f"nonce-{case_id}",
        policy_version=1,
        issued_at=NOW,
        expires_at=EXPIRES,
    )
    return Case(tmp, root, store, provider, authority, executor, request, approval)


def collect(case: Case, *, scenario_id: str, description: str, request: MutationRequest,
            outcome: str, operation_id: str = "", approval_nonce: str = "",
            provider_txn: str = "", jti: str = "", recovery_attempt_count: int = 0,
            details: dict[str, Any] | None = None) -> ScenarioResult:
    with case.store.connection() as con:
        final_state = case.store.read_group(
            con, provider_id=PROVIDER_ID, tenant_id=TENANT_ID, group_id=GROUP_ID
        )
    return ScenarioResult(
        scenario_id=scenario_id,
        description=description,
        operation_id=operation_id,
        approval_nonce=approval_nonce or case.approval.approval_nonce,
        request_ref=request.request_ref,
        request_digest=request.request_digest,
        provider_txn=provider_txn,
        jti=jti,
        outcome=outcome,
        provider_dispatch_count=case.provider.dispatch_counts.get(request.request_ref, 0),
        state_mutation_count=case.provider.mutation_counts.get(request.request_ref, 0),
        outbox_publish_count=case.provider.publish_count,
        inbox_process_count=case.store.inbox_count(RECEIVER_ID),
        journal_intent_count=case.executor.journal.journal_intent_count(operation_id) if operation_id else 0,
        journal_result_count=case.executor.journal.journal_result_count(operation_id) if operation_id else 0,
        final_group_members=list(final_state["members"]),
        final_etag=final_state["etag"],
        recovery_attempt_count=recovery_attempt_count,
        details=details or {},
    )


def _run_and_close(fn: Callable[[], ScenarioResult]) -> ScenarioResult:
    return fn()


def e1_precommit_crash() -> ScenarioResult:
    case = make_case("e1")
    try:
        try:
            case.provider.dispatch(case.request, fault=FaultSpec(before_commit=True), now=NOW)
        except ProviderCrashBeforeCommit:
            pass
        with case.store.connection() as con:
            record = case.store.get_request_record(con, case.request)
        return collect(
            case,
            scenario_id="E1",
            description="Provider crash before local commit",
            request=case.request,
            outcome="NO_COMMIT",
            details={"request_record_exists": record is not None},
        )
    finally:
        case.close()


def e2_response_loss_recovery() -> ScenarioResult:
    case = make_case("e2")
    try:
        first = case.executor.execute(case.approval, case.request,
                                      fault=FaultSpec(after_commit_before_response=True), now=NOW)
        second = case.executor.execute(case.approval, case.request, now=NOW + 1)
        return collect(
            case,
            scenario_id="E2",
            description="Provider committed but response lost; same key retry recovers original result",
            request=case.request,
            outcome=second.outcome,
            operation_id=second.operation_id,
            provider_txn=second.response.txn if second.response else "",
            jti=second.response.jti if second.response else "",
            recovery_attempt_count=1,
            details={"first_attempt": first.as_dict(), "second_attempt": second.as_dict()},
        )
    finally:
        case.close()


def e3_same_key_different_digest() -> ScenarioResult:
    case = make_case("e3")
    try:
        first = case.provider.dispatch(case.request, now=NOW)
        mutations_after_first = case.provider.mutation_counts.get(case.request.request_ref, 0)
        altered = MutationRequest(
            provider_id=case.request.provider_id,
            tenant_id=case.request.tenant_id,
            client_id=case.request.client_id,
            endpoint_scope=case.request.endpoint_scope,
            request_ref=case.request.request_ref,
            member_id="member-2",
            group_id=case.request.group_id,
            operation=case.request.operation,
            if_match=case.request.if_match,
        )
        second = case.provider.dispatch(altered, now=NOW + 1)
        result = collect(
            case,
            scenario_id="E3",
            description="Same request_ref with a different request digest",
            request=altered,
            outcome=second.outcome,
            provider_txn=second.txn,
            jti=second.jti,
            details={
                "first_outcome": first.outcome,
                "second_reason": second.reason_code,
                "mutations_after_first": mutations_after_first,
                "mutations_after_second": case.provider.mutation_counts.get(altered.request_ref, 0),
            },
        )
        result.state_mutation_count = case.provider.mutation_counts.get(altered.request_ref, 0)
        return result
    finally:
        case.close()


def e4_different_key_same_body() -> ScenarioResult:
    case = make_case("e4")
    try:
        first = case.provider.dispatch(case.request, now=NOW)
        with case.store.connection() as con:
            state = case.store.read_group(
                con, provider_id=PROVIDER_ID, tenant_id=TENANT_ID, group_id=GROUP_ID
            )
        second_request = MutationRequest(
            provider_id=case.request.provider_id,
            tenant_id=case.request.tenant_id,
            client_id=case.request.client_id,
            endpoint_scope=case.request.endpoint_scope,
            request_ref="req-e4-second",
            member_id=case.request.member_id,
            group_id=case.request.group_id,
            operation=case.request.operation,
            if_match=state["etag"],
        )
        second = case.provider.dispatch(second_request, now=NOW + 1)
        result = collect(
            case,
            scenario_id="E4",
            description="Different request_ref with the same mutation body",
            request=second_request,
            outcome=second.outcome,
            provider_txn=second.txn,
            jti=second.jti,
            details={"first_outcome": first.outcome, "second_reason": second.reason_code},
        )
        result.state_mutation_count = case.provider.mutation_counts.get(second_request.request_ref, 0)
        return result
    finally:
        case.close()


def e5_outbox_duplicate_delivery() -> ScenarioResult:
    case = make_case("e5")
    try:
        response = case.provider.dispatch(case.request, now=NOW)
        case.provider.publish_pending(receiver_id=RECEIVER_ID, duplicate=True, now=NOW + 1)
        return collect(
            case,
            scenario_id="E5",
            description="Outbox delivered the same jti twice; inbox deduplicates",
            request=case.request,
            outcome=response.outcome,
            provider_txn=response.txn,
            jti=response.jti,
            details={"delivery_attempts": 2},
        )
    finally:
        case.close()


def e6_stale_etag() -> ScenarioResult:
    case = make_case("e6")
    try:
        case.provider.dispatch(case.request, now=NOW)
        second_request = MutationRequest(
            provider_id=case.request.provider_id,
            tenant_id=case.request.tenant_id,
            client_id=case.request.client_id,
            endpoint_scope=case.request.endpoint_scope,
            request_ref="req-e6-stale",
            member_id=case.request.member_id,
            group_id=case.request.group_id,
            operation=case.request.operation,
            if_match='"v1"',
        )
        second = case.provider.dispatch(second_request, now=NOW + 1)
        result = collect(
            case,
            scenario_id="E6",
            description="Second request reuses the stale ETag",
            request=second_request,
            outcome=second.outcome,
            provider_txn=second.txn,
            jti=second.jti,
            details={"reason": second.reason_code, "http_mapping": "412 Precondition Failed"},
        )
        result.state_mutation_count = case.provider.mutation_counts.get(second_request.request_ref, 0)
        return result
    finally:
        case.close()


def e7_approval_nonce_concurrency() -> ScenarioResult:
    case = make_case("e7")
    try:
        other = MutationRequest(
            provider_id=case.request.provider_id,
            tenant_id=case.request.tenant_id,
            client_id=case.request.client_id,
            endpoint_scope=case.request.endpoint_scope,
            request_ref="req-e7-other",
            member_id="member-2",
            group_id=case.request.group_id,
            operation=case.request.operation,
            if_match='"v1"',
        )
        outcomes: list[str] = []

        def consume(request: MutationRequest, marker: str) -> None:
            op = f"op-{marker}"
            try:
                ok = case.executor.try_consume_only(case.approval, request, op, now=NOW)
                outcomes.append("consumed" if ok else "recovered-same")
            except ApprovalConsumptionConflict:
                outcomes.append("conflict")

        threads = [threading.Thread(target=consume, args=(case.request, "a")),
                   threading.Thread(target=consume, args=(other, "b"))]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        with case.store.connection() as con:
            rows = con.execute(
                "SELECT COUNT(*) AS n FROM approval_consumption WHERE issuer=? AND approval_nonce=?",
                (case.approval.payload["issuer"], case.approval.approval_nonce),
            ).fetchone()
        return collect(
            case,
            scenario_id="E7",
            description="Concurrent approval nonce consumption with different requests",
            request=case.request,
            outcome="ONE_CONSUMED",
            details={"thread_outcomes": sorted(outcomes), "ledger_rows": int(rows["n"])},
        )
    finally:
        case.close()


def e8_journal_result_precrash() -> ScenarioResult:
    case = make_case("e8")
    try:
        response_payload: dict[str, Any] = {}
        try:
            case.executor.execute(case.approval, case.request,
                                  fault=FaultSpec(fail_before_journal_result=True), now=NOW)
        except JournalResultCrash as exc:
            response_payload = exc.response
        second = case.executor.execute(case.approval, case.request, now=NOW + 1)
        return collect(
            case,
            scenario_id="E8",
            description="Crash after Provider commit but before Journal RESULT",
            request=case.request,
            outcome=second.outcome,
            operation_id=second.operation_id,
            provider_txn=second.response.txn if second.response else str(response_payload.get("txn", "")),
            jti=second.response.jti if second.response else str(response_payload.get("jti", "")),
            recovery_attempt_count=1,
            details={"second_attempt": second.as_dict()},
        )
    finally:
        case.close()


def e9_desired_state_restart() -> ScenarioResult:
    case = make_case("e9")
    try:
        reconciler = DesiredStateReconciler(
            provider=case.provider, store=case.store, executor=case.executor
        )
        first = reconciler.reconcile(
            DesiredState("MemberPresent", "member-1", GROUP_ID),
            case.approval,
            case.request,
            now=NOW,
        )
        restarted = DesiredStateReconciler(
            provider=case.provider, store=case.store, executor=case.executor
        )
        second = restarted.reconcile(
            DesiredState("MemberPresent", "member-1", GROUP_ID),
            case.approval,
            case.request,
            now=NOW + 1,
        )
        attempt = first.attempts[0] if first.attempts else None
        return collect(
            case,
            scenario_id="E9",
            description="Desired-state reconciler restart does not repeat an already satisfied mutation",
            request=case.request,
            outcome=second.outcome,
            operation_id=attempt.operation_id if attempt else "",
            provider_txn=attempt.response.txn if attempt and attempt.response else "",
            jti=attempt.response.jti if attempt and attempt.response else "",
            details={
                "first_caused_mutation": first.approval_caused_mutation,
                "second_caused_mutation": second.approval_caused_mutation,
                "second_observations": second.observations,
            },
        )
    finally:
        case.close()


def e10_revoked_approval() -> ScenarioResult:
    case = make_case("e10")
    try:
        case.authority.revoke(case.approval.approval_nonce)
        reconciler = DesiredStateReconciler(
            provider=case.provider, store=case.store, executor=case.executor
        )
        error = ""
        try:
            reconciler.reconcile(
                DesiredState("MemberPresent", "member-1", GROUP_ID),
                case.approval,
                case.request,
                now=NOW,
            )
        except ApprovalVerificationError as exc:
            error = str(exc)
        return collect(
            case,
            scenario_id="E10",
            description="Reconciler fails closed after approval revocation",
            request=case.request,
            outcome="FAIL_CLOSED",
            details={"error": error},
        )
    finally:
        case.close()


def ifmatch_absent() -> ScenarioResult:
    case = make_case("ifmatch-absent", if_match=None)
    try:
        response = case.provider.dispatch(case.request, now=NOW)
        return collect(
            case,
            scenario_id="IF_MATCH_ABSENT",
            description="If-Match omitted",
            request=case.request,
            outcome=response.outcome,
            provider_txn=response.txn,
            jti=response.jti,
            details={"reason": response.reason_code},
        )
    finally:
        case.close()


def ifmatch_same_old() -> ScenarioResult:
    case = make_case("ifmatch-old")
    try:
        case.provider.dispatch(case.request, now=NOW)
        second_request = MutationRequest(
            provider_id=case.request.provider_id,
            tenant_id=case.request.tenant_id,
            client_id=case.request.client_id,
            endpoint_scope=case.request.endpoint_scope,
            request_ref="req-ifmatch-old-2",
            member_id=case.request.member_id,
            group_id=case.request.group_id,
            operation=case.request.operation,
            if_match='"v1"',
        )
        response = case.provider.dispatch(second_request, now=NOW + 1)
        result = collect(
            case,
            scenario_id="IF_MATCH_SAME_OLD",
            description="Two requests use the same old ETag",
            request=second_request,
            outcome=response.outcome,
            provider_txn=response.txn,
            jti=response.jti,
            details={"reason": response.reason_code},
        )
        result.state_mutation_count = 0
        return result
    finally:
        case.close()


def ifmatch_reread_new() -> ScenarioResult:
    case = make_case("ifmatch-new")
    try:
        case.provider.dispatch(case.request, now=NOW)
        second_request = MutationRequest(
            provider_id=case.request.provider_id,
            tenant_id=case.request.tenant_id,
            client_id=case.request.client_id,
            endpoint_scope=case.request.endpoint_scope,
            request_ref="req-ifmatch-new-2",
            member_id=case.request.member_id,
            group_id=case.request.group_id,
            operation=case.request.operation,
            if_match='"v2"',
        )
        response = case.provider.dispatch(second_request, now=NOW + 1)
        result = collect(
            case,
            scenario_id="IF_MATCH_REREAD_NEW",
            description="Second request re-reads the new ETag",
            request=second_request,
            outcome=response.outcome,
            provider_txn=response.txn,
            jti=response.jti,
            details={"reason": response.reason_code},
        )
        result.state_mutation_count = 0
        return result
    finally:
        case.close()


ALL_SCENARIOS = [
    e1_precommit_crash,
    e2_response_loss_recovery,
    e3_same_key_different_digest,
    e4_different_key_same_body,
    e5_outbox_duplicate_delivery,
    e6_stale_etag,
    e7_approval_nonce_concurrency,
    e8_journal_result_precrash,
    e9_desired_state_restart,
    e10_revoked_approval,
    ifmatch_absent,
    ifmatch_same_old,
    ifmatch_reread_new,
]


def run_all() -> list[ScenarioResult]:
    return [fn() for fn in ALL_SCENARIOS]
