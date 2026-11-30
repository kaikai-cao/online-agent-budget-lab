"""T1-T8 plus concurrency scenarios for P2.2.

Each scenario records Provider dispatch, actual mutation, Journal INTENT/RESULT,
Receipt, and nullifier state. Gate rejection means the executor is never called,
so the Provider must show zero dispatch for that request.
"""

from __future__ import annotations

import tempfile
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from experiments.iam_mutation_recovery.approval import ApprovalAuthority, SignedApproval
from experiments.iam_mutation_recovery.command_executor import ExecutionAttempt
from experiments.iam_mutation_recovery.faults import FaultSpec
from experiments.iam_mutation_recovery.journal_adapter import create_journal_harness
from experiments.iam_mutation_recovery.model import MutationRequest
from experiments.iam_mutation_recovery.provider import ProviderSimulator
from experiments.iam_mutation_recovery.provider_store import ProviderStore

from . import integration as ix
from . import zk_gate

NOW = ix.NOW
PROVIDER_ID = ix.PROVIDER_ID
TENANT_ID = ix.TENANT_ID
CLIENT_ID = ix.CLIENT_ID
ENDPOINT_SCOPE = ix.ENDPOINT_SCOPE
EXPIRES = ix.EXPIRES


def _dispatch(case: ix.Case) -> int:
    return sum(case.provider.dispatch_counts.values())


def _mutation(case: ix.Case) -> int:
    return sum(case.provider.mutation_counts.values())


def _counts(case: ix.Case) -> dict[str, int]:
    return {
        "provider_dispatch": _dispatch(case),
        "state_mutation": _mutation(case),
        "journal_intent": case.executor.journal.journal_intent_count(
            case.executor.operation_id(case.approval, case.request)
        ),
        "journal_result": case.executor.journal.journal_result_count(
            case.executor.operation_id(case.approval, case.request)
        ),
    }


def _record(case: ix.Case, scenario: str, *, expected: str, gate: dict[str, Any] | None,
            attempt: ExecutionAttempt | None, note: str = "") -> dict[str, Any]:
    return {
        "scenario": scenario,
        "expected": expected,
        "gate_decision": gate["decision"] if gate else "NOT_INVOKED",
        "gate_field_binding_ok": gate["field_binding_ok"] if gate else None,
        "gate_verify_ms": gate["verify_ms"] if gate else None,
        "gate_store_ms": gate["store_ms"] if gate else None,
        "attempt_status": attempt.status if attempt else "NOT_EXECUTED",
        "outcome": attempt.outcome if attempt else None,
        "counts": _counts(case),
        "nullifier_rows": (
            zk_gate.store_row(case.nullifier_db, case.zk_public["nullifier"]).get("count")
            if case.zk_public else 0
        ),
        "note": note,
    }


def _final_members(case: ix.Case) -> list[str]:
    with case.store.connection() as con:
        return case.store.read_group(
            con, provider_id=PROVIDER_ID, tenant_id=TENANT_ID, group_id=case.group_id
        )["members"]


# ---------------------------- T1 ----------------------------
def t1_valid_add_member() -> dict[str, Any]:
    case = ix.make_case("t1")
    try:
        ix.issue_proof(case)
        gate = ix.authorize(case)
        attempt = ix.execute_attempt(case) if gate["decision"] == "ACCEPT_FIRST" else None
        bundle = None
        if attempt:
            op = case.executor.operation_id(case.approval, case.request)
            bd = case.executor.binding_digest(case.approval, case.request, op)
            bundle = ix.audit_bundle(case, operation_id=op, binding_digest=bd)
        rec = _record(case, "T1", expected="EXECUTE_SUCCESS", gate=gate,
                      attempt=attempt, note="valid proof + correct AddMember")
        rec["final_members"] = _final_members(case)
        rec["audit"] = bundle
        rec["pass"] = (
            gate["decision"] == "ACCEPT_FIRST"
            and attempt is not None and attempt.status == "SUCCEEDED"
            and _dispatch(case) == 1 and _mutation(case) == 1
            and bundle is not None and bundle["nullifier_count"] == 1
            and bundle["journal_operation_id"] == case.executor.operation_id(case.approval, case.request)
            and _final_members(case) == ["member-1"]
        )
        return rec
    finally:
        case.close()


# ---------------------------- T2 ----------------------------
def t2_wrong_operation() -> dict[str, Any]:
    """Valid AddMember proof, but the submitted public inputs are recomputed for
    a RemoveMember request. Field binding must reject before Provider dispatch."""
    case = ix.make_case("t2", operation="AddMember")
    try:
        ix.issue_proof(case)  # proof is for AddMember
        # Build a RemoveMember request/approval for field-substitution testing.
        alt = ix.make_case("t2-alt", operation="RemoveMember")
        try:
            # Submit the AddMember proof but claim RemoveMember-derived public inputs.
            ix.issue_proof(alt)
            alt_pub = alt.zk_public
            gate = ix.authorize(
                case,
                submitted_public=alt_pub,
                proof=zk_gate.ZkProof(
                    proof_hex=case.zk_proof_hex, proof_bytes=case.zk_proof_bytes,
                    public_inputs=case.zk_public, credential=case.zk_credential,
                ),
            )
            attempt = ix.execute_attempt(case) if gate["decision"].startswith("ACCEPT") else None
            rec = _record(case, "T2", expected="REJECT_BEFORE_DISPATCH", gate=gate,
                          attempt=attempt, note="valid AddMember proof + wrong RemoveMember public inputs")
            rec["pass"] = (
                gate["decision"] in {"REJECT_ANCHOR_PUBLIC_INPUT", "REJECT_FIELD_BINDING"}
                and attempt is None and _dispatch(case) == 0 and _mutation(case) == 0
            )
            return rec
        finally:
            alt.close()
    finally:
        case.close()


# ---------------------------- T3 ----------------------------
def t3_member_group_change() -> dict[str, Any]:
    """Change member_id/group_id in the submitted mapping -> op_digest changes
    -> field binding rejects; Provider must not dispatch."""
    case = ix.make_case("t3")
    try:
        ix.issue_proof(case)
        alt = ix.make_case("t3-alt", member_id="member-2", group_id="team-beta")
        try:
            ix.issue_proof(alt)
            alt_pub = alt.zk_public
            gate = ix.authorize(
                case,
                submitted_public=alt_pub,
                proof=zk_gate.ZkProof(
                    proof_hex=case.zk_proof_hex, proof_bytes=case.zk_proof_bytes,
                    public_inputs=case.zk_public, credential=case.zk_credential,
                ),
            )
            attempt = ix.execute_attempt(case) if gate["decision"].startswith("ACCEPT") else None
            rec = _record(case, "T3", expected="REJECT_BEFORE_DISPATCH", gate=gate,
                          attempt=attempt, note="member_id/group_id changed in submitted mapping")
            rec["pass"] = (
                gate["decision"] in {"REJECT_ANCHOR_PUBLIC_INPUT", "REJECT_FIELD_BINDING"}
                and attempt is None and _dispatch(case) == 0 and _mutation(case) == 0
            )
            return rec
        finally:
            alt.close()
    finally:
        case.close()


# ---------------------------- T4 ----------------------------
def t4_request_ref_replace() -> dict[str, Any]:
    case = ix.make_case("t4")
    try:
        ix.issue_proof(case)
        alt = ix.make_case("t4-alt", request_ref="req-replaced")
        try:
            ix.issue_proof(alt)
            alt_pub = alt.zk_public
            gate = ix.authorize(
                case,
                submitted_public=alt_pub,
                proof=zk_gate.ZkProof(
                    proof_hex=case.zk_proof_hex, proof_bytes=case.zk_proof_bytes,
                    public_inputs=case.zk_public, credential=case.zk_credential,
                ),
            )
            attempt = ix.execute_attempt(case) if gate["decision"].startswith("ACCEPT") else None
            rec = _record(case, "T4", expected="REJECT_BEFORE_DISPATCH", gate=gate,
                          attempt=attempt, note="request_ref replaced")
            rec["pass"] = (
                gate["decision"] in {"REJECT_ANCHOR_PUBLIC_INPUT", "REJECT_FIELD_BINDING"}
                and attempt is None and _dispatch(case) == 0 and _mutation(case) == 0
            )
            return rec
        finally:
            alt.close()
    finally:
        case.close()


# ---------------------------- T5 ----------------------------
def t5_op_digest_modify() -> dict[str, Any]:
    case = ix.make_case("t5")
    try:
        ix.issue_proof(case)
        bad_pub = dict(case.zk_public)
        bad_pub["op_digest"] = "99999999999999999999999999999999999"
        gate = ix.authorize(case, submitted_public=bad_pub)
        attempt = ix.execute_attempt(case) if gate["decision"].startswith("ACCEPT") else None
        rec = _record(case, "T5", expected="REJECT_BEFORE_DISPATCH", gate=gate,
                      attempt=attempt, note="op_digest replaced with arbitrary value")
        rec["pass"] = (
            gate["decision"] in {"REJECT_ANCHOR_PUBLIC_INPUT", "REJECT_FIELD_BINDING"}
            and attempt is None and _dispatch(case) == 0 and _mutation(case) == 0
        )
        return rec
    finally:
        case.close()


# ---------------------------- T6 ----------------------------
def t6_duplicate_same_operation() -> dict[str, Any]:
    """Same authorized instance submitted twice: recovery allowed, but no
    second state mutation."""
    case = ix.make_case("t6")
    try:
        ix.issue_proof(case)
        g1 = ix.authorize(case)
        a1 = ix.execute_attempt(case) if g1["decision"] == "ACCEPT_FIRST" else None
        g2 = ix.authorize(case)
        a2 = ix.execute_attempt(case) if g2["decision"] == "RECOVERY_ALLOWED" else None
        op = case.executor.operation_id(case.approval, case.request)
        bd = case.executor.binding_digest(case.approval, case.request, op)
        bundle = ix.audit_bundle(case, operation_id=op, binding_digest=bd)
        rec = _record(case, "T6", expected="RECOVERY_NO_SECOND_MUTATION", gate=g2,
                      attempt=a2, note="first=ACCEPT_FIRST, second=RECOVERY_ALLOWED")
        rec["first_attempt_status"] = a1.status if a1 else None
        rec["second_attempt_status"] = a2.status if a2 else None
        rec["final_members"] = _final_members(case)
        rec["nullifier_consume_count"] = (bundle["nullifier_row"] or {}).get("consume_count")
        rec["pass"] = (
            g1["decision"] == "ACCEPT_FIRST" and a1 is not None and a1.status == "SUCCEEDED"
            and g2["decision"] == "RECOVERY_ALLOWED" and a2 is not None
            and a2.status in {"RECOVERED", "SUCCEEDED"}
            and _mutation(case) == 1 and bundle["nullifier_count"] == 1
            and bundle["nullifier_row"]["consume_count"] == 2
            and _final_members(case) == ["member-1"]
        )
        return rec
    finally:
        case.close()


# ---------------------------- T7 ----------------------------
def t7_response_lost_recovery() -> dict[str, Any]:
    """Provider commits but response is lost, Journal RESULT not yet written.
    Retry with the same proof must recover (no second mutation)."""
    case = ix.make_case("t7")
    try:
        ix.issue_proof(case)
        g1 = ix.authorize(case)
        a1 = ix.execute_attempt(
            case, fault=FaultSpec(after_commit_before_response=True)
        ) if g1["decision"] == "ACCEPT_FIRST" else None
        g2 = ix.authorize(case)
        a2 = ix.execute_attempt(case) if g2["decision"] == "RECOVERY_ALLOWED" else None
        op = case.executor.operation_id(case.approval, case.request)
        bd = case.executor.binding_digest(case.approval, case.request, op)
        bundle = ix.audit_bundle(case, operation_id=op, binding_digest=bd)
        rec = _record(case, "T7", expected="RECOVERY_AFTER_RESPONSE_LOST", gate=g2,
                      attempt=a2, note="fault=after_commit_before_response, then retry")
        rec["first_attempt_status"] = a1.status if a1 else None
        rec["first_error_code"] = a1.error_code if a1 else None
        rec["second_attempt_status"] = a2.status if a2 else None
        rec["final_members"] = _final_members(case)
        rec["nullifier_consume_count"] = (bundle["nullifier_row"] or {}).get("consume_count")
        rec["pass"] = (
            g1["decision"] == "ACCEPT_FIRST"
            and a1 is not None and a1.status == "UNKNOWN"
            and g2["decision"] == "RECOVERY_ALLOWED"
            and a2 is not None and a2.status in {"RECOVERED", "SUCCEEDED"}
            and _mutation(case) == 1
            and bundle["journal_operation_id"] == op
            and bundle["nullifier_count"] == 1
            and _final_members(case) == ["member-1"]
        )
        return rec
    finally:
        case.close()


# ---------------------------- T8 ----------------------------
def t8_proof_reuse_different_operation() -> dict[str, Any]:
    """Same proof/nullifier submitted for a different IAM operation. The nullifier
    store must reject (different operation_id/binding_digest) and the Provider
    must not receive the second request."""
    case = ix.make_case("t8", operation="AddMember")
    try:
        ix.issue_proof(case)
        g1 = ix.authorize(case)
        a1 = ix.execute_attempt(case) if g1["decision"] == "ACCEPT_FIRST" else None
        # Construct a distinct operation B (RemoveMember, different ref) in a
        # separate case, but reuse the SAME proof/nullifier from case A.
        alt = ix.make_case(
            "t8-b", operation="RemoveMember", member_id="member-1",
            group_id="team-alpha", request_ref="req-op-b", nonce="nonce-op-b",
        )
        try:
            # Submit the original proof/public inputs but with operation B's id.
            op_b = alt.executor.operation_id(alt.approval, alt.request)
            bd_b = alt.executor.binding_digest(alt.approval, alt.request, op_b)
            payload = {
                "anchor": case.zk_anchor,
                "credential": case.zk_credential,
                "context": ix.credential_context(alt),
                "submitted_public": case.zk_public,
                "proof_hex": case.zk_proof_hex,
                "operation_id": op_b,
                "binding_digest": bd_b,
                "created_at": NOW,
            }
            # Original credential/context cannot be reused for operation B.
            gate_raw = zk_gate.authorize_anchor(
                payload,
                case.verifier_config_path,
                nullifier_db=case.nullifier_db,
                now=NOW,
            )
            rec = _record(case, "T8", expected="REJECT_PROOF_REUSE", gate=gate_raw,
                          attempt=None, note="same proof/nullifier, different operation_id")
            rec["first_attempt_status"] = a1.status if a1 else None
            rec["mutations_for_A"] = case.provider.mutation_counts.get(case.request.request_ref, 0)
            rec["pass"] = (
                g1["decision"] == "ACCEPT_FIRST" and a1 is not None and a1.status == "SUCCEEDED"
                and gate_raw["decision"] in {
                    "REJECT_CREDENTIAL_CONTEXT", "REJECT_ANCHOR_APPROVAL", "REJECT_FIELD_BINDING",
                    "REJECT_OPERATION_MISMATCH", "REJECT_BINDING_MISMATCH"
                }
                and _dispatch(alt) == 0 and _mutation(alt) == 0
                and case.provider.mutation_counts.get(case.request.request_ref, 0) == 1
            )
            return rec
        finally:
            alt.close()
    finally:
        case.close()


# ---------------------------- Concurrency ----------------------------
def c1_concurrent_two_operations_one_nullifier() -> dict[str, Any]:
    case = ix.make_case("c1")
    try:
        ix.issue_proof(case)
        # No pre-consumption: both workers race on the SAME nullifier with two
        # DIFFERENT operation ids. Exactly one may win.
        barrier = threading.Barrier(2)
        results: list[dict[str, Any]] = []

        def worker(op_id: str, bind: str) -> None:
            barrier.wait()
            payload = {
                "anchor": case.zk_anchor,
                "credential": case.zk_credential,
                "context": ix.credential_context(case),
                "submitted_public": case.zk_public,
                "proof_hex": case.zk_proof_hex,
                "operation_id": op_id,
                "binding_digest": bind,
                "created_at": NOW,
            }
            results.append(zk_gate.authorize_anchor(
                payload,
                case.verifier_config_path,
                nullifier_db=case.nullifier_db,
                now=NOW,
            ))

        t1 = threading.Thread(target=worker, args=("op-A", "bind-A"))
        t2 = threading.Thread(target=worker, args=("op-B", "bind-B"))
        t1.start(); t2.start(); t1.join(); t2.join()
        decisions = [r["decision"] for r in results]
        accepted = sum(1 for r in results if r["proof_valid"] and r["nullifier_decision"] in {"ACCEPT_FIRST", "RECOVERY_ALLOWED"})
        return {
            "scenario": "C1", "expected": "ONE_ACCEPT_ONE_REJECT",
            "decisions": decisions,
            "nullifier_rows": zk_gate.store_row(case.nullifier_db, case.zk_public["nullifier"]).get("count"),
            "pass": len(decisions) == 2 and accepted >= 1
            and any(r["nullifier_decision"] in {"REJECT_OPERATION_MISMATCH", "REJECT_BINDING_MISMATCH"} for r in results),
        }
    finally:
        case.close()


def c2_concurrent_same_operation_recovery() -> dict[str, Any]:
    case = ix.make_case("c2")
    try:
        ix.issue_proof(case)
        barrier = threading.Barrier(4)
        results: list[dict[str, Any]] = []

        def worker() -> None:
            barrier.wait()
            results.append(ix.authorize(case))

        threads = [threading.Thread(target=worker) for _ in range(4)]
        for t in threads: t.start()
        for t in threads: t.join()
        decisions = [r["decision"] for r in results]
        row = zk_gate.store_row(case.nullifier_db, case.zk_public["nullifier"])
        return {
            "scenario": "C2", "expected": "ALL_RECOVERY_ACCEPTED",
            "decisions": decisions,
            "consume_count": (row.get("row") or {}).get("consume_count"),
            "pass": all(d in {"ACCEPT_FIRST", "RECOVERY_ALLOWED"} for d in decisions)
            and (row.get("row") or {}).get("consume_count") == 4,
        }
    finally:
        case.close()


ALL_SCENARIOS: list[Callable[[], dict[str, Any]]] = [
    t1_valid_add_member,
    t2_wrong_operation,
    t3_member_group_change,
    t4_request_ref_replace,
    t5_op_digest_modify,
    t6_duplicate_same_operation,
    t7_response_lost_recovery,
    t8_proof_reuse_different_operation,
    c1_concurrent_two_operations_one_nullifier,
    c2_concurrent_same_operation_recovery,
]
