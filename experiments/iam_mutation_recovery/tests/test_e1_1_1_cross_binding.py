from __future__ import annotations

import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeout
from typing import Any
from unittest.mock import patch

from online_budget.canonical import digest
from online_budget.execution_receipts import (
    ExecutionReceipt,
    sign_execution_receipt,
    verify_execution_receipt,
)

from experiments.iam_mutation_recovery import scenarios as sc
from experiments.iam_mutation_recovery.approval import ApprovalVerificationError
from experiments.iam_mutation_recovery.command_executor import JournalCrossBindingError
from experiments.iam_mutation_recovery.model import MutationRequest
from experiments.iam_mutation_recovery.provider_store import ApprovalStateError

LAST_RACE_RECORDS: list[dict[str, Any]] = []


def _close_case(case) -> None:
    """Stop the in-process journal before removing temp files, with bounded cleanup retries."""
    case.executor.journal.close()
    for _ in range(25):
        try:
            case.tmp.cleanup()
            return
        except PermissionError:
            time.sleep(0.02)
    case.tmp.cleanup()


def _case_with_result(name: str):
    case = sc.make_case(name)
    attempt = case.executor.execute(case.approval, case.request, now=sc.NOW)
    operation_id = attempt.operation_id
    binding_digest = case.executor.binding_digest(
        case.approval, case.request, operation_id
    )
    entry = case.executor.journal.client.get_entry(
        operation_id=operation_id, phase="RESULT"
    )
    assert entry is not None
    return case, attempt, operation_id, binding_digest, entry


def _receipt_from(entry: dict[str, Any]) -> ExecutionReceipt:
    return ExecutionReceipt.from_dict(entry["envelope"]["execution_receipt"])


def run_revoke_consume_race(*, rounds: int = 20, timeout_seconds: float = 5.0) -> list[dict[str, Any]]:
    """Run a real two-thread revoke/consume race and record every round."""
    records: list[dict[str, Any]] = []
    LAST_RACE_RECORDS.clear()

    for round_index in range(1, rounds + 1):
        case = sc.make_case(f"race-{round_index}")
        barrier = threading.Barrier(2, timeout=timeout_seconds)
        events: list[dict[str, Any]] = []
        event_lock = threading.Lock()
        started = time.perf_counter()

        def record(action: str, phase: str, outcome: str) -> None:
            with event_lock:
                events.append({
                    "action": action,
                    "phase": phase,
                    "outcome": outcome,
                    "elapsed_ms": round((time.perf_counter() - started) * 1000, 3),
                })

        def do_revoke() -> str:
            barrier.wait()
            record("REVOKE", "BEGIN", "WAITING_FOR_SQLITE_WRITE_LOCK")
            try:
                case.authority.revoke(case.approval.approval_nonce)
                record("REVOKE", "COMMIT", "REVOKED")
                return "REVOKED"
            except Exception as exc:
                record("REVOKE", "ERROR", type(exc).__name__)
                return f"ERROR:{type(exc).__name__}"

        def do_consume() -> str:
            barrier.wait()
            record("CONSUME", "BEGIN", "WAITING_FOR_SQLITE_WRITE_LOCK")
            try:
                consumed = case.executor.try_consume_only(
                    case.approval, case.request,
                    case.executor.operation_id(case.approval, case.request),
                    now=sc.NOW,
                )
                outcome = "CONSUMED" if consumed else "RECOVERED_SAME"
                record("CONSUME", "COMMIT", outcome)
                return outcome
            except ApprovalStateError as exc:
                record("CONSUME", "REJECTED", type(exc).__name__)
                return "APPROVAL_NOT_ACTIVE"
            except Exception as exc:
                record("CONSUME", "ERROR", type(exc).__name__)
                return f"ERROR:{type(exc).__name__}"

        try:
            with ThreadPoolExecutor(max_workers=2) as pool:
                revoke_future = pool.submit(do_revoke)
                consume_future = pool.submit(do_consume)
                revoke_result = revoke_future.result(timeout=timeout_seconds)
                consume_result = consume_future.result(timeout=timeout_seconds)
        except FutureTimeout as exc:
            _close_case(case)
            raise AssertionError(f"race round {round_index} timed out") from exc

        with case.store.connection() as con:
            approval_row = con.execute(
                "SELECT status FROM approvals WHERE issuer=? AND approval_nonce=?",
                (case.approval.payload["issuer"], case.approval.approval_nonce),
            ).fetchone()
            consumption_rows = int(con.execute(
                "SELECT COUNT(*) AS n FROM approval_consumption WHERE issuer=? AND approval_nonce=?",
                (case.approval.payload["issuer"], case.approval.approval_nonce),
            ).fetchone()["n"])
        approval_status = str(approval_row["status"])
        current_operation = ""
        different_request_reused = False

        if consume_result == "APPROVAL_NOT_ACTIVE" and revoke_result == "REVOKED":
            linearization = "REVOKE_FIRST"
            if consumption_rows != 0:
                _close_case(case)
                raise AssertionError("REVOKE_FIRST round has a nonce consumption row")
            try:
                case.executor.execute(case.approval, case.request, now=sc.NOW + 1)
                _close_case(case)
                raise AssertionError("REVOKE_FIRST round unexpectedly executed Provider")
            except ApprovalStateError:
                current_operation = "FAIL_CLOSED"
            explanation = (
                "REVOKE committed before CONSUME; consume saw status REVOKED, no nonce was "
                "consumed, and Provider was not called."
            )
        elif consume_result == "CONSUMED" and revoke_result == "REVOKED":
            linearization = "CONSUME_FIRST"
            if consumption_rows != 1 or approval_status != "REVOKED":
                _close_case(case)
                raise AssertionError("CONSUME_FIRST round has inconsistent approval state")
            attempt = case.executor.execute(case.approval, case.request, now=sc.NOW + 1)
            if attempt.status not in {"SUCCEEDED", "RECOVERED"} or attempt.outcome != "APPLIED":
                _close_case(case)
                raise AssertionError("CONSUME_FIRST round could not recover the committed operation")
            current_operation = f"{attempt.status}/{attempt.outcome}"
            different = MutationRequest(
                provider_id=case.request.provider_id,
                tenant_id=case.request.tenant_id,
                client_id=case.request.client_id,
                endpoint_scope=case.request.endpoint_scope,
                request_ref=f"req-race-{round_index}-other",
                member_id="member-2",
                group_id=case.request.group_id,
                operation=case.request.operation,
                if_match=case.request.if_match,
            )
            try:
                case.executor.execute(case.approval, different, now=sc.NOW + 2)
                different_request_reused = True
            except (ApprovalVerificationError, ApprovalStateError):
                different_request_reused = False
            if different_request_reused:
                _close_case(case)
                raise AssertionError("different request reused the consumed nonce")
            explanation = (
                "CONSUME committed before REVOKE; this operation remains recoverable while "
                "a different request cannot reuse the nonce."
            )
        else:
            _close_case(case)
            raise AssertionError(
                f"round {round_index} produced an unclassified outcome: "
                f"revoke={revoke_result}, consume={consume_result}"
            )

        operation_id = case.executor.operation_id(case.approval, case.request)
        dispatch_count = case.provider.dispatch_counts.get(case.request.request_ref, 0)
        intent_count = case.executor.journal.journal_intent_count(operation_id)
        result_count = case.executor.journal.journal_result_count(operation_id)
        if linearization == "REVOKE_FIRST" and (dispatch_count != 0 or intent_count != 0 or result_count != 0):
            _close_case(case)
            raise AssertionError("REVOKE_FIRST round has Provider/Journal side effects")
        if linearization == "CONSUME_FIRST" and not (dispatch_count == 1 and intent_count == 1 and result_count == 1):
            _close_case(case)
            raise AssertionError("CONSUME_FIRST round has inconsistent Provider/Journal side effects")

        records.append({
            "round": round_index,
            "event_order": events,
            "linearization": linearization,
            "revoke_result": revoke_result,
            "consume_result": consume_result,
            "final_approval_status": approval_status,
            "nonce_consumption_rows": consumption_rows,
            "provider_dispatch_count": dispatch_count,
            "journal_intent_count": intent_count,
            "journal_result_count": result_count,
            "current_operation": current_operation,
            "different_request_reused_nonce": different_request_reused,
            "explanation": explanation,
        })
        _close_case(case)

    LAST_RACE_RECORDS.extend(records)
    return records


class E111CrossBindingTests(unittest.TestCase):
    def test_01_consistent_recovery_succeeds(self) -> None:
        case, _attempt, op, binding, _entry = _case_with_result("xbind-ok")
        try:
            result, event = case.executor.recover_result(op, binding, case.approval, case.request)
            self.assertEqual(result["outcome"], "APPLIED")
            self.assertTrue(event.payload["request_ref"] == case.request.request_ref)
        finally:
            _close_case(case)

    def test_02_signed_receipt_for_result_a_not_b_fails_closed(self) -> None:
        case, _attempt, op, binding, entry = _case_with_result("xbind-result")
        try:
            altered = dict(entry["envelope"]["result"])
            altered["outcome"] = "REJECTED"
            fake_entry = {"envelope": {**entry["envelope"], "result": altered}}
            with patch.object(case.executor.journal.client, "get_entry", return_value=fake_entry):
                with self.assertRaisesRegex(JournalCrossBindingError, "receipt.result vs journal.result"):
                    case.executor.recover_result(op, binding, case.approval, case.request)
        finally:
            _close_case(case)

    def test_03_valid_receipt_with_replaced_operation_id_fails_closed(self) -> None:
        case, _attempt, op, binding, entry = _case_with_result("xbind-op")
        try:
            receipt = _receipt_from(entry)
            payload = dict(receipt.payload)
            payload["operation_id"] = digest({"replacement": "operation"})
            forged = sign_execution_receipt(payload, case.executor.journal.executor_signing_key)
            self.assertTrue(
                verify_execution_receipt(forged, case.executor.journal.executor_verify_key)
            )
            fake_entry = {"envelope": {**entry["envelope"], "execution_receipt": forged.as_dict()}}
            with patch.object(case.executor.journal.client, "get_entry", return_value=fake_entry):
                with self.assertRaisesRegex(JournalCrossBindingError, "receipt.operation_id vs journal"):
                    case.executor.recover_result(op, binding, case.approval, case.request)
        finally:
            _close_case(case)

    def test_04_valid_receipt_with_replaced_binding_digest_fails_closed(self) -> None:
        case, _attempt, op, binding, entry = _case_with_result("xbind-binding")
        try:
            receipt = _receipt_from(entry)
            payload = dict(receipt.payload)
            payload["binding_digest"] = digest({"replacement": "binding"})
            forged = sign_execution_receipt(payload, case.executor.journal.executor_signing_key)
            self.assertTrue(
                verify_execution_receipt(forged, case.executor.journal.executor_verify_key)
            )
            fake_entry = {"envelope": {**entry["envelope"], "execution_receipt": forged.as_dict()}}
            with patch.object(case.executor.journal.client, "get_entry", return_value=fake_entry):
                with self.assertRaisesRegex(JournalCrossBindingError, "receipt.binding_digest vs journal"):
                    case.executor.recover_result(op, binding, case.approval, case.request)
        finally:
            _close_case(case)

    def test_05_journal_and_receipt_operation_id_both_differ_from_recovery(self) -> None:
        case, _attempt, op, binding, entry = _case_with_result("xbind-recovery-op")
        try:
            other_op = digest({"other": "operation"})
            receipt = _receipt_from(entry)
            payload = dict(receipt.payload)
            payload["operation_id"] = other_op
            forged = sign_execution_receipt(payload, case.executor.journal.executor_signing_key)
            self.assertTrue(
                verify_execution_receipt(
                    forged,
                    case.executor.journal.executor_verify_key,
                    expected={"operation_id": other_op, "binding_digest": binding},
                )
            )
            fake_entry = {
                "envelope": {
                    **entry["envelope"],
                    "operation_id": other_op,
                    "execution_receipt": forged.as_dict(),
                }
            }
            with patch.object(case.executor.journal.client, "get_entry", return_value=fake_entry):
                with self.assertRaisesRegex(JournalCrossBindingError, "journal.operation_id vs recovery"):
                    case.executor.recover_result(op, binding, case.approval, case.request)
        finally:
            _close_case(case)

    def test_06_revoke_consume_race_is_linearizable_over_many_rounds(self) -> None:
        records = run_revoke_consume_race(rounds=20, timeout_seconds=5.0)
        self.assertEqual(len(records), 20)
        self.assertTrue(
            {r["linearization"] for r in records}.issubset(
                {"REVOKE_FIRST", "CONSUME_FIRST"}
            )
        )
        for record in records:
            self.assertEqual(record["final_approval_status"], "REVOKED")
            self.assertFalse(record["different_request_reused_nonce"])
            self.assertTrue(any(e["action"] == "REVOKE" for e in record["event_order"]))
            self.assertTrue(any(e["action"] == "CONSUME" for e in record["event_order"]))


if __name__ == "__main__":
    unittest.main()
