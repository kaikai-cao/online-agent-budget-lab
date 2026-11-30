from __future__ import annotations

import unittest
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from online_budget.canonical import b64encode, digest
from online_budget.execution_receipts import ExecutionReceipt, verify_execution_receipt

from experiments.iam_mutation_recovery import scenarios as sc
from experiments.iam_mutation_recovery.approval import ApprovalVerificationError
from experiments.iam_mutation_recovery.command_executor import (
    ProviderEvidenceBindingError,
    VerifyProviderEvidenceForRequest,
)
from experiments.iam_mutation_recovery.model import MutationRequest
from experiments.iam_mutation_recovery.provider import ProviderResponse
from experiments.iam_mutation_recovery.provider_events import (
    ProviderEvent,
    sign_provider_event,
    verify_provider_event,
)
from experiments.iam_mutation_recovery.provider_store import ApprovalStateError


class E11HardeningTests(unittest.TestCase):
    def _verify(self, case: sc.Case, response: ProviderResponse, event: ProviderEvent) -> None:
        txn, jti = case.provider.expected_txn_and_jti(case.request, response.outcome)
        VerifyProviderEvidenceForRequest(
            event=event,
            provider_verify_key=case.provider.verify_key,
            request=case.request,
            approval=case.approval,
            response=response,
            expected_txn=txn,
            expected_jti=jti,
        )

    def _signed_variant(self, case: sc.Case, response: ProviderResponse,
                        **changes: Any) -> ProviderEvent:
        payload = dict(response.event.payload)
        payload.update(changes)
        return sign_provider_event(payload, case.provider._signing_key)

    def test_01_valid_provider_event_binding_passes(self) -> None:
        case = sc.make_case("h01")
        try:
            response = case.provider.dispatch(case.request, now=sc.NOW)
            self._verify(case, response, response.event)
        finally:
            case.close()

    def test_02_signed_request_ref_mismatch_fails(self) -> None:
        case = sc.make_case("h02")
        try:
            response = case.provider.dispatch(case.request, now=sc.NOW)
            event = self._signed_variant(case, response, request_ref="req-wrong")
            self.assertTrue(verify_provider_event(event, case.provider.verify_key))
            with self.assertRaises(ProviderEvidenceBindingError):
                self._verify(case, response, event)
        finally:
            case.close()

    def test_03_signed_request_digest_mismatch_fails(self) -> None:
        case = sc.make_case("h03")
        try:
            response = case.provider.dispatch(case.request, now=sc.NOW)
            event = self._signed_variant(case, response, request_digest="sha256:" + "0" * 64)
            self.assertTrue(verify_provider_event(event, case.provider.verify_key))
            with self.assertRaises(ProviderEvidenceBindingError):
                self._verify(case, response, event)
        finally:
            case.close()

    def test_04_signed_member_group_mismatch_fails(self) -> None:
        case = sc.make_case("h04")
        try:
            response = case.provider.dispatch(case.request, now=sc.NOW)
            event = self._signed_variant(case, response, member_id="member-9", group_id="group-9")
            self.assertTrue(verify_provider_event(event, case.provider.verify_key))
            with self.assertRaises(ProviderEvidenceBindingError):
                self._verify(case, response, event)
        finally:
            case.close()

    def test_05_signed_provider_id_mismatch_fails(self) -> None:
        case = sc.make_case("h05")
        try:
            response = case.provider.dispatch(case.request, now=sc.NOW)
            event = self._signed_variant(case, response, provider_id="scim-provider-other")
            self.assertTrue(verify_provider_event(event, case.provider.verify_key))
            with self.assertRaises(ProviderEvidenceBindingError):
                self._verify(case, response, event)
        finally:
            case.close()

    def test_06_signed_event_type_mismatch_fails(self) -> None:
        case = sc.make_case("h06")
        try:
            response = case.provider.dispatch(case.request, now=sc.NOW)
            self.assertEqual(response.event.payload["event_type"], "STATE_CHANGE_SET")
            event = self._signed_variant(case, response, event_type="DECISION_EVIDENCE")
            self.assertTrue(verify_provider_event(event, case.provider.verify_key))
            with self.assertRaises(ProviderEvidenceBindingError):
                self._verify(case, response, event)
        finally:
            case.close()

    def test_07_tampered_signature_fails(self) -> None:
        case = sc.make_case("h07")
        try:
            response = case.provider.dispatch(case.request, now=sc.NOW)
            event = ProviderEvent(dict(response.event.payload), b64encode(bytes(64)))
            self.assertFalse(verify_provider_event(event, case.provider.verify_key))
            with self.assertRaises(ProviderEvidenceBindingError):
                self._verify(case, response, event)
        finally:
            case.close()

    def test_08_journal_result_recovers_event_and_verifies_signature(self) -> None:
        case = sc.make_case("h08")
        try:
            attempt = case.executor.execute(case.approval, case.request, now=sc.NOW)
            self.assertEqual(attempt.status, "SUCCEEDED")
            result, event = case.executor.recover_result(
                attempt.operation_id,
                case.executor.binding_digest(case.approval, case.request, attempt.operation_id),
                case.approval,
                case.request,
            )
            self.assertTrue(verify_provider_event(event, case.provider.verify_key))
            self.assertEqual(result["provider_event_digest"], digest(event.as_dict()))
            entry = case.executor.journal.client.get_entry(
                operation_id=attempt.operation_id, phase="RESULT"
            )
            self.assertIsNotNone(entry)
            receipt = ExecutionReceipt.from_dict(entry["envelope"]["execution_receipt"])
            self.assertTrue(
                verify_execution_receipt(
                    receipt,
                    case.executor.journal.executor_verify_key,
                    expected={
                        "operation_id": attempt.operation_id,
                        "binding_digest": result["binding_digest"],
                    },
                )
            )
        finally:
            case.close()

    def test_09_revoke_before_consume_blocks_provider_dispatch(self) -> None:
        case = sc.make_case("h09")
        try:
            case.authority.revoke(case.approval.approval_nonce)
            with self.assertRaises(ApprovalStateError):
                case.executor.execute(case.approval, case.request, now=sc.NOW)
            self.assertEqual(case.provider.dispatch_counts.get(case.request.request_ref, 0), 0)
            self.assertEqual(
                case.executor.journal.journal_intent_count(
                    case.executor.operation_id(case.approval, case.request)
                ),
                0,
            )
        finally:
            case.close()

    def test_10_consume_before_revoke_recovers_same_request_only(self) -> None:
        case = sc.make_case("h10")
        try:
            first = case.executor.execute(case.approval, case.request, now=sc.NOW)
            self.assertEqual(first.status, "SUCCEEDED")
            case.authority.revoke(case.approval.approval_nonce)
            second = case.executor.execute(case.approval, case.request, now=sc.NOW + 1)
            self.assertEqual(second.status, "RECOVERED")
            self.assertEqual(second.outcome, "APPLIED")
            different = MutationRequest(
                provider_id=case.request.provider_id,
                tenant_id=case.request.tenant_id,
                client_id=case.request.client_id,
                endpoint_scope=case.request.endpoint_scope,
                request_ref="req-h10-other",
                member_id="member-2",
                group_id=case.request.group_id,
                operation=case.request.operation,
                if_match=case.request.if_match,
            )
            with self.assertRaises(ApprovalVerificationError):
                case.executor.execute(case.approval, different, now=sc.NOW + 2)
        finally:
            case.close()

    def test_11_duplicate_conflict_request_is_stable(self) -> None:
        result = sc.e13_duplicate_conflict_retry()
        self.assertEqual(result.outcome, "CONFLICT")
        self.assertEqual(result.details["conflict_outcomes"], ["CONFLICT", "CONFLICT"])
        self.assertTrue(result.details["stable_txn"])
        self.assertTrue(result.details["stable_jti"])
        self.assertTrue(result.details["stable_event"])
        self.assertTrue(result.details["original_record_unchanged"])
        self.assertEqual(
            result.details["mutations_after_first"], result.details["mutations_after_second"]
        )

    def test_12_event_consumer_verifies_signature_before_inbox(self) -> None:
        result = sc.e5_duplicate_delivery_dedup()
        self.assertEqual(result.inbox_process_count, 1)
        self.assertTrue(result.details["consumer_signature_verified"])
        self.assertEqual(result.details["consumer_verified_deliveries"], 2)
        case = sc.make_case("h12")
        try:
            response = case.provider.dispatch(case.request, now=sc.NOW)
            forged = ProviderEvent(dict(response.event.payload), b64encode(bytes(64)))
            self.assertFalse(verify_provider_event(forged, case.provider.verify_key))
        finally:
            case.close()

    def test_13_desired_state_claim_scope_is_narrow(self) -> None:
        result = sc.e9_desired_state_restart()
        self.assertEqual(
            result.details["claim_scope"],
            "RECREATED_RECONCILER_OBSERVES_PERSISTED_PROVIDER_STATE",
        )
        self.assertTrue(result.details["first_caused_mutation"])
        self.assertFalse(result.details["second_caused_mutation"])


if __name__ == "__main__":
    unittest.main()
