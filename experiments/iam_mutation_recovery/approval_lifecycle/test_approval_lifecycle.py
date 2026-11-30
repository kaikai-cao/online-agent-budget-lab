from __future__ import annotations

import unittest

from experiments.iam_mutation_recovery.approval_lifecycle import harness
from experiments.iam_mutation_recovery.approval_lifecycle.run_approval_lifecycle import compute_acceptance


class ApprovalLifecycleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.result = harness.run_lifecycle("e2-1-lifecycle-tests")
        cls.stages = {record["stage"]: record for record in cls.result["records"]}

    def test_target_satisfied_does_not_consume_approval(self) -> None:
        record = self.stages["TARGET_SATISFIED_SKIPPED"]
        self.assertTrue(record["target_satisfied"])
        self.assertEqual(record["outcome"], "TARGET_ALREADY_SATISFIED")
        self.assertEqual(record["provider_dispatch_count"], 0)
        self.assertEqual(record["state_mutation_count"], 0)
        self.assertEqual(record["journal_intent_count"], 0)
        self.assertEqual(record["journal_result_count"], 0)
        self.assertEqual(record["approval_status"], "ACTIVE")
        self.assertFalse(record["approval_consumed"])

    def test_stale_approval_rejected_after_etag_drift(self) -> None:
        record = self.stages["STALE_APPROVAL_REJECTED_AFTER_DRIFT"]
        self.assertEqual(record["error_type"], "ApprovalVerificationError")
        self.assertEqual(record["outcome"], "FAIL_CLOSED")
        self.assertEqual(record["provider_dispatch_count"], 0)
        self.assertEqual(record["state_mutation_count"], 0)
        self.assertEqual(record["journal_intent_count"], 0)
        self.assertEqual(record["journal_result_count"], 0)
        self.assertEqual(record["approval_status"], "ACTIVE")
        self.assertFalse(record["approval_consumed"])
        self.assertEqual(record["members_before"], record["members_after"])
        self.assertEqual(record["etag_before"], record["etag_after"])
        self.assertTrue(record["old_request_ref_retained"])
        self.assertTrue(record["old_request_digest_retained"])
        self.assertFalse(record["details"]["old_approval_rebound"])

    def test_fresh_approval_succeeds_for_current_etag(self) -> None:
        record = self.stages["FRESH_APPROVAL_CURRENT_ETAG"]
        self.assertTrue(record["target_satisfied"])
        self.assertEqual(record["outcome"], "APPLIED")
        self.assertTrue(record["approval_caused_mutation"])
        self.assertEqual(record["provider_dispatch_count"], 1)
        self.assertEqual(record["state_mutation_count"], 1)
        self.assertEqual(record["journal_intent_count"], 1)
        self.assertEqual(record["journal_result_count"], 1)
        self.assertTrue(record["approval_consumed"])
        self.assertTrue(record["details"]["old_approval_still_unconsumed"])

    def test_external_drift_uses_provider_dispatch(self) -> None:
        drift = self.result["external_drift"]
        self.assertTrue(drift["via_provider_dispatch"])
        self.assertFalse(drift["direct_db_write"])
        self.assertEqual(drift["outcome"], "APPLIED")
        self.assertNotEqual(drift["etag_before"], drift["etag_after"])

    def test_acceptance_fields_are_all_pass(self) -> None:
        acceptance = compute_acceptance(self.result)
        self.assertTrue(all(value == "PASS" for value in acceptance.values()))


if __name__ == "__main__":
    unittest.main()
