from __future__ import annotations

import unittest

from experiments.iam_mutation_recovery import scenarios as sc


class ProviderSemanticsTests(unittest.TestCase):
    def test_e1_precommit_crash_leaves_no_request_terminal(self) -> None:
        result = sc.e1_precommit_crash()
        self.assertEqual(result.outcome, "NO_COMMIT")
        self.assertEqual(result.final_group_members, [])
        self.assertFalse(result.details["request_record_exists"])

    def test_e3_same_key_different_digest_is_conflict(self) -> None:
        result = sc.e3_same_key_different_digest()
        self.assertEqual(result.outcome, "CONFLICT")
        self.assertEqual(result.details["second_reason"], "REQUEST_DIGEST_MISMATCH")
        self.assertEqual(result.final_group_members, ["member-1"])
        self.assertEqual(result.state_mutation_count, 1)
        self.assertEqual(
            result.details["mutations_after_first"], result.details["mutations_after_second"]
        )

    def test_e4_different_key_same_body_can_be_no_change(self) -> None:
        result = sc.e4_different_key_same_body()
        self.assertEqual(result.outcome, "NO_CHANGE")
        self.assertEqual(result.final_group_members, ["member-1"])
        self.assertEqual(result.state_mutation_count, 0)

    def test_e5_duplicate_delivery_is_deduplicated(self) -> None:
        result = sc.e5_duplicate_delivery_dedup()
        self.assertEqual(result.outcome, "APPLIED")
        self.assertEqual(result.outbox_publish_count, 1)
        self.assertEqual(result.inbox_process_count, 1)
        self.assertTrue(result.details["consumer_signature_verified"])
        self.assertEqual(result.details["consumer_verified_deliveries"], 2)

    def test_e6_stale_etag_conflicts_without_mutation(self) -> None:
        result = sc.e6_stale_etag()
        self.assertEqual(result.outcome, "CONFLICT")
        self.assertEqual(result.details["reason"], "IF_MATCH_MISMATCH")
        self.assertEqual(result.final_etag, '"v2"')
        self.assertEqual(result.state_mutation_count, 0)

    def test_if_match_absent_is_conflict(self) -> None:
        result = sc.ifmatch_absent()
        self.assertEqual(result.outcome, "CONFLICT")
        self.assertEqual(result.details["reason"], "IF_MATCH_MISSING")
        self.assertEqual(result.final_group_members, [])
        self.assertEqual(result.state_mutation_count, 0)

    def test_if_match_same_old_etag_conflicts(self) -> None:
        result = sc.ifmatch_same_old()
        self.assertEqual(result.outcome, "CONFLICT")
        self.assertEqual(result.details["reason"], "IF_MATCH_MISMATCH")
        self.assertEqual(result.final_etag, '"v2"')
        self.assertEqual(result.state_mutation_count, 0)

    def test_if_match_reread_new_etag_is_no_change(self) -> None:
        result = sc.ifmatch_reread_new()
        self.assertEqual(result.outcome, "NO_CHANGE")
        self.assertEqual(result.details["reason"], "ALREADY_PRESENT")
        self.assertEqual(result.final_etag, '"v2"')
        self.assertEqual(result.state_mutation_count, 0)


if __name__ == "__main__":
    unittest.main()
