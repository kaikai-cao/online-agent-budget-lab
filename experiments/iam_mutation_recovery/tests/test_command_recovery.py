from __future__ import annotations

import unittest

from experiments.iam_mutation_recovery import scenarios as sc


class CommandRecoveryTests(unittest.TestCase):
    def test_e2_response_loss_recovery_keeps_one_mutation(self) -> None:
        result = sc.e2_response_loss_recovery()
        self.assertEqual(result.outcome, "APPLIED")
        self.assertEqual(result.recovery_attempt_count, 1)
        self.assertEqual(result.provider_dispatch_count, 2)
        self.assertEqual(result.state_mutation_count, 1)
        self.assertEqual(result.journal_intent_count, 1)
        self.assertEqual(result.journal_result_count, 1)
        self.assertEqual(result.final_group_members, ["member-1"])
        self.assertEqual(result.details["first_attempt"]["error_code"], "PROVIDER_RESPONSE_LOST")

    def test_e7_concurrent_approval_nonce_has_one_consumer(self) -> None:
        result = sc.e7_approval_nonce_concurrency()
        self.assertEqual(result.outcome, "ONE_CONSUMED")
        self.assertEqual(result.details["ledger_rows"], 1)
        self.assertIn("conflict", result.details["thread_outcomes"])
        self.assertEqual(result.state_mutation_count, 0)

    def test_e8_result_precrash_recovers_without_second_mutation(self) -> None:
        result = sc.e8_journal_result_precrash()
        self.assertEqual(result.outcome, "APPLIED")
        self.assertEqual(result.state_mutation_count, 1)
        self.assertEqual(result.journal_result_count, 1)
        self.assertEqual(result.journal_intent_count, 1)
        self.assertEqual(result.final_group_members, ["member-1"])


if __name__ == "__main__":
    unittest.main()
