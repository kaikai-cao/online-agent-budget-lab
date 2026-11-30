from __future__ import annotations

import unittest

from experiments.iam_mutation_recovery import scenarios as sc


class DesiredStateTests(unittest.TestCase):
    def test_e9_restart_does_not_repeat_satisfied_target(self) -> None:
        result = sc.e9_desired_state_restart()
        self.assertEqual(result.outcome, "TARGET_ALREADY_SATISFIED")
        self.assertTrue(result.details["first_caused_mutation"])
        self.assertFalse(result.details["second_caused_mutation"])
        self.assertEqual(result.state_mutation_count, 1)
        self.assertEqual(result.provider_dispatch_count, 1)
        self.assertEqual(result.final_group_members, ["member-1"])

    def test_e10_revoked_approval_fails_closed(self) -> None:
        result = sc.e10_revoked_approval()
        self.assertEqual(result.outcome, "FAIL_CLOSED")
        self.assertEqual(result.details["error"], "approval registry status is REVOKED")
        self.assertEqual(result.provider_dispatch_count, 0)
        self.assertEqual(result.state_mutation_count, 0)
        self.assertEqual(result.final_group_members, [])


if __name__ == "__main__":
    unittest.main()
