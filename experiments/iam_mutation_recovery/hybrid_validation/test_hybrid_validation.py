from __future__ import annotations

import unittest

from experiments.iam_mutation_recovery.hybrid_validation import harness
from experiments.iam_mutation_recovery.hybrid_validation.run_hybrid_validation import compute_acceptance


class HybridValidationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.result = harness.run_all()
        cls.records = {f"{r['scenario']}/{r['phase']}": r for r in cls.result["records"]}

    def test_static_boundary_no_reconciler_dispatch(self) -> None:
        boundary = self.result["boundary"]
        self.assertTrue(boundary["all_pass"])
        self.assertTrue(boundary["checks"]["RECONCILER_NO_DIRECT_PROVIDER_DISPATCH"])
        self.assertTrue(boundary["checks"]["RECONCILER_CALLS_COMMAND_EXECUTOR"])
        self.assertTrue(boundary["checks"]["EXECUTOR_DISPATCHES_PROVIDER"])

    def test_h1_target_satisfied_no_execution_evidence(self) -> None:
        record = self.records["H1/TARGET_SATISFIED"]
        self.assertEqual(record["outcome"], "TARGET_ALREADY_SATISFIED")
        self.assertEqual(record["provider_dispatch"], 0)
        self.assertEqual(record["state_mutation"], 0)
        self.assertEqual(record["journal_intent"], 0)
        self.assertEqual(record["journal_result"], 0)
        self.assertFalse(record["provider_evidence"])
        self.assertEqual(record["executor_calls"], [])
        self.assertEqual(record["dispatch_stacks"], [])

    def test_h2_mutation_goes_through_command_executor(self) -> None:
        record = self.records["H2/TARGET_UNSATISFIED"]
        self.assertEqual(record["outcome"], "APPLIED")
        self.assertTrue(record["target_satisfied"])
        self.assertTrue(record["provider_evidence"])
        self.assertEqual(record["provider_dispatch"], 1)
        self.assertEqual(record["state_mutation"], 1)
        self.assertEqual(record["journal_intent"], 1)
        self.assertEqual(record["journal_result"], 1)
        self.assertTrue(record["approval_consumed"])
        self.assertEqual(len(record["executor_calls"]), 1)
        self.assertEqual(len(record["dispatch_stacks"]), 1)
        self.assertTrue(record["all_dispatches_via_executor"])

    def test_h3_response_loss_recovers_original_instance_without_second_mutation(self) -> None:
        record = self.records["H3/RESPONSE_LOST_RECOVERY"]
        self.assertEqual(record["outcome"], "APPLIED")
        self.assertTrue(record["provider_evidence"])
        self.assertEqual(record["provider_dispatch"], 2)
        self.assertEqual(record["state_mutation"], 1)
        self.assertEqual(record["journal_intent"], 1)
        self.assertEqual(record["journal_result"], 1)
        self.assertTrue(record["approval_consumed"])
        self.assertFalse(record["details"]["second_state_mutation_created"])
        self.assertEqual(record["details"]["observation_outcome"], "TARGET_ALREADY_SATISFIED")
        self.assertTrue(record["all_dispatches_via_executor"])

    def test_h4_stale_approval_rejected_and_fresh_approval_executes(self) -> None:
        stale = self.records["H4/STALE_APPROVAL_REJECTED"]
        fresh = self.records["H4/FRESH_APPROVAL_EXECUTED"]
        self.assertEqual(stale["error_type"], "ApprovalVerificationError")
        self.assertEqual(stale["provider_dispatch"], 0)
        self.assertEqual(stale["journal_intent"], 0)
        self.assertEqual(stale["journal_result"], 0)
        self.assertFalse(stale["approval_consumed"])
        self.assertFalse(stale["provider_evidence"])
        self.assertEqual(fresh["outcome"], "APPLIED")
        self.assertEqual(fresh["provider_dispatch"], 1)
        self.assertEqual(fresh["state_mutation"], 1)
        self.assertEqual(fresh["journal_intent"], 1)
        self.assertEqual(fresh["journal_result"], 1)
        self.assertTrue(fresh["provider_evidence"])
        self.assertTrue(fresh["approval_consumed"])

    def test_all_records_separate_causal_metrics(self) -> None:
        required = {
            "target_satisfied", "approval_caused_mutation", "approval_consumed",
            "provider_dispatch", "state_mutation", "journal_intent",
            "journal_result", "provider_evidence",
        }
        for record in self.records.values():
            self.assertTrue(required.issubset(record))
        self.assertTrue(any(
            r["target_satisfied"] and not r["approval_caused_mutation"]
            for r in self.records.values()
        ))
        self.assertTrue(any(
            r["target_satisfied"] and r["approval_caused_mutation"]
            for r in self.records.values()
        ))
        acceptance = compute_acceptance(self.result)
        self.assertTrue(all(value == "PASS" for value in acceptance.values()))


if __name__ == "__main__":
    unittest.main()
