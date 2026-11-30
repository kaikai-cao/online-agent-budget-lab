from __future__ import annotations

import unittest
from typing import Iterable

from experiments.iam_mutation_recovery.fair_comparison import harness
from experiments.iam_mutation_recovery.fair_comparison.run_fair_comparison import compute_acceptance

SAMPLES = 2


def _pick(records: Iterable[harness.FairRecord], scenario: str, strategy: str) -> list[harness.FairRecord]:
    return [r for r in records if r.scenario == scenario and r.strategy == strategy]


class FairComparisonTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.records = harness.run_all(SAMPLES)

    def test_01_all_scenarios_have_paired_records(self) -> None:
        self.assertEqual(len(self.records), SAMPLES * 11)
        for scenario, strategies in {
            "TARGET_SATISFIED": ("COMMAND", "DESIRED"),
            "NORMAL_ADD": ("COMMAND", "DESIRED"),
            "RESPONSE_LOST": ("COMMAND", "DESIRED"),
            "PRECOMMIT_CRASH": ("COMMAND", "DESIRED"),
            "ETAG_CHANGED": (
                "COMMAND_ORIGINAL_APPROVAL",
                "DESIRED_ORIGINAL_APPROVAL",
                "DESIRED_REAUTHORIZED",
            ),
        }.items():
            for strategy in strategies:
                self.assertEqual(len(_pick(self.records, scenario, strategy)), SAMPLES)

    def test_02_target_satisfied_does_not_repeat_dispatch(self) -> None:
        command = _pick(self.records, "TARGET_SATISFIED", "COMMAND")
        desired = _pick(self.records, "TARGET_SATISFIED", "DESIRED")
        self.assertTrue(all(r.target_satisfied for r in command + desired))
        self.assertTrue(all(r.state_mutation_count == 0 for r in command + desired))
        self.assertTrue(all(r.provider_dispatch_count == 1 for r in command))
        self.assertTrue(all(r.provider_dispatch_count == 0 for r in desired))

    def test_03_normal_add_both_strategies_cause_one_mutation(self) -> None:
        for strategy in ("COMMAND", "DESIRED"):
            records = _pick(self.records, "NORMAL_ADD", strategy)
            self.assertTrue(all(r.target_satisfied and r.recovery_success for r in records))
            self.assertTrue(all(r.approval_caused_mutation for r in records))
            self.assertTrue(all(r.state_mutation_count == 1 for r in records))
            self.assertTrue(all(not r.duplicate_change for r in records))

    def test_04_response_lost_distinguishes_recovery_paths(self) -> None:
        command = _pick(self.records, "RESPONSE_LOST", "COMMAND")
        desired = _pick(self.records, "RESPONSE_LOST", "DESIRED")
        self.assertTrue(all(r.recovery_path == "COMMAND_RETRY" for r in command))
        self.assertTrue(all(r.journal_result_count == 1 for r in command))
        self.assertTrue(all(r.recovery_path == "STATE_OBSERVATION" for r in desired))
        self.assertTrue(all(r.journal_result_count == 0 for r in desired))
        self.assertTrue(all(r.state_mutation_count == 1 for r in command + desired))

    def test_05_precommit_crash_retries_without_duplicate_mutation(self) -> None:
        for strategy in ("COMMAND", "DESIRED"):
            records = _pick(self.records, "PRECOMMIT_CRASH", strategy)
            self.assertTrue(all(r.target_satisfied and r.recovery_success for r in records))
            self.assertTrue(all(r.state_mutation_count == 1 for r in records))
            self.assertTrue(all(not r.duplicate_change for r in records))
            self.assertTrue(all(r.provider_dispatch_count == 2 for r in records))

    def test_06_etag_change_exposes_authorization_boundary(self) -> None:
        command = _pick(self.records, "ETAG_CHANGED", "COMMAND_ORIGINAL_APPROVAL")
        desired = _pick(self.records, "ETAG_CHANGED", "DESIRED_ORIGINAL_APPROVAL")
        reauth = _pick(self.records, "ETAG_CHANGED", "DESIRED_REAUTHORIZED")
        self.assertTrue(all(not r.target_satisfied and r.error == "CONFLICT" for r in command))
        self.assertTrue(all(r.provider_dispatch_count == 0 and r.error == "ApprovalVerificationError" for r in desired))
        self.assertTrue(all(r.target_satisfied and r.approval_caused_mutation for r in reauth))
        self.assertTrue(all(r.state_mutation_count == 1 for r in reauth))

    def test_07_acceptance_fields_are_all_pass(self) -> None:
        acceptance = compute_acceptance(self.records, SAMPLES)
        self.assertTrue(all(value == "PASS" for value in acceptance.values()))

    def test_08_causal_metrics_are_separate(self) -> None:
        self.assertTrue(any(
            r.target_satisfied and not r.approval_caused_mutation for r in self.records
        ))
        self.assertTrue(any(
            r.target_satisfied and r.approval_caused_mutation for r in self.records
        ))
        self.assertTrue(all(isinstance(r.total_ms, float) for r in self.records))
        self.assertTrue(all(r.attempt_1_ms >= 0 for r in self.records))


if __name__ == "__main__":
    unittest.main()
