"""Stage D tests for the Prefix-Aware ValidatedCommitIndex.

The index consumes frozen Stage B outcomes and Stage C prefix facts; these
tests never re-run either stage and never mutate the supplied objects.  Each
test asserts concrete entry / prefix state, not only that a builder raised.
"""

from __future__ import annotations

import unittest
from dataclasses import replace

from online_budget.iam_commit_index import (
    CommitIndexInputError,
    CommitIndexInvariantError,
    PrefixAwareCommitIndexEntry,
    PrefixAwareValidatedCommitIndex,
    build_prefix_aware_commit_index,
)
from online_budget.iam_commit_prefix import (
    ERROR_CLASS_STAGE_B_INVALID,
    CommitPrefixFact,
    PrefixErrorSource,
    PrefixStatus,
    validate_commit_prefixes,
)
from online_budget.iam_commit_validation import CommitValidationOutcome

from test_iam_commit_prefix import _PrefixBase


class _IndexBase(_PrefixBase):
    def build_index(
        self, outcomes: list[CommitValidationOutcome]
    ) -> tuple[PrefixAwareValidatedCommitIndex, list[CommitValidationOutcome], tuple[CommitPrefixFact, ...]]:
        facts = validate_commit_prefixes(outcomes)
        index = build_prefix_aware_commit_index(outcomes, facts)
        return index, outcomes, facts


class TestCommitIndexBasicConstruction(_IndexBase):
    def test_001_empty_index(self) -> None:
        index = build_prefix_aware_commit_index([], [])
        self.assertEqual(len(index), 0)
        self.assertFalse(index)
        self.assertEqual(index.entries, ())
        self.assertEqual(index.eligible_entries, ())
        self.assertEqual(index.validation_outcomes, ())
        self.assertEqual(index.prefix_facts, ())
        self.assertIsNone(index.prefix_status_at(1))
        self.assertIsNone(index.get_entry(1))
        self.assertEqual(index.error_sources_at(1), ())
        self.assertFalse(index.is_eligible(1))

    def test_002_single_valid_prefix_valid_entry(self) -> None:
        outcomes = [self.valid_outcome(1, activation_sequence=10, config_version=1, activation_id="c1")]
        index, _, _ = self.build_index(outcomes)
        self.assertEqual(len(index), 1)
        entry = index.entries[0]
        self.assertEqual(entry.commit_sequence, 1)
        self.assertIs(entry.prefix_status, PrefixStatus.PREFIX_VALID)
        self.assertTrue(entry.eligible_anchor_candidate)
        self.assertEqual(entry.prefix_error_sources, ())
        self.assertIs(entry.commit_validation_outcome, outcomes[0])

    def test_003_multiple_valid_commits_indexed_in_order(self) -> None:
        outcomes = [
            self.valid_outcome(1, activation_sequence=10, config_version=1, activation_id="c1"),
            self.valid_outcome(3, activation_sequence=11, config_version=2, activation_id="c2"),
            self.valid_outcome(7, activation_sequence=12, config_version=3, activation_id="c3"),
        ]
        index, _, _ = self.build_index(outcomes)
        self.assertEqual([e.commit_sequence for e in index.entries], [1, 3, 7])
        for entry in index.entries:
            self.assertIs(entry.prefix_status, PrefixStatus.PREFIX_VALID)
            self.assertTrue(entry.eligible_anchor_candidate)
        self.assertEqual(len(index.eligible_entries), 3)

    def test_004_sequence_lookup(self) -> None:
        outcomes = [
            self.valid_outcome(1, activation_sequence=10, config_version=1, activation_id="c1"),
            self.valid_outcome(4, activation_sequence=11, config_version=2, activation_id="c2"),
        ]
        index, _, _ = self.build_index(outcomes)
        self.assertIs(index.get_entry(4), index.entries[1])
        self.assertIsNone(index.get_entry(2))
        self.assertIs(index.prefix_status_at(1), PrefixStatus.PREFIX_VALID)
        self.assertIs(index.prefix_status_at(4), PrefixStatus.PREFIX_VALID)
        self.assertTrue(index.is_eligible(4))
        self.assertFalse(index.is_eligible(99))
        self.assertEqual(tuple(index.by_sequence.keys()), (1, 4))

    def test_005_inputs_not_mutated(self) -> None:
        outcomes = [
            self.valid_outcome(1, activation_sequence=10, config_version=1, activation_id="c1"),
            self.invalid_outcome(3, "SIG_BAD"),
        ]
        facts = validate_commit_prefixes(outcomes)
        outcome_ids = [id(o) for o in outcomes]
        fact_ids = [id(f) for f in facts]
        sources = [f.prefix_error_source for f in facts]
        statuses = [f.prefix_global_status for f in facts]
        index = build_prefix_aware_commit_index(outcomes, facts)
        self.assertEqual([id(e.commit_validation_outcome) for e in index.entries], outcome_ids)
        self.assertEqual([id(e.commit_prefix_fact) for e in index.entries], fact_ids)
        self.assertEqual([f.prefix_error_source for f in facts], sources)
        self.assertEqual([f.prefix_global_status for f in facts], statuses)
        self.assertEqual(len(outcomes), 2)
        self.assertEqual(len(facts), 2)


class TestCommitIndexCandidateEligibility(_IndexBase):
    def test_006_valid_prefix_valid_is_eligible(self) -> None:
        index, _, _ = self.build_index(
            [self.valid_outcome(1, activation_sequence=10, config_version=1, activation_id="c1")]
        )
        entry = index.entries[0]
        self.assertIs(entry.commit_validation_outcome.status.name, "VALID")
        self.assertIs(entry.prefix_status, PrefixStatus.PREFIX_VALID)
        self.assertTrue(entry.eligible_anchor_candidate)

    def test_007_invalid_retained_but_not_eligible(self) -> None:
        outcomes = [
            self.valid_outcome(1, activation_sequence=10, config_version=1, activation_id="c1"),
            self.invalid_outcome(3, "SIG_BAD"),
        ]
        index, _, _ = self.build_index(outcomes)
        self.assertEqual(len(index), 2)
        self.assertIs(index.entries[1].prefix_status, PrefixStatus.PREFIX_INVALID)
        self.assertFalse(index.entries[1].eligible_anchor_candidate)
        self.assertFalse(index.is_eligible(3))
        self.assertEqual(len(index.eligible_entries), 1)

    def test_008_unknown_retained_but_not_eligible(self) -> None:
        outcomes = [
            self.valid_outcome(1, activation_sequence=10, config_version=1, activation_id="c1"),
            self.unknown_outcome(3, "TRUST_ROOT_SNAPSHOT_MISSING"),
        ]
        index, _, _ = self.build_index(outcomes)
        self.assertEqual(len(index), 2)
        self.assertIs(index.entries[1].prefix_status, PrefixStatus.PREFIX_UNKNOWN)
        self.assertFalse(index.entries[1].eligible_anchor_candidate)
        self.assertEqual(len(index.eligible_entries), 1)

    def test_009_valid_after_unknown_not_eligible(self) -> None:
        outcomes = [
            self.unknown_outcome(1, "TRUST_ROOT_SNAPSHOT_MISSING"),
            self.valid_outcome(3, activation_sequence=11, config_version=2, activation_id="c2"),
        ]
        index, _, _ = self.build_index(outcomes)
        self.assertIs(index.entries[1].prefix_status, PrefixStatus.PREFIX_UNKNOWN)
        self.assertIs(index.entries[1].commit_validation_outcome.status.name, "VALID")
        self.assertFalse(index.entries[1].eligible_anchor_candidate)

    def test_010_valid_after_invalid_not_eligible(self) -> None:
        outcomes = [
            self.invalid_outcome(1, "SIG_BAD"),
            self.valid_outcome(3, activation_sequence=11, config_version=2, activation_id="c2"),
        ]
        index, _, _ = self.build_index(outcomes)
        self.assertIs(index.entries[1].prefix_status, PrefixStatus.PREFIX_INVALID)
        self.assertIs(index.entries[1].commit_validation_outcome.status.name, "VALID")
        self.assertFalse(index.entries[1].eligible_anchor_candidate)

    def test_011_global_conflict_not_eligible(self) -> None:
        outcomes = [
            self.valid_outcome(1, activation_sequence=10, config_version=1, activation_id="same"),
            self.valid_outcome(3, activation_sequence=11, config_version=2, activation_id="same"),
        ]
        index, _, facts = self.build_index(outcomes)
        self.assertIs(facts[1].prefix_global_status, PrefixStatus.PREFIX_INVALID)
        self.assertEqual(facts[1].applicable_conflicts, ("ACTIVATION_ID_CONFLICT",))
        self.assertIs(index.entries[1].prefix_status, PrefixStatus.PREFIX_INVALID)
        self.assertFalse(index.entries[1].eligible_anchor_candidate)
        self.assertEqual(len(index.eligible_entries), 1)


class TestCommitIndexHistoricalPrefixIsolation(_IndexBase):
    def test_012_valid_then_invalid_keeps_earlier_entry(self) -> None:
        outcomes = [
            self.valid_outcome(1, activation_sequence=10, config_version=1, activation_id="c1"),
            self.invalid_outcome(3, "SIG_BAD"),
        ]
        index, _, _ = self.build_index(outcomes)
        self.assertIs(index.prefix_status_at(1), PrefixStatus.PREFIX_VALID)
        self.assertTrue(index.is_eligible(1))
        self.assertIs(index.prefix_status_at(3), PrefixStatus.PREFIX_INVALID)
        self.assertFalse(index.is_eligible(3))

    def test_013_valid_then_unknown_keeps_earlier_entry(self) -> None:
        outcomes = [
            self.valid_outcome(1, activation_sequence=10, config_version=1, activation_id="c1"),
            self.unknown_outcome(3, "TRUST_ROOT_SNAPSHOT_MISSING"),
        ]
        index, _, _ = self.build_index(outcomes)
        self.assertIs(index.prefix_status_at(1), PrefixStatus.PREFIX_VALID)
        self.assertTrue(index.is_eligible(1))
        self.assertIs(index.prefix_status_at(3), PrefixStatus.PREFIX_UNKNOWN)
        self.assertFalse(index.is_eligible(3))

    def test_014_conflict_then_valid_cannot_re_qualify(self) -> None:
        outcomes = [
            self.valid_outcome(1, activation_sequence=10, config_version=1, activation_id="same"),
            self.valid_outcome(3, activation_sequence=11, config_version=2, activation_id="same"),
            self.valid_outcome(5, activation_sequence=12, config_version=3, activation_id="c3"),
        ]
        index, _, _ = self.build_index(outcomes)
        self.assertIs(index.prefix_status_at(1), PrefixStatus.PREFIX_VALID)
        self.assertTrue(index.is_eligible(1))
        self.assertIs(index.prefix_status_at(3), PrefixStatus.PREFIX_INVALID)
        self.assertFalse(index.is_eligible(3))
        self.assertIs(index.prefix_status_at(5), PrefixStatus.PREFIX_INVALID)
        self.assertFalse(index.is_eligible(5))
        self.assertEqual([e.commit_sequence for e in index.eligible_entries], [1])

    def test_015_error_sources_preserved(self) -> None:
        outcomes = [self.invalid_outcome(2, "SIG_BAD", "stage-b-detail")]
        index, _, _ = self.build_index(outcomes)
        expected = (
            PrefixErrorSource(2, "SIG_BAD", ERROR_CLASS_STAGE_B_INVALID, "stage-b-detail"),
        )
        self.assertEqual(index.entries[0].prefix_error_sources, expected)
        self.assertEqual(index.error_sources_at(2), expected)

    def test_016_multiple_error_sources_keep_order(self) -> None:
        outcomes = [
            self.invalid_outcome(1, "E1"),
            self.unknown_outcome(3, "E2"),
        ]
        index, _, _ = self.build_index(outcomes)
        sources = index.error_sources_at(3)
        self.assertEqual([s.commit_sequence for s in sources], [1, 3])
        self.assertEqual([s.error_code for s in sources], ["E1", "E2"])
        self.assertEqual(index.entries[1].prefix_error_sources, sources)


class TestCommitIndexInputAndInvariants(_IndexBase):
    def test_017_count_mismatch_rejected(self) -> None:
        outcome = self.valid_outcome(1, activation_sequence=10, config_version=1, activation_id="c1")
        with self.assertRaises(CommitIndexInputError):
            build_prefix_aware_commit_index([outcome], [])

    def test_018_sequence_mismatch_rejected(self) -> None:
        outcomes = [
            self.valid_outcome(1, activation_sequence=10, config_version=1, activation_id="c1"),
            self.valid_outcome(3, activation_sequence=11, config_version=2, activation_id="c2"),
        ]
        facts = validate_commit_prefixes(outcomes)
        misplaced = replace(facts[1], commit_sequence=99)
        with self.assertRaises(CommitIndexInputError):
            build_prefix_aware_commit_index(outcomes, [facts[0], misplaced])

    def test_019_duplicate_sequence_rejected(self) -> None:
        first = self.valid_outcome(1, activation_sequence=10, config_version=1, activation_id="c1")
        second = self.valid_outcome(3, activation_sequence=11, config_version=2, activation_id="c2")
        duplicate = replace(second, source_sequence=1)
        facts = validate_commit_prefixes([first, second])
        with self.assertRaises(CommitIndexInputError):
            build_prefix_aware_commit_index([first, duplicate], facts)

    def test_020_out_of_order_sequence_rejected(self) -> None:
        first = self.valid_outcome(3, activation_sequence=10, config_version=1, activation_id="c1")
        second = self.valid_outcome(1, activation_sequence=11, config_version=2, activation_id="c2")
        facts = validate_commit_prefixes([second, first])
        with self.assertRaises(CommitIndexInputError):
            build_prefix_aware_commit_index([first, second], facts)

    def test_021_invalid_outcome_type_rejected(self) -> None:
        with self.assertRaises(CommitIndexInputError):
            build_prefix_aware_commit_index(["not-an-outcome"], ["not-a-fact"])

    def test_022_invalid_prefix_status_rejected(self) -> None:
        outcome = self.valid_outcome(1, activation_sequence=10, config_version=1, activation_id="c1")
        fact = validate_commit_prefixes([outcome])[0]
        broken = replace(fact, prefix_global_status="PREFIX_BOGUS")
        with self.assertRaises(CommitIndexInputError):
            build_prefix_aware_commit_index([outcome], [broken])

    def test_023_invalid_outcome_forced_eligible_rejected(self) -> None:
        outcomes = [
            self.valid_outcome(1, activation_sequence=10, config_version=1, activation_id="c1"),
            self.invalid_outcome(3, "SIG_BAD"),
        ]
        index, _, _ = self.build_index(outcomes)
        forged = replace(index.entries[1], eligible_anchor_candidate=True)
        with self.assertRaises(CommitIndexInvariantError):
            PrefixAwareValidatedCommitIndex((index.entries[0], forged))

    def test_024_prefix_invalid_forced_eligible_rejected(self) -> None:
        outcomes = [
            self.valid_outcome(1, activation_sequence=10, config_version=1, activation_id="same"),
            self.valid_outcome(3, activation_sequence=11, config_version=2, activation_id="same"),
            self.valid_outcome(5, activation_sequence=12, config_version=3, activation_id="c3"),
        ]
        index, _, _ = self.build_index(outcomes)
        forged = replace(index.entries[2], eligible_anchor_candidate=True)
        with self.assertRaises(CommitIndexInvariantError):
            PrefixAwareValidatedCommitIndex(index.entries[:2] + (forged,))

    def test_025_external_mutable_reference_cannot_change_index(self) -> None:
        outcomes = [
            self.valid_outcome(1, activation_sequence=10, config_version=1, activation_id="c1"),
            self.valid_outcome(3, activation_sequence=11, config_version=2, activation_id="c2"),
        ]
        facts = validate_commit_prefixes(outcomes)
        input_list = list(outcomes)
        index = build_prefix_aware_commit_index(input_list, facts)
        self.assertIsInstance(index.entries, tuple)
        input_list.append(self.valid_outcome(5, activation_sequence=12, config_version=3, activation_id="c3"))
        self.assertEqual(len(index), 2)
        self.assertEqual([e.commit_sequence for e in index.entries], [1, 3])
        with self.assertRaises(TypeError):
            index.by_sequence[1] = index.entries[0]  # type: ignore[index]


if __name__ == "__main__":
    unittest.main()
