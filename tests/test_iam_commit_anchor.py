"""Stage E tests for prefix-aware COMMIT anchor selection.

Index objects are built through the real Stage C/D builders over real Stage B
outcomes.  AMBIGUOUS and damaged-index cases are explicitly marked as
defensive selector tests (R3.2.4 §18.3.3: such logs cannot arise from valid
Stage C invariants).  The selector is never re-validating Stage B/C and never
mutates its inputs.
"""

from __future__ import annotations

import unittest
from dataclasses import replace

from online_budget.iam_commit_anchor import (
    COMMIT_ANCHOR_AMBIGUOUS,
    COMMIT_ANCHOR_FUTURE,
    COMMIT_ANCHOR_MISSING,
    COMMIT_PREFIX_INVALID,
    INTERNAL_INDEX_INVARIANT_VIOLATION,
    UNKNOWN_CODE_CONFIG_LAYER,
    AnchorSelection,
    AnchorSelectionInputError,
    AnchorSelectionStatus,
    select_validated_commit_anchor,
)
from online_budget.iam_commit_index import (
    PrefixAwareCommitIndexEntry,
    PrefixAwareValidatedCommitIndex,
    build_prefix_aware_commit_index,
)
from online_budget.iam_commit_prefix import (
    ERROR_CLASS_STAGE_B_INVALID,
    ERROR_CLASS_STAGE_B_UNKNOWN,
    CommitPrefixFact,
    InvariantState,
    PrefixErrorSource,
    PrefixStatus,
    validate_commit_prefixes,
)
from online_budget.iam_commit_validation import CommitValidationOutcome

from test_iam_commit_prefix import _PrefixBase


class _AnchorBase(_PrefixBase):
    def build_index(
        self, outcomes: list[CommitValidationOutcome]
    ) -> tuple[PrefixAwareValidatedCommitIndex, tuple[CommitPrefixFact, ...]]:
        facts = validate_commit_prefixes(outcomes)
        return build_prefix_aware_commit_index(outcomes, facts), facts


class TestAnchorSelected(_AnchorBase):
    def test_001_unique_valid_candidate_is_selected(self) -> None:
        outcomes = [
            self.valid_outcome(1, activation_sequence=10, config_version=1, activation_id="c1"),
        ]
        index, _ = self.build_index(outcomes)
        selection = select_validated_commit_anchor(index, 5)
        self.assertIs(selection.status, AnchorSelectionStatus.SELECTED)
        self.assertEqual(selection.selection_state, "SELECTED")
        self.assertEqual(selection.failure_code, "")
        self.assertIs(selection.prefix_status, PrefixStatus.PREFIX_VALID)
        self.assertFalse(selection.invariant_violation)
        self.assertIs(selection.anchor, index.entries[0])
        self.assertEqual(selection.anchor.commit_sequence, 1)
        self.assertEqual(selection.candidate_sequences, (1,))
        self.assertEqual(selection.candidate_count, 1)
        self.assertEqual(selection.dependency_sequence, 5)
        self.assertEqual(selection.prefix_error_sources, ())

    def test_002_latest_activation_sequence_wins(self) -> None:
        outcomes = [
            self.valid_outcome(1, activation_sequence=10, config_version=1, activation_id="c1"),
            self.valid_outcome(3, activation_sequence=11, config_version=2, activation_id="c2"),
            self.valid_outcome(7, activation_sequence=12, config_version=3, activation_id="c3"),
        ]
        index, _ = self.build_index(outcomes)
        selection = select_validated_commit_anchor(index, 9)
        self.assertIs(selection.status, AnchorSelectionStatus.SELECTED)
        self.assertIs(selection.anchor, index.entries[2])
        self.assertEqual(selection.anchor.commit_sequence, 7)
        self.assertEqual(selection.candidate_sequences, (1, 3, 7))
        self.assertEqual(selection.candidate_count, 3)

    def test_003_future_commit_is_excluded_from_window(self) -> None:
        # D=2, commit at sequence 3 is future: no prior eligible anchor.
        outcomes = [
            self.valid_outcome(3, activation_sequence=10, config_version=1, activation_id="c1"),
        ]
        index, _ = self.build_index(outcomes)
        selection = select_validated_commit_anchor(index, 2)
        self.assertIs(selection.status, AnchorSelectionStatus.FUTURE)
        self.assertEqual(selection.selection_state, "FUTURE")
        self.assertEqual(selection.failure_code, COMMIT_ANCHOR_FUTURE)
        self.assertIsNone(selection.anchor)
        self.assertEqual(selection.candidate_sequences, ())

    def test_004_prior_candidate_selected_when_future_also_exists(self) -> None:
        outcomes = [
            self.valid_outcome(1, activation_sequence=10, config_version=1, activation_id="c1"),
            self.valid_outcome(7, activation_sequence=11, config_version=2, activation_id="c2"),
        ]
        index, _ = self.build_index(outcomes)
        selection = select_validated_commit_anchor(index, 4)
        self.assertIs(selection.status, AnchorSelectionStatus.SELECTED)
        self.assertIs(selection.anchor, index.entries[0])
        self.assertEqual(selection.candidate_sequences, (1,))


class TestAnchorPrefixInvalid(_AnchorBase):
    def test_005_invalid_single_frame_yields_prefix_invalid(self) -> None:
        outcomes = [
            self.valid_outcome(1, activation_sequence=10, config_version=1, activation_id="c1"),
            self.invalid_outcome(3, code="SIG_BAD", diagnostic="D1"),
        ]
        index, facts = self.build_index(outcomes)
        selection = select_validated_commit_anchor(index, 5)
        self.assertIs(selection.prefix_status, PrefixStatus.PREFIX_INVALID)
        self.assertEqual(selection.selection_state, "PREFIX_INVALID")
        self.assertEqual(selection.failure_code, COMMIT_PREFIX_INVALID)
        self.assertIsNone(selection.anchor)
        self.assertFalse(selection.invariant_violation)
        # error sources preserved from the source COMMIT position
        self.assertEqual(selection.prefix_error_sources, facts[1].prefix_error_source)
        self.assertEqual(selection.prefix_error_sources[0].commit_sequence, 3)
        self.assertEqual(selection.prefix_error_sources[0].error_code, "SIG_BAD")
        self.assertEqual(selection.prefix_error_sources[0].error_class, ERROR_CLASS_STAGE_B_INVALID)

    def test_006_prefix_invalid_does_not_fall_back_to_earlier_valid(self) -> None:
        # C1(valid) -> C2(invalid) -> W(D=5): must not fall back to C1.
        outcomes = [
            self.valid_outcome(1, activation_sequence=10, config_version=1, activation_id="c1"),
            self.invalid_outcome(3, code="PAYLOAD_SEMANTIC", diagnostic="X"),
        ]
        index, _ = self.build_index(outcomes)
        selection = select_validated_commit_anchor(index, 5)
        self.assertEqual(selection.selection_state, "PREFIX_INVALID")
        self.assertIsNone(selection.anchor)
        self.assertEqual(selection.candidate_sequences, ())

    def test_007_invalid_takes_priority_over_unknown(self) -> None:
        outcomes = [
            self.valid_outcome(1, activation_sequence=10, config_version=1, activation_id="c1"),
            self.unknown_outcome(3, code="SNAP_MISSING"),
            self.invalid_outcome(5, code="SIG_BAD", diagnostic="D2"),
        ]
        index, facts = self.build_index(outcomes)
        selection = select_validated_commit_anchor(index, 9)
        self.assertIs(selection.prefix_status, PrefixStatus.PREFIX_INVALID)
        self.assertEqual(selection.selection_state, "PREFIX_INVALID")
        self.assertIsNone(selection.anchor)
        self.assertEqual(selection.prefix_error_sources, facts[2].prefix_error_source)

    def test_008_stage_c_global_conflict_yields_prefix_invalid(self) -> None:
        # activation_sequence regression at C2 -> ACTIVATION_SEQ_NOT_MONOTONIC.
        outcomes = [
            self.valid_outcome(1, activation_sequence=10, config_version=1, activation_id="c1"),
            self.valid_outcome(3, activation_sequence=9, config_version=2, activation_id="c2"),
        ]
        index, _ = self.build_index(outcomes)
        self.assertFalse(index.entries[1].eligible_anchor_candidate)
        selection = select_validated_commit_anchor(index, 5)
        self.assertEqual(selection.selection_state, "PREFIX_INVALID")
        self.assertIsNone(selection.anchor)


class TestAnchorPrefixUnknown(_AnchorBase):
    def test_009_unknown_outcome_yields_prefix_unknown(self) -> None:
        outcomes = [
            self.valid_outcome(1, activation_sequence=10, config_version=1, activation_id="c1"),
            self.unknown_outcome(3, code="TRUST_ROOT_SNAPSHOT_MISSING"),
        ]
        index, facts = self.build_index(outcomes)
        selection = select_validated_commit_anchor(index, 5)
        self.assertIs(selection.prefix_status, PrefixStatus.PREFIX_UNKNOWN)
        self.assertEqual(selection.selection_state, "PREFIX_UNKNOWN")
        self.assertEqual(selection.failure_code, UNKNOWN_CODE_CONFIG_LAYER)
        self.assertTrue(selection.unknown)
        self.assertEqual(selection.unknown_code, UNKNOWN_CODE_CONFIG_LAYER)
        self.assertIsNone(selection.anchor)
        self.assertEqual(selection.prefix_error_sources, facts[1].prefix_error_source)
        self.assertEqual(
            selection.prefix_error_sources[0].error_class, ERROR_CLASS_STAGE_B_UNKNOWN
        )

    def test_010_unknown_is_not_downgraded_to_missing(self) -> None:
        outcomes = [self.unknown_outcome(1, code="TRUST_ROOT_SNAPSHOT_MISSING")]
        index, _ = self.build_index(outcomes)
        selection = select_validated_commit_anchor(index, 5)
        self.assertEqual(selection.selection_state, "PREFIX_UNKNOWN")
        self.assertNotEqual(selection.selection_state, "MISSING")
        self.assertIsNone(selection.anchor)


class TestAnchorMissing(_AnchorBase):
    def test_011_empty_index_is_missing(self) -> None:
        index = build_prefix_aware_commit_index([], [])
        selection = select_validated_commit_anchor(index, 5)
        self.assertIs(selection.status, AnchorSelectionStatus.MISSING)
        self.assertEqual(selection.selection_state, "MISSING")
        self.assertEqual(selection.failure_code, COMMIT_ANCHOR_MISSING)
        self.assertIs(selection.prefix_status, PrefixStatus.PREFIX_VALID)
        self.assertIsNone(selection.anchor)
        self.assertEqual(selection.prefix_error_sources, ())
        self.assertEqual(selection.candidate_sequences, ())

    def test_012_invalid_prior_is_not_reported_as_missing(self) -> None:
        # Only an INVALID prior -> PREFIX_INVALID, never downgraded to MISSING.
        outcomes = [self.invalid_outcome(1, code="SIG_BAD", diagnostic="D3")]
        index, _ = self.build_index(outcomes)
        selection = select_validated_commit_anchor(index, 5)
        self.assertEqual(selection.selection_state, "PREFIX_INVALID")
        self.assertNotEqual(selection.selection_state, "MISSING")


class TestAnchorAmbiguousDefensive(_AnchorBase):
    def test_013_two_equally_latest_eligible_is_ambiguous_defensive(self) -> None:
        """Defensive selector test: two equally latest eligible anchors.

        Such a log cannot arise from valid Stage C invariants (activation_sequence
        is strictly increasing).  We construct two internally consistent entries
        via the real Stage D entry type to exercise the defensive AMBIGUOUS
        branch, without fabricating Stage B/C outcomes.
        """
        o1 = self.valid_outcome(1, activation_sequence=10, config_version=1, activation_id="a1")
        o2 = self.valid_outcome(3, activation_sequence=10, config_version=1, activation_id="a2")
        f1 = validate_commit_prefixes([o1])[0]
        f2 = validate_commit_prefixes([o2])[0]
        e1 = PrefixAwareCommitIndexEntry(
            1, o1, f1, f1.prefix_global_status, f1.prefix_error_source, True
        )
        e2 = PrefixAwareCommitIndexEntry(
            3, o2, f2, f2.prefix_global_status, f2.prefix_error_source, True
        )
        index = PrefixAwareValidatedCommitIndex((e1, e2))
        selection = select_validated_commit_anchor(index, 5)
        self.assertIs(selection.status, AnchorSelectionStatus.AMBIGUOUS)
        self.assertEqual(selection.selection_state, "AMBIGUOUS")
        self.assertEqual(selection.failure_code, COMMIT_ANCHOR_AMBIGUOUS)
        self.assertIsNone(selection.anchor)
        self.assertEqual(selection.candidate_sequences, (1, 3))
        self.assertEqual(selection.candidate_count, 2)


class TestAnchorInvariantViolationDefensive(_AnchorBase):
    def test_014_damaged_index_fail_closed_defensive(self) -> None:
        """Defensive selector test: INVALID entry marked eligible.

        Stage D normally forbids this; we simulate post-construction damage to
        exercise the highest-priority invariant check.  It must not be reported
        as ordinary AMBIGUOUS or MISSING.
        """
        outcomes = [
            self.valid_outcome(1, activation_sequence=10, config_version=1, activation_id="c1"),
        ]
        index, _ = self.build_index(outcomes)
        valid_entry = index.entries[0]
        forged_outcome = self.invalid_outcome(1, code="SIG_BAD", diagnostic="D4")
        forged_entry = replace(
            valid_entry,
            commit_validation_outcome=forged_outcome,
            eligible_anchor_candidate=True,
        )
        object.__setattr__(index, "entries", (forged_entry,))
        selection = select_validated_commit_anchor(index, 5)
        self.assertTrue(selection.invariant_violation)
        self.assertEqual(selection.selection_state, "INVARIANT_VIOLATION")
        self.assertEqual(selection.failure_code, INTERNAL_INDEX_INVARIANT_VIOLATION)
        self.assertIsNone(selection.anchor)

    def test_015_invariant_violation_priority_over_prefix_invalid(self) -> None:
        outcomes = [
            self.valid_outcome(1, activation_sequence=10, config_version=1, activation_id="c1"),
            self.invalid_outcome(3, code="SIG_BAD", diagnostic="D5"),
        ]
        index, _ = self.build_index(outcomes)
        # damage the first entry after construction
        forged_entry = replace(index.entries[0], eligible_anchor_candidate=True)
        forged_outcome = self.invalid_outcome(1, code="SIG_BAD", diagnostic="D6")
        forged_entry = replace(forged_entry, commit_validation_outcome=forged_outcome)
        object.__setattr__(index, "entries", (forged_entry, index.entries[1]))
        selection = select_validated_commit_anchor(index, 5)
        self.assertTrue(selection.invariant_violation)
        self.assertEqual(selection.selection_state, "INVARIANT_VIOLATION")
        self.assertIsNone(selection.anchor)


class TestAnchorInputValidation(_AnchorBase):
    def test_016_reject_non_index_input(self) -> None:
        for bad in (None, "index", [], 123, {}):
            with self.assertRaises(AnchorSelectionInputError):
                select_validated_commit_anchor(bad, 5)  # type: ignore[arg-type]

    def test_017_reject_bad_dependency_sequence(self) -> None:
        index = build_prefix_aware_commit_index([], [])
        for bad in (None, "5", -1, 1.5, True):
            with self.assertRaises(AnchorSelectionInputError):
                select_validated_commit_anchor(index, bad)  # type: ignore[arg-type]

    def test_018_result_object_rejects_illegal_direct_construction(self) -> None:
        valid = AnchorSelection(
            invariant_violation=False,
            prefix_status=PrefixStatus.PREFIX_VALID,
            prefix_error_sources=(),
            unknown=False,
            unknown_code=None,
            status=AnchorSelectionStatus.MISSING,
            anchor=None,
            dependency_sequence=5,
            candidate_sequences=(),
            candidate_count=0,
        )
        self.assertEqual(valid.selection_state, "MISSING")
        # status must be the enum
        with self.assertRaises(AnchorSelectionInputError):
            replace(valid, status="MISSING")  # type: ignore[arg-type]
        # prefix_status must be the enum
        with self.assertRaises(AnchorSelectionInputError):
            replace(valid, prefix_status="PREFIX_VALID")  # type: ignore[arg-type]
        # unknown must match prefix_status
        with self.assertRaises(AnchorSelectionInputError):
            replace(valid, unknown=True)
        # SELECTED requires a real anchor in candidate_sequences
        with self.assertRaises(AnchorSelectionInputError):
            replace(valid, status=AnchorSelectionStatus.SELECTED)
        # AMBIGUOUS requires >= 2 candidates
        with self.assertRaises(AnchorSelectionInputError):
            replace(
                valid,
                status=AnchorSelectionStatus.AMBIGUOUS,
                candidate_sequences=(1,),
                candidate_count=1,
            )
        # candidate_sequence must precede dependency_sequence
        with self.assertRaises(AnchorSelectionInputError):
            replace(valid, candidate_sequences=(7,), candidate_count=1)
        # candidate_count must match
        with self.assertRaises(AnchorSelectionInputError):
            replace(valid, candidate_sequences=(1,), candidate_count=2)


class TestAnchorNoSideEffects(_AnchorBase):
    def test_019_inputs_not_mutated(self) -> None:
        outcomes = [
            self.valid_outcome(1, activation_sequence=10, config_version=1, activation_id="c1"),
            self.valid_outcome(3, activation_sequence=11, config_version=2, activation_id="c2"),
        ]
        index, facts = self.build_index(outcomes)
        entries_before = tuple(index.entries)
        outcome_ids = [id(o) for o in outcomes]
        fact_ids = [id(f) for f in facts]
        sources_before = [f.prefix_error_source for f in facts]
        selection = select_validated_commit_anchor(index, 5)
        self.assertIs(selection.status, AnchorSelectionStatus.SELECTED)
        self.assertEqual(tuple(index.entries), entries_before)
        self.assertEqual([id(o) for o in outcomes], outcome_ids)
        self.assertEqual([id(f) for f in facts], fact_ids)
        self.assertEqual([f.prefix_error_source for f in facts], sources_before)
        self.assertEqual(len(index), 2)

    def test_020_result_is_frozen(self) -> None:
        index, _ = self.build_index(
            [self.valid_outcome(1, activation_sequence=10, config_version=1, activation_id="c1")]
        )
        selection = select_validated_commit_anchor(index, 5)
        with self.assertRaises(Exception):
            selection.status = AnchorSelectionStatus.MISSING  # type: ignore[misc]


class TestAnchorSixStates(_AnchorBase):
    def test_021_all_six_states_and_failure_codes(self) -> None:
        """Border check: all six selector outcomes are reachable/expressible."""
        # SELECTED
        sel = select_validated_commit_anchor(
            self.build_index(
                [self.valid_outcome(1, activation_sequence=10, config_version=1, activation_id="c1")]
            )[0],
            5,
        )
        # PREFIX_INVALID
        inv = select_validated_commit_anchor(
            self.build_index([self.invalid_outcome(1, code="SIG_BAD", diagnostic="D7")])[0],
            5,
        )
        # PREFIX_UNKNOWN
        unk = select_validated_commit_anchor(
            self.build_index([self.unknown_outcome(1, code="TRUST_ROOT_SNAPSHOT_MISSING")])[0],
            5,
        )
        # MISSING
        mis = select_validated_commit_anchor(build_prefix_aware_commit_index([], []), 5)
        # FUTURE
        fut = select_validated_commit_anchor(
            self.build_index(
                [self.valid_outcome(9, activation_sequence=10, config_version=1, activation_id="c9")]
            )[0],
            5,
        )
        states = [
            (sel.selection_state, sel.failure_code),
            (inv.selection_state, inv.failure_code),
            (unk.selection_state, unk.failure_code),
            (mis.selection_state, mis.failure_code),
            (fut.selection_state, fut.failure_code),
        ]
        self.assertEqual(
            states,
            [
                ("SELECTED", ""),
                ("PREFIX_INVALID", COMMIT_PREFIX_INVALID),
                ("PREFIX_UNKNOWN", UNKNOWN_CODE_CONFIG_LAYER),
                ("MISSING", COMMIT_ANCHOR_MISSING),
                ("FUTURE", COMMIT_ANCHOR_FUTURE),
            ],
        )
        # AMBIGUOUS expressed by a validly constructed result object.
        amb = AnchorSelection(
            invariant_violation=False,
            prefix_status=PrefixStatus.PREFIX_VALID,
            prefix_error_sources=(),
            unknown=False,
            unknown_code=None,
            status=AnchorSelectionStatus.AMBIGUOUS,
            anchor=None,
            dependency_sequence=5,
            candidate_sequences=(1, 2),
            candidate_count=2,
        )
        self.assertEqual(amb.selection_state, "AMBIGUOUS")
        self.assertEqual(amb.failure_code, COMMIT_ANCHOR_AMBIGUOUS)


if __name__ == "__main__":
    unittest.main()
