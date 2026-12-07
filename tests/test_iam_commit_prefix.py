"""Stage C tests for COMMIT historical prefix validity propagation.

Inputs are immutable Stage B outcomes.  These tests never re-run Stage B
verification and never mutate the supplied outcomes; they exercise only the
per-position prefix aggregation rules frozen in R3.2.4 / R3.2.10.
"""

from __future__ import annotations

import unittest
from dataclasses import replace

from online_budget.iam_commit_prefix import (
    CONFLICT_ACTIVATION_ID,
    CONFLICT_ACTIVATION_SEQUENCE,
    CONFLICT_FORK_SAME_VERSION,
    CONFLICT_VERSION_REGRESSION,
    ERROR_CLASS_STAGE_B_INVALID,
    ERROR_CLASS_STAGE_B_UNKNOWN,
    ERROR_CLASS_STAGE_C_GLOBAL,
    CommitPrefixInputError,
    InvariantState,
    PrefixErrorSource,
    PrefixStatus,
    validate_commit_prefixes,
)
from online_budget.iam_commit_validation import (
    CommitValidationOutcome,
    CommitValidationStatus,
    validate_commit_frame,
)

from test_iam_commit_validation import _StageBBase


class _PrefixBase(_StageBBase):
    def valid_outcome(
        self,
        sequence: int,
        *,
        activation_sequence: int | None = None,
        config_version: int | None = None,
        content: tuple[bytes, bytes, bytes] | None = None,
        activation_id: str | None = None,
        record_digest: bytes | None = None,
    ) -> CommitValidationOutcome:
        base = validate_commit_frame(self.make_frame(sequence=sequence), self.snapshot)
        self.assertIs(base.status, CommitValidationStatus.VALID)
        assert base.fact is not None
        fact = replace(
            base.fact,
            activation_sequence=(
                activation_sequence if activation_sequence is not None else sequence
            ),
            config_version=(config_version if config_version is not None else sequence),
            config_content_identity=(
                content if content is not None else base.fact.config_content_identity
            ),
            activation_id=(activation_id if activation_id is not None else f"a-{sequence}"),
            record_digest=(record_digest if record_digest is not None else base.fact.record_digest),
        )
        return replace(base, source_sequence=sequence, fact=fact)

    def invalid_outcome(
        self, sequence: int, code: str = "PAYLOAD_SEMANTIC", diagnostic: str = "D"
    ) -> CommitValidationOutcome:
        return CommitValidationOutcome(
            status=CommitValidationStatus.INVALID,
            source_sequence=sequence,
            fact=None,
            code=code,
            diagnostic_code=diagnostic,
        )

    def unknown_outcome(
        self, sequence: int, code: str = "TRUST_ROOT_SNAPSHOT_MISSING"
    ) -> CommitValidationOutcome:
        return CommitValidationOutcome(
            status=CommitValidationStatus.UNKNOWN,
            source_sequence=sequence,
            fact=None,
            code=code,
            diagnostic_code=None,
        )


class TestCommitPrefixValidity(_PrefixBase):
    def test_001_all_valid_keeps_prefix_valid(self) -> None:
        outcomes = [
            self.valid_outcome(1, activation_sequence=10, config_version=1, activation_id="c1"),
            self.valid_outcome(3, activation_sequence=11, config_version=2, activation_id="c2"),
            self.valid_outcome(5, activation_sequence=12, config_version=3, activation_id="c3"),
        ]
        facts = validate_commit_prefixes(outcomes, {})
        self.assertEqual(len(facts), 3)
        for position, fact in enumerate(facts):
            self.assertEqual(fact.commit_sequence, outcomes[position].source_sequence)
            self.assertIs(fact.prefix_global_status, PrefixStatus.PREFIX_VALID)
            self.assertEqual(fact.prefix_status, PrefixStatus.PREFIX_VALID)
            self.assertEqual(fact.prefix_error_source, ())
            self.assertEqual(fact.prefix_error_sources, ())
            self.assertEqual(fact.applicable_conflicts, ())
            self.assertIs(fact.commit_validation_outcome, outcomes[position])

    def test_002_invalid_then_valid_never_recovers(self) -> None:
        first = self.valid_outcome(1, activation_sequence=10, config_version=1, activation_id="c1")
        invalid = self.invalid_outcome(3, "SIG_BAD", "stage-b")
        later = self.valid_outcome(5, activation_sequence=11, config_version=2, activation_id="c2")
        facts = validate_commit_prefixes([first, invalid, later])

        self.assertIs(facts[0].prefix_global_status, PrefixStatus.PREFIX_VALID)
        self.assertIs(facts[1].prefix_global_status, PrefixStatus.PREFIX_INVALID)
        self.assertIs(facts[2].prefix_global_status, PrefixStatus.PREFIX_INVALID)
        expected = (PrefixErrorSource(3, "SIG_BAD", ERROR_CLASS_STAGE_B_INVALID, "stage-b"),)
        self.assertEqual(facts[1].prefix_error_sources, expected)
        self.assertEqual(facts[2].prefix_error_sources, expected)
        self.assertIs(facts[2].commit_validation_outcome, later)

    def test_003_invalid_then_unknown_keeps_invalid(self) -> None:
        invalid = self.invalid_outcome(1, "SIG_BAD")
        unknown = self.unknown_outcome(3, "NEED_EVIDENCE")
        facts = validate_commit_prefixes([invalid, unknown])

        self.assertIs(facts[0].prefix_global_status, PrefixStatus.PREFIX_INVALID)
        self.assertIs(facts[1].prefix_global_status, PrefixStatus.PREFIX_INVALID)
        self.assertEqual(
            facts[1].prefix_error_sources,
            (
                PrefixErrorSource(1, "SIG_BAD", ERROR_CLASS_STAGE_B_INVALID, "D"),
                PrefixErrorSource(3, "NEED_EVIDENCE", ERROR_CLASS_STAGE_B_UNKNOWN, None),
            ),
        )

    def test_004_unknown_then_valid_never_becomes_valid(self) -> None:
        first = self.valid_outcome(1, activation_sequence=10, config_version=1, activation_id="c1")
        unknown = self.unknown_outcome(3, "NEED_EVIDENCE")
        later = self.valid_outcome(5, activation_sequence=11, config_version=2, activation_id="c2")
        facts = validate_commit_prefixes([first, unknown, later])

        self.assertIs(facts[0].prefix_global_status, PrefixStatus.PREFIX_VALID)
        self.assertIs(facts[1].prefix_global_status, PrefixStatus.PREFIX_UNKNOWN)
        self.assertIs(facts[2].prefix_global_status, PrefixStatus.PREFIX_UNKNOWN)
        self.assertEqual(
            facts[2].prefix_error_sources,
            (PrefixErrorSource(3, "NEED_EVIDENCE", ERROR_CLASS_STAGE_B_UNKNOWN, None),),
        )

    def test_005_mixed_sequence_follows_monotonic_severity(self) -> None:
        outcomes = [
            self.valid_outcome(1, activation_sequence=10, config_version=1, activation_id="c1"),
            self.unknown_outcome(3, "NEED_EVIDENCE"),
            self.invalid_outcome(5, "SIG_BAD"),
            self.valid_outcome(7, activation_sequence=11, config_version=2, activation_id="c2"),
        ]
        facts = validate_commit_prefixes(outcomes)
        self.assertEqual(
            [fact.prefix_global_status for fact in facts],
            [
                PrefixStatus.PREFIX_VALID,
                PrefixStatus.PREFIX_UNKNOWN,
                PrefixStatus.PREFIX_INVALID,
                PrefixStatus.PREFIX_INVALID,
            ],
        )

    def test_006_multiple_invalid_sources_are_all_preserved(self) -> None:
        outcomes = [
            self.invalid_outcome(1, "FIRST_BAD"),
            self.valid_outcome(3, activation_sequence=11, config_version=2, activation_id="c2"),
            self.invalid_outcome(5, "SECOND_BAD"),
        ]
        facts = validate_commit_prefixes(outcomes)
        self.assertEqual(
            [fact.prefix_global_status for fact in facts],
            [PrefixStatus.PREFIX_INVALID] * 3,
        )
        self.assertEqual(
            [source.error_code for source in facts[2].prefix_error_sources],
            ["FIRST_BAD", "SECOND_BAD"],
        )

    def test_007_prefix_result_is_order_sensitive(self) -> None:
        c1 = self.valid_outcome(1, activation_sequence=10, config_version=1, activation_id="c1")
        bad = self.invalid_outcome(3, "SIG_BAD")
        w = self.valid_outcome(5, activation_sequence=11, config_version=2, activation_id="w")

        bad_before = validate_commit_prefixes([c1, bad, w])
        bad_after = validate_commit_prefixes(
            [
                c1,
                self.valid_outcome(3, activation_sequence=11, config_version=2, activation_id="w"),
                self.invalid_outcome(5, "SIG_BAD"),
            ]
        )
        self.assertIs(bad_before[1].prefix_global_status, PrefixStatus.PREFIX_INVALID)
        self.assertIs(bad_before[2].prefix_global_status, PrefixStatus.PREFIX_INVALID)
        self.assertIs(bad_after[1].prefix_global_status, PrefixStatus.PREFIX_VALID)
        self.assertIs(bad_after[2].prefix_global_status, PrefixStatus.PREFIX_INVALID)

    def test_008_empty_and_single_input_boundaries(self) -> None:
        self.assertEqual(validate_commit_prefixes([]), ())
        single = self.valid_outcome(7, activation_sequence=10, config_version=1, activation_id="c1")
        facts = validate_commit_prefixes([single])
        self.assertEqual(len(facts), 1)
        self.assertEqual(facts[0].commit_sequence, 7)
        self.assertIs(facts[0].prefix_global_status, PrefixStatus.PREFIX_VALID)

    def test_009_non_commit_frame_is_not_stage_c_input(self) -> None:
        non_commit = replace(self.make_frame(sequence=9), frame_type=2)
        with self.assertRaises(CommitPrefixInputError):
            validate_commit_prefixes([non_commit])  # type: ignore[list-item]

        first = self.valid_outcome(1, activation_sequence=10, config_version=1, activation_id="c1")
        later = self.valid_outcome(5, activation_sequence=11, config_version=2, activation_id="c2")
        facts = validate_commit_prefixes([first, later])
        self.assertEqual(
            [fact.prefix_global_status for fact in facts],
            [PrefixStatus.PREFIX_VALID, PrefixStatus.PREFIX_VALID],
        )

    def test_010_stage_b_three_states_accepted_without_mutation(self) -> None:
        valid = self.valid_outcome(1, activation_sequence=10, config_version=1, activation_id="c1")
        unknown = self.unknown_outcome(3, "NEED_EVIDENCE")
        invalid = self.invalid_outcome(5, "SIG_BAD")
        before = (valid.source_sequence, valid.status, valid.fact, valid.code)
        facts = validate_commit_prefixes([valid, unknown, invalid])

        self.assertEqual(len(facts), 3)
        self.assertIs(facts[0].commit_validation_outcome, valid)
        self.assertIs(facts[1].commit_validation_outcome, unknown)
        self.assertIs(facts[2].commit_validation_outcome, invalid)
        self.assertEqual((valid.source_sequence, valid.status, valid.fact, valid.code), before)


class TestCommitPrefixGlobalInvariants(_PrefixBase):
    def test_001_activation_sequence_must_strictly_increase(self) -> None:
        outcomes = [
            self.valid_outcome(1, activation_sequence=10, config_version=1, activation_id="c1"),
            self.valid_outcome(3, activation_sequence=10, config_version=2, activation_id="c2"),
        ]
        facts = validate_commit_prefixes(outcomes)
        self.assertIs(facts[1].prefix_global_status, PrefixStatus.PREFIX_INVALID)
        self.assertIs(facts[1].activation_sequence_state, InvariantState.VIOLATION)
        self.assertEqual(facts[1].applicable_conflicts, (CONFLICT_ACTIVATION_SEQUENCE,))
        self.assertEqual(
            facts[1].prefix_error_sources,
            (
                PrefixErrorSource(
                    3, CONFLICT_ACTIVATION_SEQUENCE, ERROR_CLASS_STAGE_C_GLOBAL
                ),
            ),
        )

    def test_002_config_version_must_not_regress(self) -> None:
        outcomes = [
            self.valid_outcome(1, activation_sequence=10, config_version=5, activation_id="c1"),
            self.valid_outcome(3, activation_sequence=11, config_version=4, activation_id="c2"),
        ]
        facts = validate_commit_prefixes(outcomes)
        self.assertIs(facts[1].prefix_global_status, PrefixStatus.PREFIX_INVALID)
        self.assertIs(facts[1].config_version_state, InvariantState.VIOLATION)
        self.assertEqual(facts[1].applicable_conflicts, (CONFLICT_VERSION_REGRESSION,))

    def test_003_same_version_must_have_same_content_identity(self) -> None:
        content_a = (b"a" * 32, b"b" * 32, b"c" * 32)
        content_b = (b"x" * 32, b"y" * 32, b"z" * 32)
        outcomes = [
            self.valid_outcome(
                1, activation_sequence=10, config_version=5,
                activation_id="c1", content=content_a,
            ),
            self.valid_outcome(
                3, activation_sequence=11, config_version=5,
                activation_id="c2", content=content_b,
            ),
        ]
        facts = validate_commit_prefixes(outcomes)
        self.assertIs(facts[1].prefix_global_status, PrefixStatus.PREFIX_INVALID)
        self.assertIs(facts[1].config_version_state, InvariantState.VIOLATION)
        self.assertEqual(facts[1].applicable_conflicts, (CONFLICT_FORK_SAME_VERSION,))

    def test_004_duplicate_activation_id_same_digest_is_conflict(self) -> None:
        digest = b"\x01" * 32
        outcomes = [
            self.valid_outcome(
                1, activation_sequence=10, config_version=1,
                activation_id="same", record_digest=digest,
            ),
            self.valid_outcome(
                3, activation_sequence=11, config_version=2,
                activation_id="same", record_digest=digest,
            ),
        ]
        facts = validate_commit_prefixes(outcomes)
        self.assertIs(facts[0].prefix_global_status, PrefixStatus.PREFIX_VALID)
        self.assertIs(facts[1].prefix_global_status, PrefixStatus.PREFIX_INVALID)
        self.assertIs(facts[1].activation_id_state, InvariantState.VIOLATION)
        self.assertEqual(facts[1].applicable_conflicts, (CONFLICT_ACTIVATION_ID,))

    def test_005_duplicate_activation_id_different_digest_is_conflict(self) -> None:
        outcomes = [
            self.valid_outcome(
                1, activation_sequence=10, config_version=1,
                activation_id="same", record_digest=b"\x01" * 32,
            ),
            self.valid_outcome(
                3, activation_sequence=11, config_version=2,
                activation_id="same", record_digest=b"\x02" * 32,
            ),
        ]
        facts = validate_commit_prefixes(outcomes)
        self.assertIs(facts[1].prefix_global_status, PrefixStatus.PREFIX_INVALID)
        self.assertIs(facts[1].activation_id_state, InvariantState.VIOLATION)
        self.assertEqual(facts[1].applicable_conflicts, (CONFLICT_ACTIVATION_ID,))

    def test_006_duplicate_conflict_then_valid_stays_invalid(self) -> None:
        digest = b"\x01" * 32
        outcomes = [
            self.valid_outcome(
                1, activation_sequence=10, config_version=1,
                activation_id="same", record_digest=digest,
            ),
            self.valid_outcome(
                3, activation_sequence=11, config_version=2,
                activation_id="same", record_digest=digest,
            ),
            self.valid_outcome(
                5, activation_sequence=12, config_version=3,
                activation_id="other", record_digest=b"\x03" * 32,
            ),
        ]
        facts = validate_commit_prefixes(outcomes)
        self.assertEqual(
            [fact.prefix_global_status for fact in facts],
            [
                PrefixStatus.PREFIX_VALID,
                PrefixStatus.PREFIX_INVALID,
                PrefixStatus.PREFIX_INVALID,
            ],
        )
        self.assertEqual(facts[2].applicable_conflicts, ())

    def test_007_duplicate_conflict_then_unknown_stays_invalid(self) -> None:
        digest = b"\x01" * 32
        outcomes = [
            self.valid_outcome(
                1, activation_sequence=10, config_version=1,
                activation_id="same", record_digest=digest,
            ),
            self.valid_outcome(
                3, activation_sequence=11, config_version=2,
                activation_id="same", record_digest=digest,
            ),
            self.unknown_outcome(5, "NEED_EVIDENCE"),
        ]
        facts = validate_commit_prefixes(outcomes)
        self.assertIs(facts[1].prefix_global_status, PrefixStatus.PREFIX_INVALID)
        self.assertIs(facts[2].prefix_global_status, PrefixStatus.PREFIX_INVALID)
        self.assertEqual(
            [source.error_code for source in facts[2].prefix_error_sources],
            [CONFLICT_ACTIVATION_ID, "NEED_EVIDENCE"],
        )

    def test_008_duplicate_does_not_pollute_earlier_prefix(self) -> None:
        digest = b"\x01" * 32
        first = self.valid_outcome(
            1, activation_sequence=10, config_version=1,
            activation_id="same", record_digest=digest,
        )
        second = self.valid_outcome(
            3, activation_sequence=11, config_version=2,
            activation_id="same", record_digest=digest,
        )
        facts = validate_commit_prefixes([first, second])
        self.assertIs(facts[0].prefix_global_status, PrefixStatus.PREFIX_VALID)
        self.assertEqual(facts[0].prefix_error_sources, ())
        self.assertEqual(facts[0].applicable_conflicts, ())
        self.assertIs(facts[0].commit_validation_outcome, first)
        assert facts[0].commit_validation_outcome.fact is not None
        self.assertEqual(facts[0].commit_validation_outcome.fact.record_digest, digest)

    def test_009_first_activation_record_survives_duplicate(self) -> None:
        outcomes = [
            self.valid_outcome(
                1, activation_sequence=10, config_version=1,
                activation_id="same", record_digest=b"\x01" * 32,
            ),
            self.valid_outcome(
                3, activation_sequence=11, config_version=2,
                activation_id="same", record_digest=b"\x02" * 32,
            ),
            self.valid_outcome(
                5, activation_sequence=12, config_version=3,
                activation_id="other", record_digest=b"\x03" * 32,
            ),
            self.valid_outcome(
                7, activation_sequence=13, config_version=4,
                activation_id="same", record_digest=b"\x01" * 32,
            ),
        ]
        facts = validate_commit_prefixes(outcomes)
        self.assertIs(facts[2].prefix_global_status, PrefixStatus.PREFIX_INVALID)
        self.assertIs(facts[3].prefix_global_status, PrefixStatus.PREFIX_INVALID)
        self.assertEqual(facts[3].applicable_conflicts, (CONFLICT_ACTIVATION_ID,))
        self.assertEqual(
            [source.commit_sequence for source in facts[3].prefix_error_sources],
            [3, 7],
        )

    def test_010_duplicate_error_source_preserved(self) -> None:
        digest = b"\x01" * 32
        outcomes = [
            self.valid_outcome(
                1, activation_sequence=10, config_version=1,
                activation_id="same", record_digest=digest,
            ),
            self.valid_outcome(
                3, activation_sequence=11, config_version=2,
                activation_id="same", record_digest=digest,
            ),
        ]
        facts = validate_commit_prefixes(outcomes)
        self.assertEqual(
            facts[1].prefix_error_sources,
            (
                PrefixErrorSource(
                    3, CONFLICT_ACTIVATION_ID, ERROR_CLASS_STAGE_C_GLOBAL
                ),
            ),
        )

    def test_011_unsorted_outcomes_fail_closed(self) -> None:
        outcomes = [
            self.valid_outcome(5, activation_sequence=10, config_version=1, activation_id="c1"),
            self.valid_outcome(3, activation_sequence=11, config_version=2, activation_id="c2"),
        ]
        with self.assertRaises(CommitPrefixInputError):
            validate_commit_prefixes(outcomes)


if __name__ == "__main__":
    unittest.main()
