"""Stage D: Prefix-Aware ValidatedCommitIndex (R5.1.8.5).

This module pairs each immutable Stage B :class:`CommitValidationOutcome` with
the Stage C :class:`CommitPrefixFact` at the same COMMIT position and exposes a
frozen, order-preserving index for later stages.

Scope limits
------------
* It does NOT re-run Stage B or recompute Stage C; it consumes their outputs.
* It does NOT mutate the supplied outcomes or prefix facts.
* It does NOT select an anchor, and does NOT emit ``AnchorSelection``,
  ``COMMIT_ANCHOR_*``, ``COMMIT_PRECHECK`` or ``VALID_COMMIT_PRESENT``.
* It does NOT read WITNESS_ACK / SERVING_ADMITTED frames or Receipt fields.

The index keeps every COMMIT position, including INVALID / UNKNOWN / conflict
entries.  A failed entry is retained but is never an eligible anchor candidate.
Build-time contract failures use independent exception classes and are never
reported as an anchor-missing or anchor-ambiguous condition.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from types import MappingProxyType

from online_budget.iam_commit_prefix import (
    CommitPrefixFact,
    InvariantState,
    PrefixErrorSource,
    PrefixStatus,
)
from online_budget.iam_commit_validation import (
    CommitValidationOutcome,
    CommitValidationStatus,
)

COMMIT_INDEX_INPUT_INVALID = "COMMIT_INDEX_INPUT_INVALID"
COMMIT_INDEX_INVARIANT_VIOLATION = "COMMIT_INDEX_INVARIANT_VIOLATION"


class CommitIndexInputError(ValueError):
    """Raised when Stage B / Stage C inputs are not positionally aligned."""

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.code = COMMIT_INDEX_INPUT_INVALID


class CommitIndexInvariantError(ValueError):
    """Raised when an index entry contradicts its embedded Stage B/C facts.

    This is an internal-fact inconsistency, classified independently from any
    selector-level anchor status (MISSING / FUTURE / AMBIGUOUS).
    """

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.code = COMMIT_INDEX_INVARIANT_VIOLATION


_VALID_INVARIANT_STATES = (
    InvariantState.OK,
    InvariantState.VIOLATION,
    InvariantState.NOT_APPLICABLE,
)

_STATE_FIELD_NAMES = (
    "activation_sequence_state",
    "config_version_state",
    "activation_id_state",
)


def _validate_fact_field_types(fact: CommitPrefixFact, location: str) -> None:
    """Strictly validate the Stage C fact fields consumed by index invariants.

    ``InvariantState`` is a ``str``-backed enum, so a forged ``"OK"`` string
    would otherwise compare equal to the real member and slip past the
    identity check in :func:`_expected_eligibility`.  Every state field must be
    the exact ``InvariantState`` member type and a known member; every conflict
    must be a non-empty string inside a tuple.  Failures are internal-fact
    inconsistencies and are classified as ``CommitIndexInvariantError`` at both
    construction entry points.
    """
    for field_name in _STATE_FIELD_NAMES:
        value = getattr(fact, field_name)
        if type(value) is not InvariantState or value not in _VALID_INVARIANT_STATES:
            raise CommitIndexInvariantError(
                f"{location}.{field_name} must be a valid InvariantState member; "
                f"got {type(value).__name__}: {value!r}"
            )
    conflicts = fact.applicable_conflicts
    if type(conflicts) is not tuple:
        raise CommitIndexInvariantError(
            f"{location}.applicable_conflicts must be a tuple; "
            f"got {type(conflicts).__name__}"
        )
    for conflict in conflicts:
        if type(conflict) is not str or not conflict:
            raise CommitIndexInvariantError(
                f"{location}.applicable_conflicts must contain only non-empty strings; "
                f"got {type(conflict).__name__}: {conflict!r}"
            )


@dataclass(frozen=True)
class PrefixAwareCommitIndexEntry:
    """One immutable index row pairing a Stage B outcome with a Stage C fact."""

    commit_sequence: int
    commit_validation_outcome: CommitValidationOutcome
    commit_prefix_fact: CommitPrefixFact
    prefix_status: PrefixStatus
    prefix_error_sources: tuple[PrefixErrorSource, ...]
    eligible_anchor_candidate: bool


def _expected_eligibility(
    outcome: CommitValidationOutcome,
    fact: CommitPrefixFact,
) -> bool:
    """Derive candidate eligibility from Stage B outcome + Stage C fact only."""
    if outcome.status is not CommitValidationStatus.VALID:
        return False
    if outcome.fact is None:
        return False
    if fact.prefix_global_status is not PrefixStatus.PREFIX_VALID:
        return False
    if fact.commit_validation_outcome is not outcome:
        return False
    if fact.applicable_conflicts:
        return False
    for state in (
        fact.activation_sequence_state,
        fact.config_version_state,
        fact.activation_id_state,
    ):
        if state is InvariantState.VIOLATION:
            return False
    return True


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise CommitIndexInputError(message)


def _materialize(values: object, label: str) -> tuple[object, ...]:
    if values is None or isinstance(values, (str, bytes, Mapping)):
        raise CommitIndexInputError(f"{label} must be an iterable of facts, not {type(values).__name__}")
    if not isinstance(values, Iterable):
        raise CommitIndexInputError(f"{label} must be an iterable of facts")
    try:
        return tuple(values)
    except TypeError as exc:
        raise CommitIndexInputError(f"{label} must be iterable") from exc


@dataclass(frozen=True)
class PrefixAwareValidatedCommitIndex:
    """Frozen, order-preserving index with sequence lookup.

    Construction always re-validates every entry, including entries supplied
    externally via :class:`PrefixAwareCommitIndexEntry`, so no inconsistent
    (outcome, prefix, eligibility) triple can enter the index.
    """

    entries: tuple[PrefixAwareCommitIndexEntry, ...]
    _by_sequence: Mapping[int, PrefixAwareCommitIndexEntry] = field(
        init=False, repr=False, compare=False
    )

    def __post_init__(self) -> None:
        # Copy the iterable so later external mutations cannot change the index.
        entries = tuple(self.entries)
        object.__setattr__(self, "entries", entries)
        _validate_entries(entries)
        lookup: dict[int, PrefixAwareCommitIndexEntry] = {}
        for entry in entries:
            lookup[entry.commit_sequence] = entry
        object.__setattr__(self, "_by_sequence", MappingProxyType(lookup))

    def __len__(self) -> int:
        return len(self.entries)

    def __bool__(self) -> bool:
        return bool(self.entries)

    def __iter__(self) -> Iterator[PrefixAwareCommitIndexEntry]:
        return iter(self.entries)

    def get_entry(self, sequence: int) -> PrefixAwareCommitIndexEntry | None:
        return self._by_sequence.get(sequence)

    def prefix_status_at(self, sequence: int) -> PrefixStatus | None:
        entry = self._by_sequence.get(sequence)
        if entry is None:
            return None
        return entry.prefix_status

    def error_sources_at(self, sequence: int) -> tuple[PrefixErrorSource, ...]:
        entry = self._by_sequence.get(sequence)
        if entry is None:
            return ()
        return entry.prefix_error_sources

    def is_eligible(self, sequence: int) -> bool:
        entry = self._by_sequence.get(sequence)
        if entry is None:
            return False
        return entry.eligible_anchor_candidate

    @property
    def by_sequence(self) -> Mapping[int, PrefixAwareCommitIndexEntry]:
        return self._by_sequence

    @property
    def eligible_entries(self) -> tuple[PrefixAwareCommitIndexEntry, ...]:
        return tuple(e for e in self.entries if e.eligible_anchor_candidate)

    @property
    def validation_outcomes(self) -> tuple[CommitValidationOutcome, ...]:
        return tuple(e.commit_validation_outcome for e in self.entries)

    @property
    def prefix_facts(self) -> tuple[CommitPrefixFact, ...]:
        return tuple(e.commit_prefix_fact for e in self.entries)


def _validate_entries(entries: tuple[PrefixAwareCommitIndexEntry, ...]) -> None:
    """Reject any entry whose fields contradict its embedded Stage B/C facts."""
    previous_sequence: int | None = None
    for position, entry in enumerate(entries):
        if type(entry) is not PrefixAwareCommitIndexEntry:
            raise CommitIndexInvariantError(
                f"entry[{position}] is not a PrefixAwareCommitIndexEntry"
            )
        outcome = entry.commit_validation_outcome
        fact = entry.commit_prefix_fact
        if type(outcome) is not CommitValidationOutcome:
            raise CommitIndexInvariantError(
                f"entry[{position}] outcome is not a CommitValidationOutcome"
            )
        if type(fact) is not CommitPrefixFact:
            raise CommitIndexInvariantError(
                f"entry[{position}] fact is not a CommitPrefixFact"
            )
        if type(outcome.status) is not CommitValidationStatus:
            raise CommitIndexInvariantError(
                f"entry[{position}] has an invalid Stage B status object"
            )
        if type(fact.prefix_global_status) is not PrefixStatus:
            raise CommitIndexInvariantError(
                f"entry[{position}] has an invalid prefix status object"
            )
        sequence = entry.commit_sequence
        if type(sequence) is not int or sequence < 0:
            raise CommitIndexInvariantError(
                f"entry[{position}] commit_sequence must be a non-negative int"
            )
        if previous_sequence is not None and sequence <= previous_sequence:
            raise CommitIndexInvariantError(
                "index entries must be strictly ordered by commit_sequence; "
                f"got {sequence} after {previous_sequence}"
            )
        previous_sequence = sequence
        if outcome.source_sequence != sequence or fact.commit_sequence != sequence:
            raise CommitIndexInvariantError(
                f"entry[{position}] sequence mismatch between entry, outcome and fact"
            )
        if fact.commit_validation_outcome is not outcome:
            raise CommitIndexInvariantError(
                f"entry[{position}] prefix fact is not linked to its outcome"
            )
        if entry.prefix_status is not fact.prefix_global_status:
            raise CommitIndexInvariantError(
                f"entry[{position}] prefix_status contradicts the Stage C fact"
            )
        if type(entry.prefix_error_sources) is not tuple:
            raise CommitIndexInvariantError(
                f"entry[{position}] prefix_error_sources must be a tuple"
            )
        if entry.prefix_error_sources != fact.prefix_error_source:
            raise CommitIndexInvariantError(
                f"entry[{position}] prefix_error_sources contradict the Stage C fact"
            )
        _validate_fact_field_types(fact, f"entry[{position}].commit_prefix_fact")
        expected = _expected_eligibility(outcome, fact)
        if type(entry.eligible_anchor_candidate) is not bool:
            raise CommitIndexInvariantError(
                f"entry[{position}] eligible_anchor_candidate must be a bool"
            )
        if entry.eligible_anchor_candidate is not expected:
            raise CommitIndexInvariantError(
                f"entry[{position}] eligible_anchor_candidate contradicts Stage B/C facts"
            )


def build_prefix_aware_commit_index(
    outcomes: Iterable[CommitValidationOutcome],
    prefix_facts: Iterable[CommitPrefixFact],
) -> PrefixAwareValidatedCommitIndex:
    """Build a frozen index from aligned Stage B outcomes and Stage C facts.

    Both inputs must contain the same number of items, in COMMIT log order,
    with exact sequence equality and a one-to-one fact/outcome link.  Nothing
    is recomputed and neither input is mutated.
    """
    outcome_tuple = _materialize(outcomes, "outcomes")
    fact_tuple = _materialize(prefix_facts, "prefix_facts")
    _require(
        len(outcome_tuple) == len(fact_tuple),
        "outcomes and prefix_facts must have equal length",
    )

    entries: list[PrefixAwareCommitIndexEntry] = []
    previous_sequence: int | None = None
    for position, (outcome, fact) in enumerate(zip(outcome_tuple, fact_tuple)):
        if type(outcome) is not CommitValidationOutcome:
            raise CommitIndexInputError(
                f"outcomes[{position}] is not a CommitValidationOutcome"
            )
        if type(fact) is not CommitPrefixFact:
            raise CommitIndexInputError(
                f"prefix_facts[{position}] is not a CommitPrefixFact"
            )
        if type(outcome.status) is not CommitValidationStatus:
            raise CommitIndexInputError(
                f"outcomes[{position}] has an invalid Stage B status object"
            )
        if type(fact.prefix_global_status) is not PrefixStatus:
            raise CommitIndexInputError(
                f"prefix_facts[{position}] has an invalid prefix status object"
            )
        sequence = outcome.source_sequence
        if type(sequence) is not int or sequence < 0:
            raise CommitIndexInputError(
                f"outcomes[{position}] source_sequence must be a non-negative int"
            )
        if previous_sequence is not None and sequence <= previous_sequence:
            raise CommitIndexInputError(
                "outcomes must be strictly ordered by source_sequence; "
                f"got {sequence} after {previous_sequence}"
            )
        previous_sequence = sequence
        if fact.commit_sequence != sequence:
            raise CommitIndexInputError(
                f"prefix_facts[{position}] commit_sequence does not match the outcome"
            )
        if fact.commit_validation_outcome is not outcome:
            raise CommitIndexInputError(
                f"prefix_facts[{position}] is not linked to outcomes[{position}]"
            )
        _validate_fact_field_types(fact, f"prefix_facts[{position}]")
        entries.append(
            PrefixAwareCommitIndexEntry(
                commit_sequence=sequence,
                commit_validation_outcome=outcome,
                commit_prefix_fact=fact,
                prefix_status=fact.prefix_global_status,
                prefix_error_sources=fact.prefix_error_source,
                eligible_anchor_candidate=_expected_eligibility(outcome, fact),
            )
        )
    return PrefixAwareValidatedCommitIndex(entries)


__all__ = [
    "COMMIT_INDEX_INPUT_INVALID",
    "COMMIT_INDEX_INVARIANT_VIOLATION",
    "CommitIndexInputError",
    "CommitIndexInvariantError",
    "PrefixAwareCommitIndexEntry",
    "PrefixAwareValidatedCommitIndex",
    "build_prefix_aware_commit_index",
]
