"""Stage E: prefix-aware COMMIT anchor selection (R5.1.8.5).

This module selects a single valid COMMIT anchor for one dependency record D
from an already-built :class:`PrefixAwareValidatedCommitIndex` (Stage D).  The
frozen call contract is::

    select_validated_commit_anchor(prefix_aware_index, dependency_sequence)

Scope limits
------------
* It consumes the Stage D index; it does NOT re-run Stage B validation, does
  NOT recompute Stage C prefixes, and does NOT rebuild or mutate the index.
* It does NOT read Receipt field 9 (``commit_record_digest``), field 10, any
  unverified activation triple or witness identity, and does NOT pick a COMMIT
  by matching unverified receipt fields.
* It does NOT emit ``COMMIT_ANCHOR_*`` final decisions, ``COMMIT_PRECHECK`` or
  ``VALID_COMMIT_PRESENT``; those remain Stage E caller / Stage F concerns.
* It does NOT read WITNESS_ACK / SERVING_ADMITTED frames or verify receipts.

Frozen selection priority (R3.2.4 §18.3.3)::

    1. index internal invariant -> invariant_violation (fail closed)
    2. dependency prefix deterministic INVALID -> prefix_status=PREFIX_INVALID
    3. dependency prefix UNKNOWN -> prefix_status=PREFIX_UNKNOWN
    4. no eligible prior anchor -> MISSING
    5. future COMMIT only -> FUTURE
    6. eligible candidates not uniquely resolvable -> AMBIGUOUS (defensive)
    7. otherwise -> unique SELECTED anchor

``prefix_status`` is read from the historical prefix fact of the last COMMIT
with ``sequence < dependency_sequence``; it is never derived from the
candidate set.  ``PREFIX_INVALID never falls back to an earlier VALID COMMIT``.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

from online_budget.iam_commit_index import (
    PrefixAwareCommitIndexEntry,
    PrefixAwareValidatedCommitIndex,
)
from online_budget.iam_commit_prefix import (
    CommitPrefixFact,
    PrefixErrorSource,
    PrefixStatus,
)
from online_budget.iam_commit_validation import (
    CommitValidationOutcome,
    CommitValidationStatus,
)

# --- Frozen classification codes ---------------------------------------------

ANCHOR_SELECTION_INPUT_INVALID = "ANCHOR_SELECTION_INPUT_INVALID"
INTERNAL_INDEX_INVARIANT_VIOLATION = "INTERNAL_INDEX_INVARIANT_VIOLATION"
COMMIT_PREFIX_INVALID = "COMMIT_PREFIX_INVALID"
UNKNOWN_CODE_CONFIG_LAYER = "CONFIG_LAYER_UNKNOWN"
COMMIT_ANCHOR_MISSING = "COMMIT_ANCHOR_MISSING"
COMMIT_ANCHOR_FUTURE = "COMMIT_ANCHOR_FUTURE"
COMMIT_ANCHOR_AMBIGUOUS = "COMMIT_ANCHOR_AMBIGUOUS"


class AnchorSelectionInputError(ValueError):
    """Raised when the selector input is not a valid index / sequence."""

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.code = ANCHOR_SELECTION_INPUT_INVALID


class AnchorSelectionStatus(Enum):
    """Selector-level status (four states per §18.3.3).

    The two prefix states (``PREFIX_INVALID`` / ``PREFIX_UNKNOWN``) are carried
    by :attr:`AnchorSelection.prefix_status`; together these express the six
    selector outcomes required by the protocol.
    """

    SELECTED = "SELECTED"
    MISSING = "MISSING"
    FUTURE = "FUTURE"
    AMBIGUOUS = "AMBIGUOUS"


_SELECTION_STATE_CODES: dict[str, str] = {
    "INVARIANT_VIOLATION": INTERNAL_INDEX_INVARIANT_VIOLATION,
    "PREFIX_INVALID": COMMIT_PREFIX_INVALID,
    "PREFIX_UNKNOWN": UNKNOWN_CODE_CONFIG_LAYER,
    "MISSING": COMMIT_ANCHOR_MISSING,
    "FUTURE": COMMIT_ANCHOR_FUTURE,
    "AMBIGUOUS": COMMIT_ANCHOR_AMBIGUOUS,
    "SELECTED": "",
}


@dataclass(frozen=True)
class AnchorSelection:
    """Immutable selector result carrying full audit information.

    ``prefix_status`` is the historical prefix state at D (never derived from
    candidates).  ``status`` is the four-state selector result.  The derived
    read-only :attr:`selection_state` expresses all six protocol outcomes plus
    the invariant-violation fail-closed case.
    """

    invariant_violation: bool
    prefix_status: PrefixStatus
    prefix_error_sources: tuple[PrefixErrorSource, ...]
    unknown: bool
    unknown_code: str | None
    status: AnchorSelectionStatus
    anchor: PrefixAwareCommitIndexEntry | None
    dependency_sequence: int
    candidate_sequences: tuple[int, ...]
    candidate_count: int

    def __post_init__(self) -> None:
        if type(self.invariant_violation) is not bool:
            raise AnchorSelectionInputError("invariant_violation must be a bool")
        if type(self.prefix_status) is not PrefixStatus:
            raise AnchorSelectionInputError("prefix_status must be a PrefixStatus member")
        if type(self.prefix_error_sources) is not tuple:
            raise AnchorSelectionInputError("prefix_error_sources must be a tuple")
        for source in self.prefix_error_sources:
            if type(source) is not PrefixErrorSource:
                raise AnchorSelectionInputError(
                    "prefix_error_sources must contain only PrefixErrorSource values"
                )
        if type(self.unknown) is not bool:
            raise AnchorSelectionInputError("unknown must be a bool")
        expected_unknown = self.prefix_status is PrefixStatus.PREFIX_UNKNOWN
        if self.unknown is not expected_unknown:
            raise AnchorSelectionInputError("unknown must match prefix_status=PREFIX_UNKNOWN")
        if self.unknown:
            if self.unknown_code != UNKNOWN_CODE_CONFIG_LAYER:
                raise AnchorSelectionInputError(
                    "unknown_code must be CONFIG_LAYER_UNKNOWN when unknown is true"
                )
        elif self.unknown_code is not None:
            raise AnchorSelectionInputError("unknown_code must be None when unknown is false")
        if type(self.status) is not AnchorSelectionStatus:
            raise AnchorSelectionInputError("status must be an AnchorSelectionStatus member")
        if type(self.dependency_sequence) is not int or self.dependency_sequence < 0:
            raise AnchorSelectionInputError("dependency_sequence must be a non-negative int")
        if type(self.candidate_sequences) is not tuple:
            raise AnchorSelectionInputError("candidate_sequences must be a tuple")
        previous: int | None = None
        for sequence in self.candidate_sequences:
            if type(sequence) is not int or sequence < 0:
                raise AnchorSelectionInputError(
                    "candidate_sequences must contain non-negative ints"
                )
            if previous is not None and sequence <= previous:
                raise AnchorSelectionInputError(
                    "candidate_sequences must be strictly increasing"
                )
            if sequence >= self.dependency_sequence:
                raise AnchorSelectionInputError(
                    "candidate_sequences must lie before dependency_sequence"
                )
            previous = sequence
        if type(self.candidate_count) is not int or self.candidate_count != len(
            self.candidate_sequences
        ):
            raise AnchorSelectionInputError(
                "candidate_count must equal len(candidate_sequences)"
            )
        if self.status is AnchorSelectionStatus.SELECTED:
            if type(self.anchor) is not PrefixAwareCommitIndexEntry:
                raise AnchorSelectionInputError(
                    "SELECTED requires a PrefixAwareCommitIndexEntry anchor"
                )
            if self.anchor.commit_sequence not in self.candidate_sequences:
                raise AnchorSelectionInputError(
                    "SELECTED anchor must be one of the candidate positions"
                )
        elif self.anchor is not None:
            raise AnchorSelectionInputError("anchor must be None unless status is SELECTED")
        if self.status is AnchorSelectionStatus.AMBIGUOUS and self.candidate_count < 2:
            raise AnchorSelectionInputError("AMBIGUOUS requires at least two candidates")

    @property
    def selection_state(self) -> str:
        """One of the six protocol outcomes, plus ``INVARIANT_VIOLATION``."""
        if self.invariant_violation:
            return "INVARIANT_VIOLATION"
        if self.prefix_status is PrefixStatus.PREFIX_INVALID:
            return "PREFIX_INVALID"
        if self.prefix_status is PrefixStatus.PREFIX_UNKNOWN:
            return "PREFIX_UNKNOWN"
        return self.status.value

    @property
    def failure_code(self) -> str:
        """Frozen fail-closed code for this state (empty for SELECTED)."""
        return _SELECTION_STATE_CODES[self.selection_state]


def _index_invariant_violated(index: PrefixAwareValidatedCommitIndex) -> bool:
    """Defensive re-check of the index facts the selector relies on.

    Stage D already validates at construction time; this re-read from
    ``index.entries`` (not the cached lookup) detects an index whose internal
    facts were damaged after construction and must fail closed per §18.3.3.
    """
    try:
        entries = index.entries
        if type(entries) is not tuple:
            return True
        previous_sequence: int | None = None
        for entry in entries:
            if type(entry) is not PrefixAwareCommitIndexEntry:
                return True
            outcome = entry.commit_validation_outcome
            fact = entry.commit_prefix_fact
            if type(outcome) is not CommitValidationOutcome:
                return True
            if type(fact) is not CommitPrefixFact:
                return True
            sequence = entry.commit_sequence
            if type(sequence) is not int or sequence < 0:
                return True
            if previous_sequence is not None and sequence <= previous_sequence:
                return True
            previous_sequence = sequence
            if outcome.source_sequence != sequence or fact.commit_sequence != sequence:
                return True
            if fact.commit_validation_outcome is not outcome:
                return True
            if type(entry.prefix_status) is not PrefixStatus:
                return True
            if entry.prefix_status is not fact.prefix_global_status:
                return True
            if type(entry.prefix_error_sources) is not tuple:
                return True
            if entry.prefix_error_sources != fact.prefix_error_source:
                return True
            if type(entry.eligible_anchor_candidate) is not bool:
                return True
            if entry.eligible_anchor_candidate:
                if outcome.status is not CommitValidationStatus.VALID:
                    return True
                if outcome.fact is None:
                    return True
                if entry.prefix_status is not PrefixStatus.PREFIX_VALID:
                    return True
                if fact.applicable_conflicts:
                    return True
        return False
    except Exception:
        return True


def _selection(
    *,
    invariant_violation: bool,
    prefix_status: PrefixStatus,
    prefix_error_sources: tuple[PrefixErrorSource, ...],
    status: AnchorSelectionStatus,
    dependency_sequence: int,
    candidate_sequences: tuple[int, ...] = (),
    anchor: PrefixAwareCommitIndexEntry | None = None,
) -> AnchorSelection:
    unknown = prefix_status is PrefixStatus.PREFIX_UNKNOWN
    return AnchorSelection(
        invariant_violation=invariant_violation,
        prefix_status=prefix_status,
        prefix_error_sources=prefix_error_sources,
        unknown=unknown,
        unknown_code=UNKNOWN_CODE_CONFIG_LAYER if unknown else None,
        status=status,
        anchor=anchor,
        dependency_sequence=dependency_sequence,
        candidate_sequences=candidate_sequences,
        candidate_count=len(candidate_sequences),
    )


def select_validated_commit_anchor(
    prefix_aware_index: PrefixAwareValidatedCommitIndex,
    dependency_sequence: int,
) -> AnchorSelection:
    """Select one prior COMMIT anchor for ``dependency_sequence``.

    The selector never reads Receipt fields or witness identity, never
    re-validates a frame, never recomputes a prefix, and never mutates the
    supplied index.  It applies the frozen seven-step priority in §18.3.3.
    """
    if type(prefix_aware_index) is not PrefixAwareValidatedCommitIndex:
        raise AnchorSelectionInputError(
            "prefix_aware_index must be a PrefixAwareValidatedCommitIndex"
        )
    if type(dependency_sequence) is not int or dependency_sequence < 0:
        raise AnchorSelectionInputError(
            "dependency_sequence must be a non-negative int"
        )

    # 1. Index internal invariant (highest priority, fail closed).
    if _index_invariant_violated(prefix_aware_index):
        return _selection(
            invariant_violation=True,
            prefix_status=PrefixStatus.PREFIX_VALID,
            prefix_error_sources=(),
            status=AnchorSelectionStatus.MISSING,
            dependency_sequence=dependency_sequence,
        )

    entries = prefix_aware_index.entries
    window = [e for e in entries if e.commit_sequence < dependency_sequence]
    future = [e for e in entries if e.commit_sequence >= dependency_sequence]

    # prefix_status comes from the historical prefix fact at D, never from the
    # candidate set.  Stage C prefixes are monotonic, so the last window entry
    # already carries the accumulated prefix classification and error sources.
    if window:
        last = window[-1]
        prefix_status = last.prefix_status
        prefix_error_sources = last.prefix_error_sources
    else:
        prefix_status = PrefixStatus.PREFIX_VALID
        prefix_error_sources = ()

    # 2. Deterministic INVALID prefix: never fall back to an earlier VALID.
    if prefix_status is PrefixStatus.PREFIX_INVALID:
        return _selection(
            invariant_violation=False,
            prefix_status=prefix_status,
            prefix_error_sources=prefix_error_sources,
            status=AnchorSelectionStatus.MISSING,
            dependency_sequence=dependency_sequence,
        )

    # 3. UNKNOWN prefix: independent fail closed, never masquerade as INVALID.
    if prefix_status is PrefixStatus.PREFIX_UNKNOWN:
        return _selection(
            invariant_violation=False,
            prefix_status=prefix_status,
            prefix_error_sources=prefix_error_sources,
            status=AnchorSelectionStatus.MISSING,
            dependency_sequence=dependency_sequence,
        )

    # 4/5. Eligible prior candidates; future COMMIT is the FUTURE signal.
    eligible = [e for e in window if e.eligible_anchor_candidate]
    if not eligible:
        status = AnchorSelectionStatus.FUTURE if future else AnchorSelectionStatus.MISSING
        return _selection(
            invariant_violation=False,
            prefix_status=prefix_status,
            prefix_error_sources=prefix_error_sources,
            status=status,
            dependency_sequence=dependency_sequence,
        )

    # 6/7. Uniquely resolve by the frozen activation rule: a larger
    # activation_sequence denotes a newer activation.  A defensive tie at the
    # maximum is AMBIGUOUS; it is not resolvable by first-/last-match.
    max_activation = max(
        e.commit_validation_outcome.fact.activation_sequence for e in eligible
    )
    latest = [
        e
        for e in eligible
        if e.commit_validation_outcome.fact.activation_sequence == max_activation
    ]
    candidate_sequences = tuple(e.commit_sequence for e in eligible)
    if len(latest) != 1:
        return _selection(
            invariant_violation=False,
            prefix_status=prefix_status,
            prefix_error_sources=prefix_error_sources,
            status=AnchorSelectionStatus.AMBIGUOUS,
            dependency_sequence=dependency_sequence,
            candidate_sequences=candidate_sequences,
        )
    return _selection(
        invariant_violation=False,
        prefix_status=prefix_status,
        prefix_error_sources=prefix_error_sources,
        status=AnchorSelectionStatus.SELECTED,
        dependency_sequence=dependency_sequence,
        candidate_sequences=candidate_sequences,
        anchor=latest[0],
    )


__all__ = [
    "ANCHOR_SELECTION_INPUT_INVALID",
    "INTERNAL_INDEX_INVARIANT_VIOLATION",
    "COMMIT_PREFIX_INVALID",
    "UNKNOWN_CODE_CONFIG_LAYER",
    "COMMIT_ANCHOR_MISSING",
    "COMMIT_ANCHOR_FUTURE",
    "COMMIT_ANCHOR_AMBIGUOUS",
    "AnchorSelectionInputError",
    "AnchorSelectionStatus",
    "AnchorSelection",
    "select_validated_commit_anchor",
]
