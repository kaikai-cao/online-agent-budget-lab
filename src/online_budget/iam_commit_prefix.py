"""Stage C: COMMIT historical prefix validity propagation (B6-C / R5.1.8.5).

This module consumes the immutable three-state results produced by Stage B
(:func:`online_budget.iam_commit_validation.validate_commit_frame`) and emits
one :class:`CommitPrefixFact` per COMMIT position, in log order.

Scope limits
------------
* It does not re-run Stage B, re-verify signatures, or mutate the supplied
  ``CommitValidationOutcome`` objects.
* It does not read WITNESS_ACK / SERVING_ADMITTED frames, build a
  Prefix-Aware Index, select an anchor, or emit ``COMMIT_PRECHECK`` /
  ``VALID_COMMIT_PRESENT``.
* It does not adjudicate current revocation or current configuration validity;
  those remain Stage F concerns.

Prefix status is monotonic and never improves:
``PREFIX_VALID -> PREFIX_UNKNOWN -> PREFIX_INVALID``.  Later VALID COMMITs do
not clear a prior error, and a later UNKNOWN does not downgrade an existing
PREFIX_INVALID.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from enum import Enum
from typing import Any

from online_budget.iam_commit_validation import (
    CommitValidationOutcome,
    CommitValidationStatus,
)

PREFIX_VALID = "PREFIX_VALID"
PREFIX_INVALID = "PREFIX_INVALID"
PREFIX_UNKNOWN = "PREFIX_UNKNOWN"

ERROR_CLASS_STAGE_B_INVALID = "STAGE_B_INVALID"
ERROR_CLASS_STAGE_B_UNKNOWN = "STAGE_B_UNKNOWN"
ERROR_CLASS_STAGE_C_GLOBAL = "STAGE_C_GLOBAL_INVARIANT"

CONFLICT_ACTIVATION_SEQUENCE = "ACTIVATION_SEQ_NOT_MONOTONIC"
CONFLICT_VERSION_REGRESSION = "VERSION_REGRESSION"
CONFLICT_FORK_SAME_VERSION = "FORK_SAME_VERSION"
CONFLICT_ACTIVATION_ID = "ACTIVATION_ID_CONFLICT"


class PrefixStatus(str, Enum):
    """Frozen Stage C prefix classification."""

    PREFIX_VALID = PREFIX_VALID
    PREFIX_INVALID = PREFIX_INVALID
    PREFIX_UNKNOWN = PREFIX_UNKNOWN


class InvariantState(str, Enum):
    """Per-field state for one COMMIT position."""

    OK = "OK"
    VIOLATION = "VIOLATION"
    NOT_APPLICABLE = "NOT_APPLICABLE"


class CommitPrefixInputError(ValueError):
    """Raised when Stage C input is not a valid Stage B outcome sequence."""


@dataclass(frozen=True)
class PrefixErrorSource:
    """One preserved error source: sequence, original code, class, detail."""

    commit_sequence: int
    error_code: str
    error_class: str
    diagnostic_code: str | None = None


@dataclass(frozen=True)
class CommitPrefixFact:
    """Immutable Stage C fact for one COMMIT position."""

    commit_sequence: int
    commit_validation_outcome: CommitValidationOutcome
    prefix_global_status: PrefixStatus
    prefix_error_source: tuple[PrefixErrorSource, ...]
    activation_sequence_state: InvariantState
    config_version_state: InvariantState
    activation_id_state: InvariantState
    applicable_conflicts: tuple[str, ...]

    @property
    def prefix_status(self) -> PrefixStatus:
        """Stage E/D-facing alias; never recomputed from candidate anchors."""
        return self.prefix_global_status

    @property
    def prefix_error_sources(self) -> tuple[PrefixErrorSource, ...]:
        """Alias matching the R5.1.8.5 selector contract."""
        return self.prefix_error_source


_SEVERITY: dict[PrefixStatus, int] = {
    PrefixStatus.PREFIX_VALID: 0,
    PrefixStatus.PREFIX_UNKNOWN: 1,
    PrefixStatus.PREFIX_INVALID: 2,
}


def _worse_status(current: PrefixStatus, incoming: PrefixStatus) -> PrefixStatus:
    if _SEVERITY[incoming] > _SEVERITY[current]:
        return incoming
    return current


def _outcome_status(status: CommitValidationStatus) -> PrefixStatus:
    if status is CommitValidationStatus.VALID:
        return PrefixStatus.PREFIX_VALID
    if status is CommitValidationStatus.INVALID:
        return PrefixStatus.PREFIX_INVALID
    if status is CommitValidationStatus.UNKNOWN:
        return PrefixStatus.PREFIX_UNKNOWN
    raise CommitPrefixInputError(f"unsupported Stage B status: {status!r}")


def _validate_outcome(outcome: object, previous_sequence: int | None) -> int:
    if type(outcome) is not CommitValidationOutcome:
        raise CommitPrefixInputError(
            "Stage C accepts only CommitValidationOutcome values; "
            f"got {type(outcome).__name__}"
        )
    sequence = outcome.source_sequence
    if type(sequence) is not int or sequence < 0:
        raise CommitPrefixInputError(
            f"source_sequence must be a non-negative int; got {sequence!r}"
        )
    if previous_sequence is not None and sequence <= previous_sequence:
        raise CommitPrefixInputError(
            "Stage C outcomes must be strictly ordered by source_sequence; "
            f"got {sequence} after {previous_sequence}"
        )
    status = outcome.status
    if type(status) is not CommitValidationStatus:
        raise CommitPrefixInputError(f"invalid Stage B status object: {status!r}")
    if status is CommitValidationStatus.VALID:
        if outcome.fact is None:
            raise CommitPrefixInputError("VALID outcome must carry a CommitValidationFact")
        if outcome.code is not None or outcome.diagnostic_code is not None:
            raise CommitPrefixInputError("VALID outcome must not carry an error code")
    else:
        if outcome.fact is not None:
            raise CommitPrefixInputError(
                f"{status.value} outcome must not carry a CommitValidationFact"
            )
        if type(outcome.code) is not str or not outcome.code:
            raise CommitPrefixInputError(
                f"{status.value} outcome must carry a non-empty code"
            )
    return sequence


def validate_commit_prefixes(
    outcomes: Iterable[CommitValidationOutcome],
    trust_root: Mapping[str, Any] | None = None,
) -> tuple[CommitPrefixFact, ...]:
    """Propagate COMMIT prefix status over an ordered Stage B outcome stream.

    ``trust_root`` is accepted to match the frozen Stage C call shape, but this
    function never re-adjudicates trust-root state; the caller supplies only
    already verified Stage B outcomes.
    """
    if trust_root is not None and not isinstance(trust_root, Mapping):
        raise CommitPrefixInputError("trust_root must be a mapping or None")
    if outcomes is None:
        raise CommitPrefixInputError("outcomes must be an iterable, not None")
    try:
        iterator = iter(outcomes)
    except TypeError as exc:
        raise CommitPrefixInputError("outcomes must be iterable") from exc

    facts: list[CommitPrefixFact] = []
    sources: tuple[PrefixErrorSource, ...] = ()
    running_status = PrefixStatus.PREFIX_VALID
    previous_sequence: int | None = None
    max_activation_sequence: int | None = None
    max_config_version: int | None = None
    content_by_version: dict[int, tuple[bytes, bytes, bytes]] = {}
    activation_id_first_seen: dict[str, tuple[int, bytes]] = {}

    for outcome in iterator:
        sequence = _validate_outcome(outcome, previous_sequence)
        previous_sequence = sequence
        status = outcome.status
        local_status = _outcome_status(status)
        local_sources: list[PrefixErrorSource] = []
        activation_state = InvariantState.NOT_APPLICABLE
        config_state = InvariantState.NOT_APPLICABLE
        activation_id_state = InvariantState.NOT_APPLICABLE
        conflicts: list[str] = []

        if status is CommitValidationStatus.INVALID:
            local_sources.append(
                PrefixErrorSource(
                    commit_sequence=sequence,
                    error_code=outcome.code or "",
                    error_class=ERROR_CLASS_STAGE_B_INVALID,
                    diagnostic_code=outcome.diagnostic_code,
                )
            )
        elif status is CommitValidationStatus.UNKNOWN:
            local_sources.append(
                PrefixErrorSource(
                    commit_sequence=sequence,
                    error_code=outcome.code or "",
                    error_class=ERROR_CLASS_STAGE_B_UNKNOWN,
                    diagnostic_code=outcome.diagnostic_code,
                )
            )

        if status is CommitValidationStatus.VALID:
            fact = outcome.fact
            assert fact is not None  # guaranteed by _validate_outcome

            activation_sequence = fact.activation_sequence
            if (
                max_activation_sequence is not None
                and activation_sequence <= max_activation_sequence
            ):
                conflicts.append(CONFLICT_ACTIVATION_SEQUENCE)
                activation_state = InvariantState.VIOLATION
                local_status = PrefixStatus.PREFIX_INVALID
                local_sources.append(
                    PrefixErrorSource(
                        commit_sequence=sequence,
                        error_code=CONFLICT_ACTIVATION_SEQUENCE,
                        error_class=ERROR_CLASS_STAGE_C_GLOBAL,
                    )
                )
            else:
                activation_state = InvariantState.OK
                max_activation_sequence = activation_sequence

            config_version = fact.config_version
            if max_config_version is not None and config_version < max_config_version:
                conflicts.append(CONFLICT_VERSION_REGRESSION)
                config_state = InvariantState.VIOLATION
                local_status = PrefixStatus.PREFIX_INVALID
                local_sources.append(
                    PrefixErrorSource(
                        commit_sequence=sequence,
                        error_code=CONFLICT_VERSION_REGRESSION,
                        error_class=ERROR_CLASS_STAGE_C_GLOBAL,
                    )
                )
            else:
                config_state = InvariantState.OK
                max_config_version = config_version

            content_identity = fact.config_content_identity
            prior_content = content_by_version.get(config_version)
            if prior_content is not None and prior_content != content_identity:
                conflicts.append(CONFLICT_FORK_SAME_VERSION)
                config_state = InvariantState.VIOLATION
                local_status = PrefixStatus.PREFIX_INVALID
                local_sources.append(
                    PrefixErrorSource(
                        commit_sequence=sequence,
                        error_code=CONFLICT_FORK_SAME_VERSION,
                        error_class=ERROR_CLASS_STAGE_C_GLOBAL,
                    )
                )
            elif prior_content is None:
                content_by_version[config_version] = content_identity

            activation_id = fact.activation_id
            record_digest = fact.record_digest
            if activation_id in activation_id_first_seen:
                # R3.2.4 §18.2.4 item 5: reuse of an activation_id is itself a
                # Stage C global conflict, regardless of record_digest equality.
                # The first-seen sequence and digest are deliberately retained.
                conflicts.append(CONFLICT_ACTIVATION_ID)
                activation_id_state = InvariantState.VIOLATION
                local_status = PrefixStatus.PREFIX_INVALID
                local_sources.append(
                    PrefixErrorSource(
                        commit_sequence=sequence,
                        error_code=CONFLICT_ACTIVATION_ID,
                        error_class=ERROR_CLASS_STAGE_C_GLOBAL,
                    )
                )
            else:
                activation_id_state = InvariantState.OK
                activation_id_first_seen[activation_id] = (sequence, record_digest)

        running_status = _worse_status(running_status, local_status)
        sources = sources + tuple(local_sources)
        facts.append(
            CommitPrefixFact(
                commit_sequence=sequence,
                commit_validation_outcome=outcome,
                prefix_global_status=running_status,
                prefix_error_source=sources,
                activation_sequence_state=activation_state,
                config_version_state=config_state,
                activation_id_state=activation_id_state,
                applicable_conflicts=tuple(conflicts),
            )
        )

    return tuple(facts)


__all__ = [
    "PREFIX_VALID",
    "PREFIX_INVALID",
    "PREFIX_UNKNOWN",
    "ERROR_CLASS_STAGE_B_INVALID",
    "ERROR_CLASS_STAGE_B_UNKNOWN",
    "ERROR_CLASS_STAGE_C_GLOBAL",
    "CONFLICT_ACTIVATION_SEQUENCE",
    "CONFLICT_VERSION_REGRESSION",
    "CONFLICT_FORK_SAME_VERSION",
    "CONFLICT_ACTIVATION_ID",
    "PrefixStatus",
    "InvariantState",
    "CommitPrefixInputError",
    "PrefixErrorSource",
    "CommitPrefixFact",
    "validate_commit_prefixes",
]
