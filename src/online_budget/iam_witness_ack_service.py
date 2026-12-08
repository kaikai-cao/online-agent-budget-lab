"""Thin CCJ-to-stateful-acceptance orchestration (I1.1-D-IMPL-001).

This module is deliberately a thin vertical slice:

    raw CCJ bytes
      -> iam_pipeline.verify_witness_ack_candidate()   (stateless, frozen)
      -> WitnessAckAcceptanceStore.accept()            (stateful, frozen)
      -> WitnessAckProcessingResult

It never decodes Envelope bytes, verifies signatures, selects anchors,
compares mirrors, computes ``ack_record_digest``, or touches SQLite directly.
Both stage results are returned unchanged so no validation evidence is lost.
``ACCEPTED`` here means stateful acceptance only -- never a final business or
authorization decision.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from online_budget.iam_pipeline import (
    WitnessAckValidationResult,
    verify_witness_ack_candidate,
)
from online_budget.iam_witness_ack_acceptance import (
    WitnessAckAcceptanceResult,
    WitnessAckAcceptanceStore,
)


@dataclass(frozen=True)
class WitnessAckProcessingResult:
    """Both stage results, preserved verbatim."""

    validation_result: WitnessAckValidationResult
    acceptance_result: WitnessAckAcceptanceResult


def verify_and_accept_witness_ack(
    ccj_bytes: bytes,
    *,
    target_ack_sequence: int,
    anchor: Any,
    trust_root: Any,
    current_time: int,
    current_epoch: int,
    acceptance_store: WitnessAckAcceptanceStore,
) -> WitnessAckProcessingResult:
    """Run stateless validation and feed the result into stateful acceptance.

    The caller supplies raw CCJ bytes only.  Receipt bytes, candidates,
    digests, counters and anchors are never injected: the stateless verifier
    extracts them from the target WITNESS_ACK frame.  Non-VALID validation
    results are still passed to the store, whose validation gate refuses them
    without writing anything.
    """

    if type(ccj_bytes) is not bytes:
        raise TypeError(
            f"ccj_bytes must be exact bytes; got {type(ccj_bytes).__name__}"
        )
    if type(acceptance_store) is not WitnessAckAcceptanceStore:
        raise TypeError(
            "acceptance_store must be a WitnessAckAcceptanceStore; "
            f"got {type(acceptance_store).__name__}"
        )

    validation_result = verify_witness_ack_candidate(
        ccj_bytes,
        target_ack_sequence=target_ack_sequence,
        anchor=anchor,
        trust_root=trust_root,
        current_time=current_time,
        current_epoch=current_epoch,
    )
    acceptance_result = acceptance_store.accept(validation_result)
    return WitnessAckProcessingResult(
        validation_result=validation_result,
        acceptance_result=acceptance_result,
    )


__all__ = [
    "WitnessAckProcessingResult",
    "verify_and_accept_witness_ack",
]
