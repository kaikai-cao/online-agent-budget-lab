"""COMMIT single-frame semantic and cryptographic validation (Stage B / B6-C).

This module turns one already-Stage-A-validated COMMIT frame into an immutable
three-state :class:`CommitValidationOutcome`.  It verifies the embedded
JointDecision v1 via the existing B6-B verifier, binds COMMIT top-level fields
to the verified JointDecision, and derives per-frame facts.  It deliberately
does NOT read any other frame, does NOT build a prefix index, and does NOT emit
``VALID_COMMIT_PRESENT`` or ``COMMIT_PRECHECK``.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

from online_budget.iam_ccj import CcjFrame
from online_budget.iam_commit_payload import (
    COMMIT_FRAME_TYPE,
    COMMIT_FRAME_VERSION,
    CommitPayloadDecodeError,
    CommitPayloadV1,
    decode_commit_payload,
)
from online_budget.iam_joint_decision import (
    DECISION_ACTIVATE,
    JointDecisionError,
    JointDecisionVerificationResult,
    verify_joint_decision_v1,
)
from online_budget.iam_witness_key_resolution import VerifiedTrustRootSnapshot

# --- Stage B outcome codes -----------------------------------------------------

UNSUPPORTED_COMMIT_FRAME = "UNSUPPORTED_COMMIT_FRAME"
TRUST_ROOT_SNAPSHOT_MISSING = "TRUST_ROOT_SNAPSHOT_MISSING"
JOINT_DECISION_SCHEMA_INVALID = "JOINT_DECISION_SCHEMA_INVALID"
JOINT_DECISION_SIGNATURE_INVALID = "JOINT_DECISION_SIGNATURE_INVALID"
ACTIVATION_CONFIRMATION_INVALID = "ACTIVATION_CONFIRMATION_INVALID"
DECISION_ACTOR_BINDING_MISMATCH = "DECISION_ACTOR_BINDING_MISMATCH"
DECIDER_BINDING_MISMATCH = "DECIDER_BINDING_MISMATCH"

# PAYLOAD_SEMANTIC is the shared primary class for single-frame semantic binds.
PAYLOAD_SEMANTIC = "PAYLOAD_SEMANTIC"


class CommitValidationStatus(Enum):
    VALID = "VALID"
    INVALID = "INVALID"
    UNKNOWN = "UNKNOWN"


@dataclass(frozen=True)
class CommitValidationFact:
    """Immutable, fully-derived single-frame COMMIT fact (Stage B output)."""

    record_digest: bytes
    activation_id: str
    activation_sequence: int
    config_version: int
    config_content_identity: tuple[bytes, bytes, bytes]
    commit_payload: CommitPayloadV1
    joint_decision_verification: JointDecisionVerificationResult
    joint_decision_digest: bytes
    frame: CcjFrame


@dataclass(frozen=True)
class CommitValidationOutcome:
    """Immutable three-state result for one COMMIT frame.

    ``VALID`` carries a fact and no code; ``INVALID`` carries a deterministic
    code, optional diagnostic and the source sequence with ``fact=None``;
    ``UNKNOWN`` is reserved for insufficient evidence and never masks a
    deterministic failure.
    """

    status: CommitValidationStatus
    source_sequence: int
    fact: CommitValidationFact | None
    code: str | None
    diagnostic_code: str | None


def _invalid(sequence: int, code: str, diagnostic: str | None = None) -> CommitValidationOutcome:
    return CommitValidationOutcome(
        status=CommitValidationStatus.INVALID,
        source_sequence=sequence,
        fact=None,
        code=code,
        diagnostic_code=diagnostic,
    )


def _unknown(sequence: int, code: str, diagnostic: str | None = None) -> CommitValidationOutcome:
    return CommitValidationOutcome(
        status=CommitValidationStatus.UNKNOWN,
        source_sequence=sequence,
        fact=None,
        code=code,
        diagnostic_code=diagnostic,
    )


def _semantic(sequence: int, diagnostic: str) -> CommitValidationOutcome:
    return _invalid(sequence, PAYLOAD_SEMANTIC, diagnostic)


def _resolve_jd_code(exc: JointDecisionError) -> tuple[str, str]:
    """Map a B6-B JointDecisionError to a Stage B code via the stage marker.

    The stage is read from the exception attribute, never from the message.
    """
    stage = getattr(exc, "verification_stage", None)
    if stage == "DECIDER":
        return JOINT_DECISION_SIGNATURE_INVALID, type(exc).__name__
    if stage == "ACTOR":
        return ACTIVATION_CONFIRMATION_INVALID, type(exc).__name__
    return JOINT_DECISION_SCHEMA_INVALID, type(exc).__name__


def validate_commit_frame(
    frame: CcjFrame,
    snapshot: VerifiedTrustRootSnapshot,
) -> CommitValidationOutcome:
    """Validate one COMMIT frame in isolation and return its outcome.

    The frame is assumed to have passed Stage A public-frame structure, digest
    chain and Writer signature verification; this function does not redo them.
    Only ``(version, frame_type) == (0x0002, 1)`` is dispatched to COMMIT v1.
    """
    sequence = frame.sequence

    # 5.2 input dispatch -- unknown mapping fails closed, no version guessing.
    if frame.version != COMMIT_FRAME_VERSION or frame.frame_type != COMMIT_FRAME_TYPE:
        return _invalid(
            sequence,
            UNSUPPORTED_COMMIT_FRAME,
            f"version={frame.version} type={frame.frame_type}",
        )

    # 4.x physical payload decode (structure / field encoding / canonical).
    try:
        payload = decode_commit_payload(frame.payload)
    except CommitPayloadDecodeError as exc:
        return _invalid(sequence, exc.code, exc.diagnostic_code)

    # UNKNOWN is reserved for insufficient evidence: a missing exact snapshot.
    if type(snapshot) is not VerifiedTrustRootSnapshot:
        return _unknown(sequence, TRUST_ROOT_SNAPSHOT_MISSING)

    # 5.3 JD double-signature verification via the existing B6-B verifier.
    try:
        verification = verify_joint_decision_v1(
            data=payload.joint_decision_bytes,
            snapshot=snapshot,
        )
    except JointDecisionError as exc:
        code, diagnostic = _resolve_jd_code(exc)
        return _invalid(sequence, code, diagnostic)

    decision = verification.joint_decision

    # 5.5 COMMIT <-> JD semantic binding, in a fixed deterministic order.
    if payload.decided_by != decision.decider_id:
        return _invalid(sequence, DECIDER_BINDING_MISMATCH)
    if payload.key_id != decision.actor_key_id:
        return _invalid(sequence, DECISION_ACTOR_BINDING_MISMATCH)
    if payload.activation_id != decision.activation_id:
        return _semantic(sequence, "ACTIVATION_ID_MISMATCH")
    if payload.activation_sequence != decision.activation_sequence:
        return _semantic(sequence, "ACTIVATION_SEQUENCE_MISMATCH")
    if payload.config_version != decision.config_version:
        return _semantic(sequence, "CONFIG_VERSION_MISMATCH")
    if payload.service_config_digest != decision.service_config_digest:
        return _semantic(sequence, "SERVICE_CONFIG_DIGEST_MISMATCH")
    if payload.executor_config_digest != decision.executor_config_digest:
        return _semantic(sequence, "EXECUTOR_CONFIG_DIGEST_MISMATCH")
    if payload.manifest_digest != decision.manifest_digest:
        return _semantic(sequence, "MANIFEST_DIGEST_MISMATCH")
    if decision.decision != DECISION_ACTIVATE:
        return _semantic(sequence, "DECISION_NOT_ACTIVATE")

    # 5.5 single-frame constraints; current-validity / revocation are Stage F.
    min_base = snapshot.trust_root["min_base"]
    if payload.config_version < min_base:
        return _semantic(sequence, "CONFIG_BELOW_MIN_BASE")
    if payload.not_before >= payload.expiry:
        return _semantic(sequence, "INVALID_VALIDITY_WINDOW")
    # durability_level value range was already enforced by the decoder.

    fact = CommitValidationFact(
        record_digest=frame.record_digest,
        activation_id=payload.activation_id,
        activation_sequence=payload.activation_sequence,
        config_version=payload.config_version,
        config_content_identity=(
            payload.service_config_digest,
            payload.executor_config_digest,
            payload.manifest_digest,
        ),
        commit_payload=payload,
        joint_decision_verification=verification,
        joint_decision_digest=verification.joint_decision_digest,
        frame=frame,
    )
    return CommitValidationOutcome(
        status=CommitValidationStatus.VALID,
        source_sequence=sequence,
        fact=fact,
        code=None,
        diagnostic_code=None,
    )


__all__ = [
    "UNSUPPORTED_COMMIT_FRAME",
    "TRUST_ROOT_SNAPSHOT_MISSING",
    "JOINT_DECISION_SCHEMA_INVALID",
    "JOINT_DECISION_SIGNATURE_INVALID",
    "ACTIVATION_CONFIRMATION_INVALID",
    "DECISION_ACTOR_BINDING_MISMATCH",
    "DECIDER_BINDING_MISMATCH",
    "PAYLOAD_SEMANTIC",
    "CommitValidationStatus",
    "CommitValidationFact",
    "CommitValidationOutcome",
    "validate_commit_frame",
]
