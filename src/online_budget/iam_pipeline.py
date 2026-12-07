"""IAM Verification Pipeline - fail-closed orchestration (I0.2).

Scope
-----
This module ORCHESTRATES already reviewed components.  It does NOT implement
any new protocol semantics and does NOT modify any frozen module:

* CCJ physical framing ............ ``iam_ccj.parse_ccj_bytes``
* Writer outer signature ......... ``iam_ccj_writer_signature.verify_ccj_writer_signatures``
* Trust Root snapshot ............ ``iam_witness_key_resolution.create_verified_trust_root_snapshot``
* COMMIT single-frame validation . ``iam_commit_validation.validate_commit_frame``
* COMMIT prefix status ........... ``iam_commit_prefix.validate_commit_prefixes``
* Prefix-aware COMMIT index ...... ``iam_commit_index.build_prefix_aware_commit_index``
* COMMIT anchor selection ........ ``iam_commit_anchor.select_validated_commit_anchor``
* Receipt decode ................. ``iam_witness_receipt.decode_receipt_v2``
* Receipt Trust-Root verification  ``iam_witness_key_resolution.verify_receipt_v2_with_trust_root``
* Receipt semantic binding ....... ``iam_witness_receipt_semantics.validate_witness_receipt_semantic_binding``

Hard boundaries (I0.2)
----------------------
1. The WITNESS_ACK outer payload has NO frozen physical encoding.  This module
   NEVER treats an arbitrary CCJ frame payload as a Receipt and NEVER builds
   outer mirror fields.  The WITNESS_ACK extraction stage is therefore always
   ``BLOCKED_PENDING_PROTOCOL_AUTHORIZATION``.  Consequently a v1 pipeline run
   can never end in ``VALID``; that is intentional, not a defect.
2. Receipt bytes may only be supplied explicitly by the caller via
   ``receipt_bytes``; they are never read from ``CcjFrame.payload``.  Passing
   the B3/B5/B6-A stages proves only what those stages prove.  It does NOT
   prove that the bytes came from the WITNESS_ACK frame under review.
3. Trust Root inputs, ``current_time`` and ``current_epoch`` are passed
   unchanged to both the snapshot creation and the Writer verification.
   Each verification is independent; neither reuses the other's result.
4. Stage E ``SELECTED`` is retained only as an anchor CANDIDATE.  It is never
   by itself an authorization decision.  ``FUTURE``, ``AMBIGUOUS`` and index
   invariant violation map to BLOCKED; ``MISSING`` maps to UNKNOWN while the
   original selector status is preserved.
5. Exceptions are recorded with their original class/code.  They are never
   collapsed to ``False`` and never fall through to a default ``VALID``.
   Receipt verification preserves the frozen resolver/verifier exception
   semantics: missing evidence -> UNKNOWN; concrete mismatch, structural key
   binding error, malformed verifier key, field violation or signature failure
   -> INVALID.  "Cannot prove" is never reported as "proven invalid".

Aggregation priority (deterministic)
------------------------------------
    INVALID  >  BLOCKED  >  UNKNOWN  >  VALID

A concrete deterministic failure is reported before a protocol-block; a
protocol-block is reported before insufficient evidence.  ``VALID`` is only
reachable when every executed stage is VALID and no stage is blocked.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any, Mapping

from online_budget import (
    iam_ccj,
    iam_ccj_writer_signature,
    iam_commit_anchor,
    iam_commit_index,
    iam_commit_prefix,
    iam_commit_validation,
    iam_witness_key_resolution,
    iam_witness_receipt,
    iam_witness_receipt_semantics,
    iam_witness_receipt_verifier,
)

__all__ = [
    "PipelineStatus",
    "StageOutcome",
    "PipelineResult",
    "STAGE_CCJ_PARSE",
    "STAGE_TRUST_ROOT_SNAPSHOT",
    "STAGE_WRITER_SIGNATURES",
    "STAGE_COMMIT_VALIDATION",
    "STAGE_COMMIT_PREFIX",
    "STAGE_COMMIT_INDEX",
    "STAGE_ANCHOR_SELECTION",
    "STAGE_RECEIPT_DECODE",
    "STAGE_RECEIPT_VERIFICATION",
    "STAGE_RECEIPT_BINDING",
    "STAGE_WITNESS_ACK_EXTRACTION",
    "BLOCK_REASON_WITNESS_ACK_ENCODING_UNFROZEN",
    "verify_iam_pipeline",
]

# --- frozen result model -------------------------------------------------------


class PipelineStatus(str, Enum):
    """Overall and per-stage fail-closed status.

    ``BLOCKED_PENDING_PROTOCOL_AUTHORIZATION`` means all available evidence may
    be consistent but a required protocol decision is not frozen/authorized.
    """

    VALID = "VALID"
    INVALID = "INVALID"
    UNKNOWN = "UNKNOWN"
    BLOCKED_PENDING_PROTOCOL_AUTHORIZATION = "BLOCKED_PENDING_PROTOCOL_AUTHORIZATION"


BLOCKED = PipelineStatus.BLOCKED_PENDING_PROTOCOL_AUTHORIZATION

STAGE_CCJ_PARSE = "CCJ_PARSE"
STAGE_TRUST_ROOT_SNAPSHOT = "TRUST_ROOT_SNAPSHOT"
STAGE_WRITER_SIGNATURES = "WRITER_SIGNATURES"
STAGE_COMMIT_VALIDATION = "COMMIT_VALIDATION"
STAGE_COMMIT_PREFIX = "COMMIT_PREFIX"
STAGE_COMMIT_INDEX = "COMMIT_INDEX"
STAGE_ANCHOR_SELECTION = "ANCHOR_SELECTION"
STAGE_RECEIPT_DECODE = "RECEIPT_DECODE"
STAGE_RECEIPT_VERIFICATION = "RECEIPT_VERIFICATION"
STAGE_RECEIPT_BINDING = "RECEIPT_BINDING"
STAGE_WITNESS_ACK_EXTRACTION = "WITNESS_ACK_EXTRACTION"

BLOCK_REASON_WITNESS_ACK_ENCODING_UNFROZEN = (
    "WITNESS_ACK outer physical encoding and Receipt extraction are not frozen; "
    "outer mirror fields cannot be reconstructed or verified"
)

_ALL_STAGES: tuple[str, ...] = (
    STAGE_CCJ_PARSE,
    STAGE_TRUST_ROOT_SNAPSHOT,
    STAGE_WRITER_SIGNATURES,
    STAGE_COMMIT_VALIDATION,
    STAGE_COMMIT_PREFIX,
    STAGE_COMMIT_INDEX,
    STAGE_ANCHOR_SELECTION,
    STAGE_RECEIPT_DECODE,
    STAGE_RECEIPT_VERIFICATION,
    STAGE_RECEIPT_BINDING,
    STAGE_WITNESS_ACK_EXTRACTION,
)


@dataclass(frozen=True)
class StageOutcome:
    """One executed (or deliberately not executed) pipeline stage.

    ``status is None`` means the stage was NOT_RUN because a prerequisite
    stage failed or the optional receipt input was absent.  ``raw_status``
    preserves the originating component's status verbatim (e.g. ``SELECTED``,
    ``FUTURE``, ``PREFIX_UNKNOWN``), and ``code`` / ``diagnostic_code`` retain
    the originating error code or exception class name.
    """

    stage: str
    status: PipelineStatus | None
    raw_status: str | None = None
    code: str | None = None
    diagnostic_code: str | None = None
    detail: str | None = None


@dataclass(frozen=True)
class PipelineResult:
    """Immutable orchestration result with full stage evidence.

    Evidence fields are ``None`` / empty when the corresponding stage did not
    execute successfully.  ``blocking_reasons`` names every protocol boundary
    that prevented final adjudication.
    """

    status: PipelineStatus
    stages: tuple[StageOutcome, ...]
    blocking_reasons: tuple[str, ...]
    ccj_prefix: iam_ccj.CcjPrefix | None = None
    trust_root_snapshot: iam_witness_key_resolution.VerifiedTrustRootSnapshot | None = None
    writer_verification: iam_ccj_writer_signature.CcjWriterSignatureVerificationResult | None = None
    commit_outcomes: tuple[iam_commit_validation.CommitValidationOutcome, ...] = ()
    prefix_facts: tuple[iam_commit_prefix.CommitPrefixFact, ...] = ()
    commit_index: iam_commit_index.PrefixAwareValidatedCommitIndex | None = None
    anchor_selection: iam_commit_anchor.AnchorSelection | None = None
    receipt: iam_witness_receipt.WitnessReceiptV2 | None = None
    receipt_evidence: iam_witness_key_resolution.WitnessReceiptTrustRootVerificationResult | None = None
    receipt_binding: iam_witness_receipt_semantics.WitnessReceiptSemanticBindingResult | None = None


# --- helpers -------------------------------------------------------------------


def _outcome(
    stage: str,
    status: PipelineStatus | None,
    *,
    raw_status: str | None = None,
    code: str | None = None,
    diagnostic_code: str | None = None,
    detail: str | None = None,
) -> StageOutcome:
    return StageOutcome(
        stage=stage,
        status=status,
        raw_status=raw_status,
        code=code,
        diagnostic_code=diagnostic_code,
        detail=detail,
    )


def _not_run(stage: str, *, reason: str) -> StageOutcome:
    return _outcome(stage, None, raw_status="NOT_RUN", detail=reason)


def _exception_code(exc: BaseException) -> str:
    code = getattr(exc, "code", None)
    return code if isinstance(code, str) and code else type(exc).__name__


# Receipt verification exception taxonomy, already defined by the frozen
# resolver (iam_witness_key_resolution) and B3 verifier
# (iam_witness_receipt_verifier).  This is a mapping, not a new protocol rule.
_RECEIPT_VERIFICATION_UNKNOWN_ERRORS: tuple[type[BaseException], ...] = (
    iam_witness_key_resolution.VerifiedTrustRootRequiredError,
    iam_witness_key_resolution.WitnessIdentityNotFoundError,
    iam_witness_key_resolution.WitnessKeyNotFoundError,
)
_RECEIPT_VERIFICATION_INVALID_ERRORS: tuple[type[BaseException], ...] = (
    iam_witness_key_resolution.WitnessIdentityMismatchError,
    iam_witness_key_resolution.WitnessKeyPurposeError,
    iam_witness_key_resolution.WitnessKeyEncodingError,
    iam_witness_key_resolution.WitnessKeyBindingError,
    iam_witness_receipt_verifier.WitnessReceiptSignatureError,
    iam_witness_receipt_verifier.WitnessReceiptPublicKeyError,
    iam_witness_receipt.WitnessReceiptFieldError,
)


def _receipt_verification_status(exc: BaseException) -> PipelineStatus:
    """Classify a receipt verification exception by the frozen interface.

    Absent identity/key/snapshot evidence means the claim CANNOT BE PROVEN
    (UNKNOWN), while an explicit identity/key-binding/purpose/encoding
    mismatch, a malformed verifier public key, a frozen field-constraint
    violation, or a failed Ed25519 signature is concrete INVALID evidence.
    ``WitnessReceiptPublicKeyError`` / ``WitnessReceiptFieldError`` are
    defensive B3 classifications: they are not reachable through the normal
    ``verify_receipt_v2_with_trust_root`` path (the resolver already returns
    a validated 32-byte key and the receipt was decoded by the frozen codec).
    Unclassified exceptions stay UNKNOWN so no unmapped failure is
    over-reported as proof of invalidity; UNKNOWN never aggregates to VALID.
    The original exception class name and code are preserved by the caller in
    ``diagnostic_code`` and ``code``.
    """
    if isinstance(exc, _RECEIPT_VERIFICATION_UNKNOWN_ERRORS):
        return PipelineStatus.UNKNOWN
    if isinstance(exc, _RECEIPT_VERIFICATION_INVALID_ERRORS):
        return PipelineStatus.INVALID
    return PipelineStatus.UNKNOWN


def _aggregate(stages: tuple[StageOutcome, ...]) -> PipelineStatus:
    """Deterministic INVALID > BLOCKED > UNKNOWN > VALID aggregation."""
    statuses = [s.status for s in stages if s.status is not None]
    if any(s is PipelineStatus.INVALID for s in statuses):
        return PipelineStatus.INVALID
    if any(s is BLOCKED for s in statuses):
        return BLOCKED
    if any(s is PipelineStatus.UNKNOWN for s in statuses):
        return PipelineStatus.UNKNOWN
    if statuses and all(s is PipelineStatus.VALID for s in statuses):
        return PipelineStatus.VALID
    return PipelineStatus.UNKNOWN


def _finalize(
    stages: list[StageOutcome],
    *,
    blocking_reasons: tuple[str, ...],
    **evidence: Any,
) -> PipelineResult:
    """Complete the stage trace and aggregate fail-closed.

    Every pipeline result carries all defined stages.  Stages after a hard
    failure are explicitly NOT_RUN; the WITNESS_ACK extraction stage is always
    BLOCKED because no run can establish its frozen protocol encoding.
    """
    present = {s.stage for s in stages}
    completed = list(stages)
    for stage in _ALL_STAGES:
        if stage in present:
            continue
        if stage == STAGE_WITNESS_ACK_EXTRACTION:
            completed.append(
                _outcome(
                    stage,
                    BLOCKED,
                    raw_status="NOT_FROZEN",
                    code="WITNESS_ACK_EXTRACTION_UNAVAILABLE",
                    detail=BLOCK_REASON_WITNESS_ACK_ENCODING_UNFROZEN,
                )
            )
        else:
            completed.append(_not_run(stage, reason="PREREQUISITE_STAGE_FAILED"))
    reasons = list(blocking_reasons)
    if BLOCK_REASON_WITNESS_ACK_ENCODING_UNFROZEN not in reasons:
        reasons.append(BLOCK_REASON_WITNESS_ACK_ENCODING_UNFROZEN)
    return PipelineResult(
        status=_aggregate(tuple(completed)),
        stages=tuple(completed),
        blocking_reasons=tuple(reasons),
        **evidence,
    )


def _commit_aggregate(outcomes: tuple[iam_commit_validation.CommitValidationOutcome, ...]) -> StageOutcome:
    """Aggregate per-frame CommitValidationOutcome into one stage outcome."""
    codes = tuple(
        o.code or o.status.value for o in outcomes if o.code or o.status is not iam_commit_validation.CommitValidationStatus.VALID
    )
    detail = "commit_frames=%d" % len(outcomes)
    if any(o.status is iam_commit_validation.CommitValidationStatus.INVALID for o in outcomes):
        return _outcome(
            STAGE_COMMIT_VALIDATION,
            PipelineStatus.INVALID,
            raw_status="INVALID",
            code=",".join(codes) or None,
            detail=detail,
        )
    if any(o.status is iam_commit_validation.CommitValidationStatus.UNKNOWN for o in outcomes):
        return _outcome(
            STAGE_COMMIT_VALIDATION,
            PipelineStatus.UNKNOWN,
            raw_status="UNKNOWN",
            code=",".join(codes) or None,
            detail=detail,
        )
    return _outcome(
        STAGE_COMMIT_VALIDATION,
        PipelineStatus.VALID,
        raw_status="VALID",
        detail=detail,
    )


def _map_anchor(selection: iam_commit_anchor.AnchorSelection) -> StageOutcome:
    """Map Stage E selector result to the pipeline status model.

    The original ``selection_state`` and ``failure_code`` are preserved.
    ``SELECTED`` is only an anchor candidate; it never authorizes by itself.
    """
    raw = selection.selection_state
    code = selection.failure_code or None
    detail = "dependency_sequence=%d,candidates=%d" % (
        selection.dependency_sequence,
        selection.candidate_count,
    )
    if selection.invariant_violation:
        return _outcome(
            STAGE_ANCHOR_SELECTION, BLOCKED, raw_status=raw, code=code, detail=detail
        )
    prefix = selection.prefix_status
    if prefix is iam_commit_prefix.PrefixStatus.PREFIX_INVALID:
        return _outcome(
            STAGE_ANCHOR_SELECTION,
            PipelineStatus.INVALID,
            raw_status=raw,
            code=code,
            detail=detail,
        )
    if prefix is iam_commit_prefix.PrefixStatus.PREFIX_UNKNOWN:
        return _outcome(
            STAGE_ANCHOR_SELECTION,
            PipelineStatus.UNKNOWN,
            raw_status=raw,
            code=code,
            detail=detail,
        )
    status = selection.status
    if status is iam_commit_anchor.AnchorSelectionStatus.SELECTED:
        return _outcome(
            STAGE_ANCHOR_SELECTION,
            PipelineStatus.VALID,
            raw_status=raw,
            detail=detail + ",candidate_only",
        )
    if status is iam_commit_anchor.AnchorSelectionStatus.MISSING:
        return _outcome(
            STAGE_ANCHOR_SELECTION,
            PipelineStatus.UNKNOWN,
            raw_status=raw,
            code=code,
            detail=detail,
        )
    # FUTURE / AMBIGUOUS / any defensive fallback: never authorize.
    return _outcome(
        STAGE_ANCHOR_SELECTION, BLOCKED, raw_status=raw, code=code, detail=detail
    )


def _semantic_facts_from_anchor(
    selection: iam_commit_anchor.AnchorSelection,
) -> tuple[
    iam_witness_receipt_semantics.CommitSemanticFacts,
    iam_witness_receipt_semantics.JointDecisionSemanticFacts,
]:
    """Derive B6-A fact carriers from the selected anchor's verified COMMIT fact."""
    if selection.anchor is None:
        raise ValueError("SELECTED anchor must carry a PrefixAwareCommitIndexEntry")
    fact = selection.anchor.commit_validation_outcome.fact
    if fact is None:
        raise ValueError("selected COMMIT outcome must carry a CommitValidationFact")
    jd = fact.joint_decision_verification.joint_decision
    commit_facts = iam_witness_receipt_semantics.CommitSemanticFacts(
        record_digest=fact.record_digest,
        activation_id=fact.activation_id,
        activation_sequence=fact.activation_sequence,
        config_version=fact.config_version,
        joint_decision_digest=fact.joint_decision_digest,
    )
    jd_facts = iam_witness_receipt_semantics.JointDecisionSemanticFacts(
        joint_decision_digest=fact.joint_decision_verification.joint_decision_digest,
        activation_id=jd.activation_id,
        activation_sequence=jd.activation_sequence,
        config_version=jd.config_version,
        decision=jd.decision,
    )
    return commit_facts, jd_facts


# --- public entry point --------------------------------------------------------


def verify_iam_pipeline(
    ccj_bytes: bytes,
    *,
    anchor: Any,
    trust_root: Any,
    current_time: int,
    current_epoch: int,
    dependency_sequence: int,
    receipt_bytes: bytes | None = None,
) -> PipelineResult:
    """Run the available IAM verification components in fail-closed order.

    ``receipt_bytes`` is an explicitly caller-supplied receipt; it is NEVER
    extracted from a CCJ frame.  When omitted, receipt stages are NOT_RUN and
    the WITNESS_ACK extraction stage still blocks final authorization.

    The WITNESS_ACK extraction stage is always BLOCKED in v1, so this entry
    point cannot produce a final ``VALID`` authorization.  It reports which
    stages actually ran, which ones were cryptographically verified, and
    which frozen protocol boundary prevented final adjudication.
    """
    stages: list[StageOutcome] = []
    blocking: list[str] = []
    evidence: dict[str, Any] = {}

    # 1. CCJ physical framing (DEC03 step 1).
    try:
        prefix = iam_ccj.parse_ccj_bytes(ccj_bytes)
    except Exception as exc:
        stages.append(
            _outcome(
                STAGE_CCJ_PARSE,
                PipelineStatus.INVALID,
                raw_status="EXCEPTION",
                code=_exception_code(exc),
                diagnostic_code=type(exc).__name__,
                detail=str(exc),
            )
        )
        return _finalize(stages, blocking_reasons=(), **evidence)
    stages.append(
        _outcome(
            STAGE_CCJ_PARSE,
            PipelineStatus.VALID,
            raw_status="PARSED",
            detail="frames=%d" % len(prefix.frames),
        )
    )
    evidence["ccj_prefix"] = prefix

    # 2. Trust Root snapshot.  Independent of Writer verification, same inputs.
    try:
        snapshot = iam_witness_key_resolution.create_verified_trust_root_snapshot(
            anchor,
            trust_root,
            current_time=current_time,
            current_epoch=current_epoch,
        )
    except Exception as exc:
        stages.append(
            _outcome(
                STAGE_TRUST_ROOT_SNAPSHOT,
                PipelineStatus.INVALID,
                raw_status="EXCEPTION",
                code=_exception_code(exc),
                diagnostic_code=type(exc).__name__,
                detail=str(exc),
            )
        )
        return _finalize(stages, blocking_reasons=(), **evidence)
    stages.append(
        _outcome(
            STAGE_TRUST_ROOT_SNAPSHOT,
            PipelineStatus.VALID,
            raw_status="VERIFIED",
        )
    )
    evidence["trust_root_snapshot"] = snapshot

    # 3. Writer outer signatures (DEC03 step 2).  No COMMIT adjudication if fail.
    try:
        writer = iam_ccj_writer_signature.verify_ccj_writer_signatures(
            prefix,
            anchor,
            trust_root,
            current_time=current_time,
            current_epoch=current_epoch,
        )
    except Exception as exc:
        stages.append(
            _outcome(
                STAGE_WRITER_SIGNATURES,
                PipelineStatus.INVALID,
                raw_status="EXCEPTION",
                code=_exception_code(exc),
                diagnostic_code=type(exc).__name__,
                detail=str(exc),
            )
        )
        return _finalize(stages, blocking_reasons=(), **evidence)
    stages.append(
        _outcome(
            STAGE_WRITER_SIGNATURES,
            PipelineStatus.VALID,
            raw_status="VERIFIED",
            detail="verified_frames=%d" % len(writer.verified_frames),
        )
    )
    evidence["writer_verification"] = writer

    # 4-7. COMMIT validation / prefix / index / anchor selection.
    outcomes: tuple[iam_commit_validation.CommitValidationOutcome, ...] = ()
    prefix_facts: tuple[iam_commit_prefix.CommitPrefixFact, ...] = ()
    index: iam_commit_index.PrefixAwareValidatedCommitIndex | None = None
    selection: iam_commit_anchor.AnchorSelection | None = None

    commit_frames = [
        frame for frame in prefix.frames if frame.frame_type == iam_ccj.FRAME_TYPE_COMMIT
    ]
    collected: list[iam_commit_validation.CommitValidationOutcome] = []
    commit_exception: BaseException | None = None
    for frame in commit_frames:
        try:
            collected.append(
                iam_commit_validation.validate_commit_frame(frame, snapshot)
            )
        except Exception as exc:  # fail closed, preserve original exception
            commit_exception = exc
            break
    if commit_exception is not None:
        stages.append(
            _outcome(
                STAGE_COMMIT_VALIDATION,
                PipelineStatus.INVALID,
                raw_status="EXCEPTION",
                code=_exception_code(commit_exception),
                diagnostic_code=type(commit_exception).__name__,
                detail=str(commit_exception),
            )
        )
        for stage in (
            STAGE_COMMIT_PREFIX,
            STAGE_COMMIT_INDEX,
            STAGE_ANCHOR_SELECTION,
            STAGE_RECEIPT_DECODE,
            STAGE_RECEIPT_VERIFICATION,
            STAGE_RECEIPT_BINDING,
        ):
            stages.append(_not_run(stage, reason="COMMIT_VALIDATION_FAILED"))
        stages.append(
            _outcome(
                STAGE_WITNESS_ACK_EXTRACTION, BLOCKED, raw_status="NOT_FROZEN"
            )
        )
        blocking.append(BLOCK_REASON_WITNESS_ACK_ENCODING_UNFROZEN)
        return _finalize(stages, blocking_reasons=tuple(blocking), **evidence)

    outcomes = tuple(collected)
    evidence["commit_outcomes"] = outcomes
    stages.append(_commit_aggregate(outcomes))

    try:
        prefix_facts = iam_commit_prefix.validate_commit_prefixes(
            outcomes, trust_root=snapshot.trust_root
        )
    except Exception as exc:
        stages.append(
            _outcome(
                STAGE_COMMIT_PREFIX,
                PipelineStatus.INVALID,
                raw_status="EXCEPTION",
                code=_exception_code(exc),
                diagnostic_code=type(exc).__name__,
                detail=str(exc),
            )
        )
        for stage in (
            STAGE_COMMIT_INDEX,
            STAGE_ANCHOR_SELECTION,
            STAGE_RECEIPT_DECODE,
            STAGE_RECEIPT_VERIFICATION,
            STAGE_RECEIPT_BINDING,
        ):
            stages.append(_not_run(stage, reason="COMMIT_PREFIX_FAILED"))
        stages.append(
            _outcome(
                STAGE_WITNESS_ACK_EXTRACTION, BLOCKED, raw_status="NOT_FROZEN"
            )
        )
        blocking.append(BLOCK_REASON_WITNESS_ACK_ENCODING_UNFROZEN)
        return _finalize(stages, blocking_reasons=tuple(blocking), **evidence)
    evidence["prefix_facts"] = prefix_facts
    stages.append(
        _outcome(
            STAGE_COMMIT_PREFIX,
            PipelineStatus.VALID,
            raw_status="PROPAGATED",
            detail="facts=%d" % len(prefix_facts),
        )
    )

    try:
        index = iam_commit_index.build_prefix_aware_commit_index(outcomes, prefix_facts)
    except Exception as exc:
        stages.append(
            _outcome(
                STAGE_COMMIT_INDEX,
                PipelineStatus.INVALID,
                raw_status="EXCEPTION",
                code=_exception_code(exc),
                diagnostic_code=type(exc).__name__,
                detail=str(exc),
            )
        )
        for stage in (
            STAGE_ANCHOR_SELECTION,
            STAGE_RECEIPT_DECODE,
            STAGE_RECEIPT_VERIFICATION,
            STAGE_RECEIPT_BINDING,
        ):
            stages.append(_not_run(stage, reason="COMMIT_INDEX_FAILED"))
        stages.append(
            _outcome(
                STAGE_WITNESS_ACK_EXTRACTION, BLOCKED, raw_status="NOT_FROZEN"
            )
        )
        blocking.append(BLOCK_REASON_WITNESS_ACK_ENCODING_UNFROZEN)
        return _finalize(stages, blocking_reasons=tuple(blocking), **evidence)
    evidence["commit_index"] = index
    stages.append(
        _outcome(
            STAGE_COMMIT_INDEX,
            PipelineStatus.VALID,
            raw_status="BUILT",
            detail="entries=%d" % len(index),
        )
    )

    try:
        selection = iam_commit_anchor.select_validated_commit_anchor(
            index, dependency_sequence
        )
    except Exception as exc:
        stages.append(
            _outcome(
                STAGE_ANCHOR_SELECTION,
                PipelineStatus.INVALID,
                raw_status="EXCEPTION",
                code=_exception_code(exc),
                diagnostic_code=type(exc).__name__,
                detail=str(exc),
            )
        )
        for stage in (
            STAGE_RECEIPT_DECODE,
            STAGE_RECEIPT_VERIFICATION,
            STAGE_RECEIPT_BINDING,
        ):
            stages.append(_not_run(stage, reason="ANCHOR_SELECTION_FAILED"))
        stages.append(
            _outcome(
                STAGE_WITNESS_ACK_EXTRACTION, BLOCKED, raw_status="NOT_FROZEN"
            )
        )
        blocking.append(BLOCK_REASON_WITNESS_ACK_ENCODING_UNFROZEN)
        return _finalize(stages, blocking_reasons=tuple(blocking), **evidence)
    evidence["anchor_selection"] = selection
    stages.append(_map_anchor(selection))

    # 8-10. Receipt three layers.  receipt_bytes is caller-supplied ONLY.
    if receipt_bytes is None:
        for stage in (
            STAGE_RECEIPT_DECODE,
            STAGE_RECEIPT_VERIFICATION,
            STAGE_RECEIPT_BINDING,
        ):
            stages.append(_not_run(stage, reason="RECEIPT_BYTES_NOT_SUPPLIED"))
    else:
        receipt: iam_witness_receipt.WitnessReceiptV2 | None = None
        try:
            receipt = iam_witness_receipt.decode_receipt_v2(receipt_bytes)
        except Exception as exc:
            stages.append(
                _outcome(
                    STAGE_RECEIPT_DECODE,
                    PipelineStatus.INVALID,
                    raw_status="EXCEPTION",
                    code=_exception_code(exc),
                    diagnostic_code=type(exc).__name__,
                    detail=str(exc),
                )
            )
            for stage in (STAGE_RECEIPT_VERIFICATION, STAGE_RECEIPT_BINDING):
                stages.append(_not_run(stage, reason="RECEIPT_DECODE_FAILED"))
        else:
            evidence["receipt"] = receipt
            stages.append(
                _outcome(
                    STAGE_RECEIPT_DECODE,
                    PipelineStatus.VALID,
                    raw_status="DECODED",
                )
            )
            evidence_result: iam_witness_key_resolution.WitnessReceiptTrustRootVerificationResult | None = None
            try:
                evidence_result = (
                    iam_witness_key_resolution.verify_receipt_v2_with_trust_root(
                        receipt, snapshot
                    )
                )
            except Exception as exc:
                stages.append(
                    _outcome(
                        STAGE_RECEIPT_VERIFICATION,
                        _receipt_verification_status(exc),
                        raw_status="EXCEPTION",
                        code=_exception_code(exc),
                        diagnostic_code=type(exc).__name__,
                        detail=str(exc),
                    )
                )
                stages.append(
                    _not_run(STAGE_RECEIPT_BINDING, reason="RECEIPT_VERIFICATION_FAILED")
                )
            else:
                evidence["receipt_evidence"] = evidence_result
                stages.append(
                    _outcome(
                        STAGE_RECEIPT_VERIFICATION,
                        PipelineStatus.VALID,
                        raw_status="VERIFIED",
                        detail="trust_root_bound_signature",
                    )
                )
                if (
                    selection.status
                    is not iam_commit_anchor.AnchorSelectionStatus.SELECTED
                    or selection.anchor is None
                ):
                    stages.append(
                        _not_run(
                            STAGE_RECEIPT_BINDING,
                            reason="NO_SELECTED_ANCHOR_CANDIDATE",
                        )
                    )
                else:
                    try:
                        commit_facts, jd_facts = _semantic_facts_from_anchor(selection)
                        binding = (
                            iam_witness_receipt_semantics.validate_witness_receipt_semantic_binding(
                                evidence_result, commit_facts, jd_facts
                            )
                        )
                    except Exception as exc:
                        stages.append(
                            _outcome(
                                STAGE_RECEIPT_BINDING,
                                PipelineStatus.INVALID,
                                raw_status="EXCEPTION",
                                code=_exception_code(exc),
                                diagnostic_code=type(exc).__name__,
                                detail=str(exc),
                            )
                        )
                    else:
                        evidence["receipt_binding"] = binding
                        stages.append(
                            _outcome(
                                STAGE_RECEIPT_BINDING,
                                PipelineStatus.VALID,
                                raw_status="BOUND",
                                detail="candidate_anchor_only",
                            )
                        )

    # 11. WITNESS_ACK extraction: no frozen encoding -> always blocked.
    blocking.append(BLOCK_REASON_WITNESS_ACK_ENCODING_UNFROZEN)
    stages.append(
        _outcome(
            STAGE_WITNESS_ACK_EXTRACTION,
            BLOCKED,
            raw_status="NOT_FROZEN",
            code="WITNESS_ACK_EXTRACTION_UNAVAILABLE",
            detail=BLOCK_REASON_WITNESS_ACK_ENCODING_UNFROZEN,
        )
    )

    return _finalize(stages, blocking_reasons=tuple(blocking), **evidence)
