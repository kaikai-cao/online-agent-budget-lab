"""Witness Receipt semantic binding (B6-A).

This module is an INDEPENDENT SEMANTIC COMPARISON PRIMITIVE. It is NOT a full
CCJ validator, NOT a COMMIT/JointDecision cryptographic verifier, and NOT a
production wiring layer. It consumes an already produced B5
``WitnessReceiptTrustRootVerificationResult`` plus two caller-supplied semantic
fact objects, compares the frozen fields, and either returns one immutable
binding result or raises a precise fail-closed exception.

Reuse boundary
--------------
B6-A reuses B5 evidence as data. It does NOT re-run Trust Root verification,
Witness identity/key resolution, Receipt TLV decoding, or Ed25519 signature
verification. It only performs defensive checks that the B5 result is of the
exact expected types and that its internal identity/public-key fields agree
with each other. Those checks can detect internally inconsistent objects; they
CANNOT prove where the object came from, that a signature was really verified,
or that the object is unforgeable against same-process code. Python frozen
dataclasses remain constructible by ordinary callers.

Caller preconditions (NOT proven here)
--------------------------------------
1. The COMMIT represented by ``CommitSemanticFacts`` has already been fully
   validated upstream.
2. The caller has already established that exactly one valid COMMIT applies.
   B6-A accepts a single Facts object and cannot prove COMMIT uniqueness.
3. The JointDecision represented by ``JointDecisionSemanticFacts`` has already
   been fully validated upstream.
4. ``joint_decision_digest`` was derived from the canonical
   ``jd_unsigned_bytes`` as specified by R3.2.6 §7.3, not invented here.
5. Activation fields come from the already verified authorization decision.

``CommitSemanticFacts`` and ``JointDecisionSemanticFacts`` are semantic fact
carriers. They are NOT proofs, certificates, verified tokens, or cryptographic
evidence. Their being frozen dataclasses gives no authenticity guarantee.

Protocol sources
----------------
* R3.2.6 §6.2: Witness Receipt fields; uint64 activation fields; raw32
  ``commit_record_digest``; raw32 ``joint_decision_digest``;
  ``1=WITNESS_CONFIRMED`` / ``2=WITNESS_DISPUTED``.
* R3.2.6 §7.2/§7.3/§7.6: ``1=ACTIVATE`` / ``2=REJECT``;
  ``joint_decision_digest = SHA-256(DOMAIN_JOINT_DECISION || jd_unsigned_bytes)``;
  digest is a comparison value, never a signature-verification input.
* R3.2.10 / R3.2.10-R1: a valid COMMIT is an upstream precondition; candidate
  scanning is not final COMMIT validity.

Validation order (documented for deterministic error priority)
--------------------------------------------------------------
1. R1 Receipt Evidence exact types and internal consistency.
2. COMMIT/JointDecision Facts context/type/range validation.
3. R2 COMMIT ``record_digest`` comparison.
4. R3 three-way JointDecision digest comparison.
5. R4 activation triple comparison.
6. R5 JointDecision decision must be ``ACTIVATE``.
7. R6 Witness decision classification (CONFIRMED or DISPUTED).
8. R7 carry the signed ``witness_counter`` into the result without any
   counter-state comparison, update, replay judgement, SQLite write, or CCJ
   mirror comparison.

DEC01-DEC04 remain BLOCKED. No protocol decision is made or implied here.
"""

from __future__ import annotations

from dataclasses import dataclass, fields

from online_budget.iam_witness_key_resolution import (
    WitnessPublicKeyResolutionResult,
    WitnessReceiptTrustRootVerificationResult,
)
from online_budget.iam_witness_receipt import (
    DIGEST_LEN,
    UINT64_MAX,
    WitnessReceiptFieldError,
    WitnessReceiptV2,
)
from online_budget.iam_witness_receipt_verifier import (
    PUBLIC_KEY_LEN,
    WitnessReceiptVerificationResult,
)

# --- frozen protocol constants -------------------------------------------------

WITNESS_DECISION_CONFIRMED: int = 1
WITNESS_DECISION_DISPUTED: int = 2
JOINT_DECISION_ACTIVATE: int = 1
JOINT_DECISION_REJECT: int = 2

STRING_MIN_BYTES: int = 1
STRING_MAX_BYTES: int = 128

VALIDATION_ORDER: tuple[str, ...] = (
    "receipt_evidence",
    "facts_context",
    "commit_record_digest",
    "joint_decision_digest",
    "activation_triple",
    "joint_decision_semantic",
    "witness_decision",
    "counter_passthrough",
)


# --- fail-closed error taxonomy ------------------------------------------------


class WitnessReceiptSemanticError(ValueError):
    """Base class for every deterministic B6-A semantic-binding failure."""


class ReceiptEvidenceError(WitnessReceiptSemanticError):
    """B5 evidence has the wrong exact type or internally inconsistent fields."""


class CommitContextError(WitnessReceiptSemanticError):
    """COMMIT semantic facts are structurally or range invalid."""


class JointDecisionContextError(WitnessReceiptSemanticError):
    """JointDecision semantic facts are structurally or range invalid."""


class CommitDigestMismatch(WitnessReceiptSemanticError):
    """Receipt commit_record_digest does not equal COMMIT record_digest."""


class JointDecisionDigestMismatch(WitnessReceiptSemanticError):
    """Receipt/COMMIT/JointDecision digest references are not all equal."""


class ActivationBindingMismatch(WitnessReceiptSemanticError):
    """Receipt/COMMIT/JointDecision activation triples are not all equal."""


class JointDecisionSemanticError(WitnessReceiptSemanticError):
    """JointDecision exists but is not the required ACTIVATE decision."""


class WitnessDecisionError(WitnessReceiptSemanticError):
    """Witness decision is neither CONFIRMED nor DISPUTED."""


# --- semantic fact carriers ----------------------------------------------------


@dataclass(frozen=True)
class CommitSemanticFacts:
    """Caller-supplied COMMIT semantic facts; NOT a proof or certificate.

    Caller preconditions: a fully validated, unique COMMIT supplied these
    values, and ``joint_decision_digest`` is the R3.2.6 §7.3 derived digest.
    """

    record_digest: bytes
    activation_id: str
    activation_sequence: int
    config_version: int
    joint_decision_digest: bytes

    def __post_init__(self) -> None:
        _validate_commit_fact_fields(self)


@dataclass(frozen=True)
class JointDecisionSemanticFacts:
    """Caller-supplied JointDecision semantic facts; NOT a proof or certificate.

    Caller preconditions: the JointDecision was fully verified upstream and
    ``joint_decision_digest`` came from canonical unsigned bytes.
    """

    joint_decision_digest: bytes
    activation_id: str
    activation_sequence: int
    config_version: int
    decision: int

    def __post_init__(self) -> None:
        _validate_joint_decision_fact_fields(self)


@dataclass(frozen=True)
class WitnessReceiptSemanticBindingResult:
    """Immutable success result produced only after all comparisons pass."""

    witness_id: str
    external_witness_id: str
    witness_key_id: str

    commit_record_digest: bytes
    joint_decision_digest: bytes

    activation_id: str
    activation_sequence: int
    config_version: int

    witness_counter: int
    witness_decision: int

    is_confirming_witness: bool


# --- strict validation helpers -------------------------------------------------


def _check_exact_type(
    value: object,
    expected: type,
    *,
    name: str,
    error_cls: type[WitnessReceiptSemanticError],
) -> None:
    """Require an exact built-in/dataclass type; no subclasses or duck typing."""
    if type(value) is not expected:
        raise error_cls(
            f"{name} must be exact {expected.__name__}; got {type(value).__name__}"
        )


def _validate_uint(
    value: object,
    *,
    name: str,
    maximum: int,
    error_cls: type[WitnessReceiptSemanticError],
) -> None:
    """Validate an unsigned integer without accepting ``bool`` or subclasses."""
    _check_exact_type(value, int, name=name, error_cls=error_cls)
    if value < 0:  # type: ignore[operator]
        raise error_cls(f"{name} must be >= 0; got {value}")
    if value > maximum:  # type: ignore[operator]
        raise error_cls(f"{name} must be <= {maximum}; got {value}")


def _validate_digest(
    value: object,
    *,
    name: str,
    error_cls: type[WitnessReceiptSemanticError],
) -> None:
    """Require exact ``bytes`` of the frozen raw32 digest length."""
    _check_exact_type(value, bytes, name=name, error_cls=error_cls)
    if len(value) != DIGEST_LEN:  # type: ignore[arg-type]
        raise error_cls(
            f"{name} must be exactly {DIGEST_LEN} bytes; got {len(value)}"  # type: ignore[arg-type]
        )


def _validate_activation_string(
    value: object,
    *,
    name: str,
    error_cls: type[WitnessReceiptSemanticError],
) -> None:
    """Require an opaque UTF-8 activation string: exact str, 1-128 bytes, no NUL."""
    _check_exact_type(value, str, name=name, error_cls=error_cls)
    if "\x00" in value:  # type: ignore[operator]
        raise error_cls(f"{name} must not contain NUL")
    try:
        encoded = value.encode("utf-8")  # type: ignore[union-attr]
    except UnicodeEncodeError as exc:
        raise error_cls(f"{name} is not valid UTF-8: {exc}") from exc
    if not (STRING_MIN_BYTES <= len(encoded) <= STRING_MAX_BYTES):
        raise error_cls(
            f"{name} UTF-8 byte length must be in "
            f"[{STRING_MIN_BYTES},{STRING_MAX_BYTES}]; got {len(encoded)}"
        )


def _validate_commit_fact_fields(facts: object) -> None:
    """Revalidate COMMIT fact fields; also used on every validator call."""
    _validate_digest(
        getattr(facts, "record_digest", None),
        name="record_digest",
        error_cls=CommitContextError,
    )
    _validate_activation_string(
        getattr(facts, "activation_id", None),
        name="activation_id",
        error_cls=CommitContextError,
    )
    _validate_uint(
        getattr(facts, "activation_sequence", None),
        name="activation_sequence",
        maximum=UINT64_MAX,
        error_cls=CommitContextError,
    )
    _validate_uint(
        getattr(facts, "config_version", None),
        name="config_version",
        maximum=UINT64_MAX,
        error_cls=CommitContextError,
    )
    _validate_digest(
        getattr(facts, "joint_decision_digest", None),
        name="joint_decision_digest",
        error_cls=CommitContextError,
    )


def _validate_joint_decision_fact_fields(facts: object) -> None:
    """Revalidate JointDecision fact fields; also used on every validator call."""
    _validate_digest(
        getattr(facts, "joint_decision_digest", None),
        name="joint_decision_digest",
        error_cls=JointDecisionContextError,
    )
    _validate_activation_string(
        getattr(facts, "activation_id", None),
        name="activation_id",
        error_cls=JointDecisionContextError,
    )
    _validate_uint(
        getattr(facts, "activation_sequence", None),
        name="activation_sequence",
        maximum=UINT64_MAX,
        error_cls=JointDecisionContextError,
    )
    _validate_uint(
        getattr(facts, "config_version", None),
        name="config_version",
        maximum=UINT64_MAX,
        error_cls=JointDecisionContextError,
    )
    _validate_uint(
        getattr(facts, "decision", None),
        name="decision",
        maximum=2,
        error_cls=JointDecisionContextError,
    )
    decision = getattr(facts, "decision")
    if decision not in (JOINT_DECISION_ACTIVATE, JOINT_DECISION_REJECT):
        raise JointDecisionContextError(
            "decision must be 1=ACTIVATE or 2=REJECT; got "
            f"{decision!r}"
        )


def _revalidate_receipt_fields(receipt: WitnessReceiptV2) -> WitnessReceiptV2:
    """Re-run B1 field validation by reconstruction; never re-verify signature."""
    try:
        return WitnessReceiptV2(
            **{f.name: getattr(receipt, f.name) for f in fields(WitnessReceiptV2)}
        )
    except WitnessReceiptFieldError as exc:
        raise ReceiptEvidenceError(f"Receipt field validation failed: {exc}") from exc
    except Exception as exc:  # pragma: no cover - defensive fail-closed path
        raise ReceiptEvidenceError(
            f"Receipt revalidation failed: {type(exc).__name__}: {exc}"
        ) from exc


def _check_receipt_evidence(
    receipt_evidence: object,
) -> tuple[WitnessReceiptV2, WitnessPublicKeyResolutionResult, WitnessReceiptVerificationResult]:
    """R1: exact B5 evidence types and internal identity/public-key consistency."""
    _check_exact_type(
        receipt_evidence,
        WitnessReceiptTrustRootVerificationResult,
        name="receipt_evidence",
        error_cls=ReceiptEvidenceError,
    )

    resolution = getattr(receipt_evidence, "resolution")
    verification = getattr(receipt_evidence, "verification")
    _check_exact_type(
        resolution,
        WitnessPublicKeyResolutionResult,
        name="resolution",
        error_cls=ReceiptEvidenceError,
    )
    _check_exact_type(
        verification,
        WitnessReceiptVerificationResult,
        name="verification",
        error_cls=ReceiptEvidenceError,
    )

    receipt = getattr(verification, "receipt")
    _check_exact_type(
        receipt,
        WitnessReceiptV2,
        name="verification.receipt",
        error_cls=ReceiptEvidenceError,
    )
    checked_receipt = _revalidate_receipt_fields(receipt)

    for field_name in ("witness_id", "external_witness_id", "witness_key_id"):
        expected = getattr(checked_receipt, field_name)
        actual = getattr(resolution, field_name)
        if actual != expected:
            raise ReceiptEvidenceError(
                f"resolution.{field_name} does not equal Receipt {field_name}"
            )

    resolution_key = getattr(resolution, "public_key")
    verification_key = getattr(verification, "witness_public_key")
    _check_exact_type(
        resolution_key,
        bytes,
        name="resolution.public_key",
        error_cls=ReceiptEvidenceError,
    )
    _check_exact_type(
        verification_key,
        bytes,
        name="verification.witness_public_key",
        error_cls=ReceiptEvidenceError,
    )
    if len(resolution_key) != PUBLIC_KEY_LEN:  # type: ignore[arg-type]
        raise ReceiptEvidenceError(
            f"resolution.public_key must be exactly {PUBLIC_KEY_LEN} bytes"
        )
    if len(verification_key) != PUBLIC_KEY_LEN:  # type: ignore[arg-type]
        raise ReceiptEvidenceError(
            f"verification.witness_public_key must be exactly {PUBLIC_KEY_LEN} bytes"
        )
    if resolution_key != verification_key:
        raise ReceiptEvidenceError(
            "resolution.public_key does not equal verification.witness_public_key"
        )

    return checked_receipt, resolution, verification


def _activation_triple(source: object) -> tuple[str, int, int]:
    """Return the frozen activation triple from a Receipt or Facts object."""
    return (
        getattr(source, "activation_id"),
        getattr(source, "activation_sequence"),
        getattr(source, "config_version"),
    )


# --- public entry point --------------------------------------------------------


def validate_witness_receipt_semantic_binding(
    receipt_evidence: WitnessReceiptTrustRootVerificationResult,
    commit_facts: CommitSemanticFacts,
    joint_decision_facts: JointDecisionSemanticFacts,
) -> WitnessReceiptSemanticBindingResult:
    """Compare B5 Receipt evidence with COMMIT and JointDecision semantic facts.

    Pure, deterministic, and side-effect free. No signature verification, Trust
    Root parsing, TLV decoding, CCJ parsing, counter-state update, clock read,
    or network/SQLite access is performed. Failure always raises and never
    returns a partial result.
    """
    # R1: Receipt evidence exact types and internal consistency.
    receipt, _resolution, verification = _check_receipt_evidence(receipt_evidence)

    # Facts context: exact carrier types plus field type/range validation.
    _check_exact_type(
        commit_facts,
        CommitSemanticFacts,
        name="commit_facts",
        error_cls=CommitContextError,
    )
    _validate_commit_fact_fields(commit_facts)
    _check_exact_type(
        joint_decision_facts,
        JointDecisionSemanticFacts,
        name="joint_decision_facts",
        error_cls=JointDecisionContextError,
    )
    _validate_joint_decision_fact_fields(joint_decision_facts)

    # R2: COMMIT record digest.
    if receipt.commit_record_digest != commit_facts.record_digest:
        raise CommitDigestMismatch(
            "Receipt commit_record_digest does not equal COMMIT record_digest"
        )

    # R3: three-way JointDecision digest binding.
    if receipt.joint_decision_digest != commit_facts.joint_decision_digest:
        raise JointDecisionDigestMismatch(
            "Receipt joint_decision_digest does not equal COMMIT joint_decision_digest"
        )
    if commit_facts.joint_decision_digest != joint_decision_facts.joint_decision_digest:
        raise JointDecisionDigestMismatch(
            "COMMIT joint_decision_digest does not equal "
            "JointDecision joint_decision_digest"
        )

    # R4: activation triple.
    receipt_activation = _activation_triple(receipt)
    commit_activation = _activation_triple(commit_facts)
    joint_activation = _activation_triple(joint_decision_facts)
    if not (
        receipt_activation == commit_activation == joint_activation
    ):
        raise ActivationBindingMismatch(
            "Receipt/COMMIT/JointDecision activation triples are not identical"
        )

    # R5: JointDecision semantic must be ACTIVATE.
    if joint_decision_facts.decision != JOINT_DECISION_ACTIVATE:
        raise JointDecisionSemanticError(
            "JointDecision decision must be 1=ACTIVATE; REJECT cannot produce a binding"
        )

    # R6: Witness decision classification.
    if receipt.witness_decision == WITNESS_DECISION_CONFIRMED:
        is_confirming_witness = True
    elif receipt.witness_decision == WITNESS_DECISION_DISPUTED:
        is_confirming_witness = False
    else:
        raise WitnessDecisionError(
            "witness_decision must be 1=CONFIRMED or 2=DISPUTED; got "
            f"{receipt.witness_decision!r}"
        )

    # R7: carry the signed counter; do not manage or compare counter state.
    return WitnessReceiptSemanticBindingResult(
        witness_id=receipt.witness_id,
        external_witness_id=receipt.external_witness_id,
        witness_key_id=receipt.witness_key_id,
        commit_record_digest=receipt.commit_record_digest,
        joint_decision_digest=receipt.joint_decision_digest,
        activation_id=receipt.activation_id,
        activation_sequence=receipt.activation_sequence,
        config_version=receipt.config_version,
        witness_counter=receipt.witness_counter,
        witness_decision=receipt.witness_decision,
        is_confirming_witness=is_confirming_witness,
    )


__all__ = [
    "WITNESS_DECISION_CONFIRMED",
    "WITNESS_DECISION_DISPUTED",
    "JOINT_DECISION_ACTIVATE",
    "JOINT_DECISION_REJECT",
    "VALIDATION_ORDER",
    "WitnessReceiptSemanticError",
    "ReceiptEvidenceError",
    "CommitContextError",
    "JointDecisionContextError",
    "CommitDigestMismatch",
    "JointDecisionDigestMismatch",
    "ActivationBindingMismatch",
    "JointDecisionSemanticError",
    "WitnessDecisionError",
    "CommitSemanticFacts",
    "JointDecisionSemanticFacts",
    "WitnessReceiptSemanticBindingResult",
    "validate_witness_receipt_semantic_binding",
]
