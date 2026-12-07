"""JointDecision v1 canonical codec and Trust-Root dual-signature verifier (B6-B).

Frozen protocol source: R3.2.6 §7.2-§7.6, inherited unchanged by
R3.2.7/R3.2.8/R3.2.9/R3.2.10.

This module implements ONE self-contained verification primitive:

    exact 16-field canonical TLV bytes
      -> 14-field canonical unsigned bytes
      -> Trust-Root-snapshot-bound Decider key resolution
      -> Ed25519(decision_signature)
      -> Trust-Root-snapshot-bound Actor key resolution
      -> Ed25519(activation_confirmation_signature)
      -> joint_decision_digest
      -> immutable JointDecisionVerificationResult

IMPORTANT LANGUAGE LIMITS
-------------------------
``JointDecisionVerificationResult`` proves ONLY that the JointDecision object's
canonical encoding, Trust Root key authorisation, and both signatures verify
against the supplied verified snapshot. It does NOT prove any COMMIT binding,
does NOT assert that ``decision == ACTIVATE``, and does NOT resolve DEC01-DEC04.
A cryptographically valid ``REJECT`` decision is a successful verification
result here; whether it may produce a COMMIT belongs to a later stage.

TRUST BOUNDARY
--------------
``snapshot`` must be the exact ``VerifiedTrustRootSnapshot`` produced by B5.
The snapshot records the caller-supplied ``current_time`` and ``current_epoch``
at creation and does NOT automatically observe later revocation or expiry.
Callers needing a newer authorisation judgement MUST create a new snapshot.
The module never reads the system clock, never accesses storage or network,
and never mutates its inputs.

No canonical-JSON ``verify_signature`` helper is used: both signatures are
Ed25519 checks over raw domain-separated bytes, in the same style as B3.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from dataclasses import dataclass, fields
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from online_budget.canonical import b64decode, b64encode
from online_budget.iam_witness_key_resolution import VerifiedTrustRootSnapshot

# --- frozen constants ----------------------------------------------------------

DOMAIN_JOINT_DECISION: bytes = b"IAM2-JOINT-DECISION-v1\x00"
DOMAIN_SIGNATURE: bytes = b"IAM2-SIG-v1\x00"

DECISION_VERSION_V1: int = 1
DECISION_ACTIVATE: int = 1
DECISION_REJECT: int = 2
VALID_DECISIONS: frozenset[int] = frozenset({DECISION_ACTIVATE, DECISION_REJECT})

DECIDER_PURPOSE: str = "decision"
ACTOR_PURPOSE: str = "activation_confirmation"

UINT8_MAX: int = 2**8 - 1
UINT64_MAX: int = 2**64 - 1
UINT8_LEN: int = 1
UINT64_LEN: int = 8
STRING_MIN_BYTES: int = 1
STRING_MAX_BYTES: int = 128
DIGEST_LEN: int = 32
PUBLIC_KEY_LEN: int = 32
SIGNATURE_LEN: int = 64
TLV_LENGTH_LEN: int = 4
UNSIGNED_TAG_COUNT: int = 14
TOTAL_TAG_COUNT: int = 16

# Protocol table drafts historically said "uint16 BE", but §7.3/§7.6 define
# canonical bytes with len(u32be) and the B6-B task package freezes uint32 BE.
TLV_LENGTH_BYTES: int = TLV_LENGTH_LEN

# (tag, field name, value kind); canonical order is exactly 1..16.
_FIELD_SPECS: tuple[tuple[int, str, str], ...] = (
    (1, "decision_version", "uint8"),
    (2, "decision_id", "utf8"),
    (3, "activation_id", "utf8"),
    (4, "activation_sequence", "uint64"),
    (5, "config_version", "uint64"),
    (6, "service_config_digest", "raw32"),
    (7, "executor_config_digest", "raw32"),
    (8, "manifest_digest", "raw32"),
    (9, "decision_policy_id", "utf8"),
    (10, "actor_id", "utf8"),
    (11, "actor_key_id", "utf8"),
    (12, "decider_id", "utf8"),
    (13, "decider_key_id", "utf8"),
    (14, "decision", "uint8"),
    (15, "activation_confirmation_signature", "raw64"),
    (16, "decision_signature", "raw64"),
)
_UNSIGNED_SPECS = _FIELD_SPECS[:UNSIGNED_TAG_COUNT]
_LEN64_TLV: bytes = bytes([16]) + (SIGNATURE_LEN).to_bytes(TLV_LENGTH_LEN, "big")


# --- fail-closed error taxonomy ------------------------------------------------


class JointDecisionError(ValueError):
    """Base class for every deterministic JointDecision v1 failure.

    ``verification_stage`` is an optional, backward-compatible marker added for
    B6-C Stage B error classification.  Its class-level default is ``None`` so
    every legacy caller and ``assertRaises`` continues to see the same exception
    class, message, constructor signature and behaviour.  Only
    :func:`verify_joint_decision_v1` populates it on the raised instance.
    """

    verification_stage: str | None = None


class JointDecisionFieldError(JointDecisionError):
    """A JointDecisionV1 field violates its frozen type/value constraint."""


class JointDecisionVersionError(JointDecisionFieldError):
    """decision_version is not exactly 1."""


class JointDecisionIntegerError(JointDecisionFieldError):
    """A uint8/uint64 field is bool, not int, negative, or out of range."""


class JointDecisionStringError(JointDecisionFieldError):
    """An opaque UTF-8 string violates type/length/NUL constraints."""


class JointDecisionBytesError(JointDecisionFieldError):
    """A raw digest/signature field is not exact bytes of the required length."""


class JointDecisionEncodingError(JointDecisionError):
    """Malformed or non-canonical 16-field TLV encoding."""


class JointDecisionKeyResolutionError(JointDecisionError):
    """Trusted key table lookup or structure failed."""


class JointDecisionKeyPurposeError(JointDecisionKeyResolutionError):
    """Selected key record's key_purpose is not the one required here."""


class JointDecisionIdentityMismatchError(JointDecisionKeyResolutionError):
    """JointDecision actor/decider identity differs from the Trust Root record."""


class JointDecisionPublicKeyError(JointDecisionKeyResolutionError):
    """Key record public_key is not canonical Base64 of exactly 32 bytes."""


class JointDecisionSignatureError(JointDecisionError):
    """One of the two required Ed25519 signatures does not verify."""


class JointDecisionSnapshotRequiredError(JointDecisionError):
    """An exact B5 VerifiedTrustRootSnapshot was not supplied."""


# --- field validation ----------------------------------------------------------


def _validate_uint(value: object, *, name: str, maximum: int) -> None:
    if type(value) is not int:
        raise JointDecisionIntegerError(
            f"{name} must be int (bool is not accepted); got {type(value).__name__}"
        )
    if value < 0 or value > maximum:
        raise JointDecisionIntegerError(
            f"{name} must be in [0,{maximum}]; got {value}"
        )


def _validate_string(value: object, *, name: str) -> None:
    if type(value) is not str:
        raise JointDecisionStringError(
            f"{name} must be str; got {type(value).__name__}"
        )
    if "\x00" in value:
        raise JointDecisionStringError(f"{name} must not contain NUL")
    try:
        encoded = value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise JointDecisionStringError(f"{name} is not valid UTF-8: {exc}") from exc
    if not (STRING_MIN_BYTES <= len(encoded) <= STRING_MAX_BYTES):
        raise JointDecisionStringError(
            f"{name} UTF-8 byte length must be in "
            f"[{STRING_MIN_BYTES},{STRING_MAX_BYTES}]; got {len(encoded)}"
        )


def _validate_raw_bytes(value: object, *, name: str, expected_len: int) -> None:
    if type(value) is not bytes:
        raise JointDecisionBytesError(
            f"{name} must be bytes; got {type(value).__name__}"
        )
    if len(value) != expected_len:
        raise JointDecisionBytesError(
            f"{name} must be exactly {expected_len} bytes; got {len(value)}"
        )


@dataclass(frozen=True)
class JointDecisionV1:
    """Immutable R3.2.6 §7.2 object: 14 unsigned fields plus 2 signatures."""

    decision_version: int
    decision_id: str
    activation_id: str
    activation_sequence: int
    config_version: int
    service_config_digest: bytes
    executor_config_digest: bytes
    manifest_digest: bytes
    decision_policy_id: str
    actor_id: str
    actor_key_id: str
    decider_id: str
    decider_key_id: str
    decision: int
    activation_confirmation_signature: bytes
    decision_signature: bytes

    def __post_init__(self) -> None:
        if type(self.decision_version) is not int:
            raise JointDecisionVersionError(
                "decision_version must be int (bool is not accepted); "
                f"got {type(self.decision_version).__name__}"
            )
        if self.decision_version != DECISION_VERSION_V1:
            raise JointDecisionVersionError(
                f"decision_version must equal {DECISION_VERSION_V1}; "
                f"got {self.decision_version}"
            )

        for name in (
            "decision_id",
            "activation_id",
            "decision_policy_id",
            "actor_id",
            "actor_key_id",
            "decider_id",
            "decider_key_id",
        ):
            _validate_string(getattr(self, name), name=name)

        for name in ("activation_sequence", "config_version"):
            _validate_uint(getattr(self, name), name=name, maximum=UINT64_MAX)

        for name in (
            "service_config_digest",
            "executor_config_digest",
            "manifest_digest",
        ):
            _validate_raw_bytes(getattr(self, name), name=name, expected_len=DIGEST_LEN)

        _validate_uint(self.decision, name="decision", maximum=UINT8_MAX)
        if self.decision not in VALID_DECISIONS:
            raise JointDecisionIntegerError(
                f"decision must be one of {sorted(VALID_DECISIONS)}; got {self.decision}"
            )

        _validate_raw_bytes(
            self.activation_confirmation_signature,
            name="activation_confirmation_signature",
            expected_len=SIGNATURE_LEN,
        )
        _validate_raw_bytes(
            self.decision_signature,
            name="decision_signature",
            expected_len=SIGNATURE_LEN,
        )


@dataclass(frozen=True)
class JointDecisionVerificationResult:
    """Immutable success result.

    This result is NOT a COMMIT binding proof and does NOT assert ACTIVATE.
    """

    joint_decision: JointDecisionV1
    jd_unsigned_bytes: bytes
    joint_decision_digest: bytes
    decider_key_id: str
    actor_key_id: str
    decider_public_key: bytes
    actor_public_key: bytes


def _require_decision(decision: object) -> JointDecisionV1:
    if type(decision) is not JointDecisionV1:
        raise JointDecisionFieldError(
            f"decision must be JointDecisionV1; got {type(decision).__name__}"
        )
    return JointDecisionV1(
        **{f.name: getattr(decision, f.name) for f in fields(JointDecisionV1)}
    )


# --- canonical TLV codec -------------------------------------------------------


def _encode_value(*, name: str, kind: str, value: Any) -> bytes:
    if kind == "uint8":
        return bytes([value])
    if kind == "uint64":
        return value.to_bytes(UINT64_LEN, "big")
    if kind == "utf8":
        return value.encode("utf-8")
    if kind == "raw32":
        return value
    if kind == "raw64":
        return value
    raise JointDecisionEncodingError(f"unsupported field kind {kind!r} for {name}")


def _tlv(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + len(value).to_bytes(TLV_LENGTH_LEN, "big") + value


def build_joint_decision_unsigned_bytes(decision: JointDecisionV1) -> bytes:
    """Canonical bytes for TLV fields 1..14 only; no signature fields."""
    checked = _require_decision(decision)
    chunks: list[bytes] = []
    for tag, name, kind in _UNSIGNED_SPECS:
        value = _encode_value(name=name, kind=kind, value=getattr(checked, name))
        if len(value) > 0xFFFFFFFF:
            raise JointDecisionEncodingError(f"{name} TLV value exceeds uint32 length")
        chunks.append(_tlv(tag, value))
    return b"".join(chunks)


def encode_joint_decision_v1(decision: JointDecisionV1) -> bytes:
    """Full canonical object: unsigned TLVs 1..14, then TLV 15, then TLV 16."""
    checked = _require_decision(decision)
    unsigned = build_joint_decision_unsigned_bytes(checked)
    return (
        unsigned
        + _tlv(15, checked.activation_confirmation_signature)
        + _tlv(16, checked.decision_signature)
    )


def _expected_length_ok(*, kind: str, length: int) -> bool:
    if kind == "utf8":
        return STRING_MIN_BYTES <= length <= STRING_MAX_BYTES
    if kind == "uint8":
        return length == UINT8_LEN
    if kind == "uint64":
        return length == UINT64_LEN
    if kind == "raw32":
        return length == DIGEST_LEN
    if kind == "raw64":
        return length == SIGNATURE_LEN
    return False


def _decode_value(*, name: str, kind: str, raw: bytes) -> Any:
    if kind == "utf8":
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise JointDecisionStringError(f"{name} is not valid UTF-8") from exc
        if "\x00" in text:
            raise JointDecisionStringError(f"{name} must not contain NUL")
        return text
    if kind in ("uint8", "uint64"):
        return int.from_bytes(raw, "big")
    return raw


def decode_joint_decision_v1(data: bytes) -> JointDecisionV1:
    """Strictly parse all 16 TLV fields; reject any structural deviation."""
    if type(data) is not bytes:
        raise JointDecisionEncodingError(
            f"data must be exact bytes; got {type(data).__name__}"
        )

    total = len(data)
    pos = 0
    values: dict[str, Any] = {}

    for expected_tag, name, kind in _FIELD_SPECS:
        if pos >= total:
            raise JointDecisionEncodingError(f"missing TLV tag {expected_tag}")
        actual_tag = data[pos]
        pos += 1
        if actual_tag != expected_tag:
            raise JointDecisionEncodingError(
                f"expected TLV tag {expected_tag}, got {actual_tag} at offset {pos - 1}"
            )

        if total - pos < TLV_LENGTH_LEN:
            raise JointDecisionEncodingError(
                f"truncated TLV length prefix for tag {expected_tag}"
            )
        length = int.from_bytes(data[pos : pos + TLV_LENGTH_LEN], "big")
        pos += TLV_LENGTH_LEN

        if not _expected_length_ok(kind=kind, length=length):
            raise JointDecisionEncodingError(
                f"invalid TLV length {length} for tag {expected_tag} ({name})"
            )
        if length > total - pos:
            raise JointDecisionEncodingError(
                f"truncated TLV value for tag {expected_tag}: "
                f"need {length}, have {total - pos}"
            )

        raw = data[pos : pos + length]
        pos += length
        values[name] = _decode_value(name=name, kind=kind, raw=raw)

    if pos != total:
        raise JointDecisionEncodingError(
            f"trailing data after tag 16: {total - pos} byte(s)"
        )

    parsed = JointDecisionV1(**values)
    if encode_joint_decision_v1(parsed) != data:
        raise JointDecisionEncodingError("non-canonical JointDecision encoding")
    return parsed


# --- digest and signing messages ----------------------------------------------


def compute_joint_decision_digest(decision: JointDecisionV1) -> bytes:
    """SHA-256(DOMAIN_JOINT_DECISION || jd_unsigned_bytes)."""
    checked = _require_decision(decision)
    return hashlib.sha256(
        DOMAIN_JOINT_DECISION + build_joint_decision_unsigned_bytes(checked)
    ).digest()


def _actor_confirmation_message(unsigned: bytes, decision_signature: bytes) -> bytes:
    """unsigned bytes || TLV(tag=16, len=64, value=decision_signature)."""
    return unsigned + _LEN64_TLV + decision_signature


# --- Trust Root key resolution -------------------------------------------------


def _require_snapshot(snapshot: object) -> Mapping[str, Any]:
    if type(snapshot) is not VerifiedTrustRootSnapshot:
        raise JointDecisionSnapshotRequiredError(
            f"snapshot must be VerifiedTrustRootSnapshot; got {type(snapshot).__name__}"
        )
    trust_root = snapshot.trust_root
    if not isinstance(trust_root, Mapping):
        raise JointDecisionKeyResolutionError(
            f"snapshot.trust_root must be a mapping; got {type(trust_root).__name__}"
        )
    return trust_root


def _require_table(trust_root: Mapping[str, Any], table_name: str) -> Mapping[str, Any]:
    if table_name not in trust_root:
        raise JointDecisionKeyResolutionError(
            f"verified snapshot has no {table_name} table"
        )
    table = trust_root[table_name]
    if not isinstance(table, Mapping):
        raise JointDecisionKeyResolutionError(
            f"{table_name} must be a mapping; got {type(table).__name__}"
        )
    return table


def _decode_public_key(value: Any, *, label: str) -> bytes:
    if type(value) is not str:
        raise JointDecisionPublicKeyError(
            f"{label}.public_key must be str; got {type(value).__name__}"
        )
    try:
        raw = b64decode(value)
    except (ValueError, TypeError) as exc:
        raise JointDecisionPublicKeyError(
            f"{label}.public_key is not strict Base64"
        ) from exc
    if len(raw) != PUBLIC_KEY_LEN:
        raise JointDecisionPublicKeyError(
            f"{label}.public_key must decode to exactly {PUBLIC_KEY_LEN} bytes; "
            f"got {len(raw)}"
        )
    if b64encode(raw) != value:
        raise JointDecisionPublicKeyError(
            f"{label}.public_key is not canonical Base64 (re-encode mismatch)"
        )
    return raw


def _resolve_decider_public_key(
    decision: JointDecisionV1, trust_root: Mapping[str, Any]
) -> bytes:
    table = _require_table(trust_root, "decider_keys")
    key_id = decision.decider_key_id
    if key_id not in table:
        raise JointDecisionKeyResolutionError(
            f"decider_key_id {key_id!r} not in verified decider_keys"
        )
    record = table[key_id]
    if not isinstance(record, Mapping):
        raise JointDecisionKeyResolutionError(
            f"decider_keys[{key_id!r}] must be a mapping"
        )
    if record.get("key_purpose") != DECIDER_PURPOSE:
        raise JointDecisionKeyPurposeError(
            f"decider key_purpose must be {DECIDER_PURPOSE!r}; "
            f"got {record.get('key_purpose')!r}"
        )
    if record.get("decider_id") != decision.decider_id:
        raise JointDecisionIdentityMismatchError(
            f"decider_id {decision.decider_id!r} does not match trusted record "
            f"{record.get('decider_id')!r}"
        )
    return _decode_public_key(
        record.get("public_key"), label=f"decider_keys[{key_id!r}]"
    )


def _resolve_actor_public_key(
    decision: JointDecisionV1, trust_root: Mapping[str, Any]
) -> bytes:
    table = _require_table(trust_root, "actor_keys")
    key_id = decision.actor_key_id
    if key_id not in table:
        raise JointDecisionKeyResolutionError(
            f"actor_key_id {key_id!r} not in verified actor_keys"
        )
    record = table[key_id]
    if not isinstance(record, Mapping):
        raise JointDecisionKeyResolutionError(
            f"actor_keys[{key_id!r}] must be a mapping"
        )
    if record.get("key_purpose") != ACTOR_PURPOSE:
        raise JointDecisionKeyPurposeError(
            f"actor key_purpose must be {ACTOR_PURPOSE!r}; "
            f"got {record.get('key_purpose')!r}"
        )
    if record.get("actor_id") != decision.actor_id:
        raise JointDecisionIdentityMismatchError(
            f"actor_id {decision.actor_id!r} does not match trusted record "
            f"{record.get('actor_id')!r}"
        )
    return _decode_public_key(
        record.get("public_key"), label=f"actor_keys[{key_id!r}]"
    )


def _ed25519_public_key(raw: bytes, *, label: str) -> Ed25519PublicKey:
    try:
        return Ed25519PublicKey.from_public_bytes(raw)
    except (ValueError, TypeError) as exc:
        raise JointDecisionPublicKeyError(
            f"{label} is not a valid Ed25519 public key: {exc}"
        ) from exc


# --- public entry point --------------------------------------------------------


def verify_joint_decision_v1(
    data: bytes,
    snapshot: VerifiedTrustRootSnapshot,
) -> JointDecisionVerificationResult:
    """Verify a JointDecision v1 object against a verified Trust Root snapshot.

    Fixed order:
      1. exact snapshot type;
      2. strict 16-field decode and canonical re-encode check;
      3. exact Decider key resolution, then decision_signature verification;
      4. exact Actor key resolution, then activation_confirmation_signature
         verification;
      5. digest derivation and immutable result.

    No COMMIT binding, ACTIVATE policy, revocation journal, counter state or
    CCJ parsing is performed here.
    """
    trust_root = _require_snapshot(snapshot)
    decision = decode_joint_decision_v1(data)
    unsigned = build_joint_decision_unsigned_bytes(decision)

    # B6-C stage marker: every deterministic failure of the Decider key
    # resolution / verification step carries ``verification_stage="DECIDER"``.
    # The exception class, message and verification order are unchanged.
    try:
        decider_pk = _resolve_decider_public_key(decision, trust_root)
        decider_key = _ed25519_public_key(decider_pk, label="decider public_key")
        try:
            decider_key.verify(
                decision.decision_signature, DOMAIN_JOINT_DECISION + unsigned
            )
        except InvalidSignature as exc:
            raise JointDecisionSignatureError(
                "decision_signature does not verify under DOMAIN_JOINT_DECISION"
            ) from exc
    except JointDecisionError as exc:
        exc.verification_stage = "DECIDER"
        raise

    # B6-C stage marker: every deterministic failure of the Actor key
    # resolution / verification step carries ``verification_stage="ACTOR"``.
    try:
        actor_pk = _resolve_actor_public_key(decision, trust_root)
        actor_key = _ed25519_public_key(actor_pk, label="actor public_key")
        actor_message = _actor_confirmation_message(
            unsigned, decision.decision_signature
        )
        try:
            actor_key.verify(
                decision.activation_confirmation_signature,
                DOMAIN_SIGNATURE + actor_message,
            )
        except InvalidSignature as exc:
            raise JointDecisionSignatureError(
                "activation_confirmation_signature does not verify over "
                "unsigned bytes plus field 16 TLV"
            ) from exc
    except JointDecisionError as exc:
        exc.verification_stage = "ACTOR"
        raise

    return JointDecisionVerificationResult(
        joint_decision=decision,
        jd_unsigned_bytes=unsigned,
        joint_decision_digest=compute_joint_decision_digest(decision),
        decider_key_id=decision.decider_key_id,
        actor_key_id=decision.actor_key_id,
        decider_public_key=decider_pk,
        actor_public_key=actor_pk,
    )


__all__ = [
    "DOMAIN_JOINT_DECISION",
    "DOMAIN_SIGNATURE",
    "DECISION_VERSION_V1",
    "DECISION_ACTIVATE",
    "DECISION_REJECT",
    "DECIDER_PURPOSE",
    "ACTOR_PURPOSE",
    "JointDecisionError",
    "JointDecisionFieldError",
    "JointDecisionVersionError",
    "JointDecisionIntegerError",
    "JointDecisionStringError",
    "JointDecisionBytesError",
    "JointDecisionEncodingError",
    "JointDecisionKeyResolutionError",
    "JointDecisionKeyPurposeError",
    "JointDecisionIdentityMismatchError",
    "JointDecisionPublicKeyError",
    "JointDecisionSignatureError",
    "JointDecisionSnapshotRequiredError",
    "JointDecisionV1",
    "JointDecisionVerificationResult",
    "build_joint_decision_unsigned_bytes",
    "encode_joint_decision_v1",
    "decode_joint_decision_v1",
    "compute_joint_decision_digest",
    "verify_joint_decision_v1",
]
