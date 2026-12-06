"""WitnessReceipt v2 data structure and field-level validation (B1).

Scope / frozen protocol sources:

* R3.2.6 §6.2 / R3.2.9 §6.2 - WitnessReceipt logical structure: 12 fields,
  11 unsigned + 1 signature; field order 1..12; four opaque UTF-8 strings
  (1-128 bytes, no NUL); three uint64 fields; two raw32 digests; one uint8
  decision; one Ed25519 raw64 signature that does NOT enter unsigned bytes.
* MVP-02-00 (R1) - uint64 semantics: ``int`` but never ``bool``, 0..2**64-1.
* B1 task package - Schema Version fixed to 2. The historical R3.2.x field
  table lists ``witness_receipt_version = 1``; this v2 data model freezes it
  to 2 as directed by the task package. ``witness_decision`` is kept as a
  plain uint8 here: although R3.2.6 §6.2 names 1=CONFIRMED / 2=DISPUTED,
  B1 deliberately does NOT freeze enum semantics (deferred to a later stage).

This module implements ONLY the data model and field-level validation. It
does NOT implement a TLV encoder/decoder, Ed25519 verification, Trust Root
parsing, CCJ integration, or any signature/cryptographic operation. Every
deterministic violation raises a fail-closed exception; no invalid field is
silently coerced or filtered.
"""

from __future__ import annotations

from dataclasses import dataclass

# --- frozen constants ----------------------------------------------------------

SCHEMA_VERSION: int = 2

UINT8_MAX: int = 2**8 - 1
UINT64_MAX: int = 2**64 - 1

STRING_MIN_BYTES: int = 1
STRING_MAX_BYTES: int = 128
DIGEST_LEN: int = 32
SIGNATURE_LEN: int = 64

WITNESS_STRING_FIELDS: tuple[str, ...] = (
    "witness_id",
    "external_witness_id",
    "witness_key_id",
    "activation_id",
)
UINT64_FIELDS: tuple[str, ...] = (
    "activation_sequence",
    "config_version",
    "witness_counter",
)
DIGEST_FIELDS: tuple[str, ...] = (
    "commit_record_digest",
    "joint_decision_digest",
)


# --- fail-closed error taxonomy ------------------------------------------------


class WitnessReceiptFieldError(ValueError):
    """Base class for every deterministic v2 field validation failure."""


class WitnessReceiptVersionError(WitnessReceiptFieldError):
    """Schema version is not exactly 2."""


class WitnessReceiptStringError(WitnessReceiptFieldError):
    """A UTF-8 string field violates type / length / NUL rules."""


class WitnessReceiptIntegerError(WitnessReceiptFieldError):
    """A uint8/uint64 field is bool, not int, negative, or out of range."""


class WitnessReceiptBytesError(WitnessReceiptFieldError):
    """A raw digest or signature field violates type / length rules."""


# --- field validation helpers --------------------------------------------------


def _validate_uint(value: object, *, name: str, maximum: int, cls: type = WitnessReceiptIntegerError) -> None:
    """Validate an unsigned integer without accepting ``bool``.

    ``isinstance(True, int)`` is True in Python; exact-type checking is used
    so that True/False can never pass as a legitimate uint8/uint64 value.
    """
    if type(value) is not int:
        raise cls(f"{name} must be int (bool is not accepted); got {type(value).__name__}")
    if value < 0:
        raise cls(f"{name} must be >= 0; got {value}")
    if value > maximum:
        raise cls(f"{name} must be <= {maximum}; got {value}")


def _validate_string(value: object, *, name: str) -> None:
    """Validate an opaque UTF-8 string: exact str, 1-128 UTF-8 bytes, no NUL."""
    if type(value) is not str:
        raise WitnessReceiptStringError(f"{name} must be str; got {type(value).__name__}")
    if "\x00" in value:
        raise WitnessReceiptStringError(f"{name} must not contain NUL")
    try:
        encoded = value.encode("utf-8")
    except UnicodeEncodeError as exc:
        # str.encode('utf-8') can only fail on lone surrogates; fail closed.
        raise WitnessReceiptStringError(f"{name} is not valid UTF-8: {exc}") from exc
    if not (STRING_MIN_BYTES <= len(encoded) <= STRING_MAX_BYTES):
        raise WitnessReceiptStringError(
            f"{name} UTF-8 byte length must be in "
            f"[{STRING_MIN_BYTES},{STRING_MAX_BYTES}]; got {len(encoded)}"
        )


def _validate_raw_bytes(value: object, *, name: str, expected_len: int) -> None:
    """Validate a fixed-width raw field as exact ``bytes`` of expected length."""
    if type(value) is not bytes:
        raise WitnessReceiptBytesError(f"{name} must be bytes; got {type(value).__name__}")
    if len(value) != expected_len:
        raise WitnessReceiptBytesError(
            f"{name} must be exactly {expected_len} bytes; got {len(value)}"
        )


# --- data model ----------------------------------------------------------------


@dataclass(frozen=True)
class WitnessReceiptV2:
    """WitnessReceipt v2: immutable data structure with field-level validation.

    Field order matches R3.2.6 §6.2 (1..12). Validation runs at construction
    time in ``__post_init__``; any violation raises a fail-closed exception.
    No TLV, signature, or CCJ behaviour is implemented here.
    """

    witness_receipt_version: int
    witness_id: str
    external_witness_id: str
    witness_key_id: str
    activation_id: str
    activation_sequence: int
    config_version: int
    witness_counter: int
    commit_record_digest: bytes
    joint_decision_digest: bytes
    witness_decision: int
    witness_signature: bytes

    def __post_init__(self) -> None:
        # Field 1: version must be exactly 2 (B1 Schema Version).
        if type(self.witness_receipt_version) is not int:
            raise WitnessReceiptVersionError(
                "witness_receipt_version must be int (bool is not accepted); "
                f"got {type(self.witness_receipt_version).__name__}"
            )
        if self.witness_receipt_version != SCHEMA_VERSION:
            raise WitnessReceiptVersionError(
                f"witness_receipt_version must equal {SCHEMA_VERSION}; "
                f"got {self.witness_receipt_version}"
            )

        # Fields 2-5: opaque UTF-8 strings.
        for name in WITNESS_STRING_FIELDS:
            _validate_string(getattr(self, name), name=name)

        # Fields 6-8: uint64.
        for name in UINT64_FIELDS:
            _validate_uint(getattr(self, name), name=name, maximum=UINT64_MAX)

        # Fields 9-10: raw32 digests.
        for name in DIGEST_FIELDS:
            _validate_raw_bytes(getattr(self, name), name=name, expected_len=DIGEST_LEN)

        # Field 11: uint8 decision (enum semantics intentionally not frozen).
        _validate_uint(self.witness_decision, name="witness_decision", maximum=UINT8_MAX)

        # Field 12: raw64 signature (cryptographic verification deferred).
        _validate_raw_bytes(
            self.witness_signature, name="witness_signature", expected_len=SIGNATURE_LEN
        )


__all__ = [
    "SCHEMA_VERSION",
    "UINT8_MAX",
    "UINT64_MAX",
    "STRING_MIN_BYTES",
    "STRING_MAX_BYTES",
    "DIGEST_LEN",
    "SIGNATURE_LEN",
    "WitnessReceiptFieldError",
    "WitnessReceiptVersionError",
    "WitnessReceiptStringError",
    "WitnessReceiptIntegerError",
    "WitnessReceiptBytesError",
    "WitnessReceiptV2",
]
