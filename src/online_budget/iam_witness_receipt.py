"""WitnessReceipt v2 data model, field validation, and B2 TLV codec.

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

This module implements the B1 data model plus the B2 canonical TLV encoder and
strict decoder. It does NOT generate or verify Ed25519 signatures, parse Trust
Root, integrate with CCJ, or use any cryptographic operation. Every deterministic
violation raises a fail-closed exception; no invalid field is silently coerced
or filtered.
"""

from __future__ import annotations

from dataclasses import dataclass, fields

# --- frozen constants ----------------------------------------------------------

SCHEMA_VERSION: int = 2

UINT8_MAX: int = 2**8 - 1
UINT64_MAX: int = 2**64 - 1

STRING_MIN_BYTES: int = 1
STRING_MAX_BYTES: int = 128
DIGEST_LEN: int = 32
SIGNATURE_LEN: int = 64
TLV_LENGTH_LEN: int = 4
UINT8_LEN: int = 1
UINT64_LEN: int = 8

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

# Tag 1..11 are unsigned TLVs; field 12 is a raw 64-byte signature suffix and
# deliberately has no TLV tag.
_UNSIGNED_FIELD_SPECS: tuple[tuple[int, str, str], ...] = (
    (1, "witness_receipt_version", "uint8"),
    (2, "witness_id", "utf8"),
    (3, "external_witness_id", "utf8"),
    (4, "witness_key_id", "utf8"),
    (5, "activation_id", "utf8"),
    (6, "activation_sequence", "uint64"),
    (7, "config_version", "uint64"),
    (8, "witness_counter", "uint64"),
    (9, "commit_record_digest", "raw32"),
    (10, "joint_decision_digest", "raw32"),
    (11, "witness_decision", "uint8"),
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


class WitnessReceiptEncodingError(WitnessReceiptFieldError):
    """Malformed WitnessReceipt v2 binary encoding."""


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



# --- canonical TLV encoding / strict decoding ----------------------------------


def _revalidate_receipt(receipt: object) -> WitnessReceiptV2:
    """Re-run B1 validation through construction; never mutate the input."""
    if type(receipt) is not WitnessReceiptV2:
        raise WitnessReceiptEncodingError(
            f"receipt must be WitnessReceiptV2; got {type(receipt).__name__}"
        )
    try:
        return WitnessReceiptV2(
            **{f.name: getattr(receipt, f.name) for f in fields(WitnessReceiptV2)}
        )
    except WitnessReceiptFieldError:
        raise
    except Exception as exc:  # pragma: no cover - defensive fail-closed path
        raise WitnessReceiptEncodingError(f"receipt revalidation failed: {exc}") from exc


def _encode_field_value(*, name: str, kind: str, value: object) -> bytes:
    """Encode one validated unsigned field value as raw TLV value bytes."""
    if kind == "uint8":
        # B1 validation guarantees exact int in [0, UINT8_MAX].
        return bytes([value])  # type: ignore[arg-type]
    if kind == "uint64":
        # B1 validation guarantees exact int in [0, UINT64_MAX].
        return value.to_bytes(8, "big")  # type: ignore[union-attr]
    if kind == "utf8":
        # B1 validation guarantees exact str, valid UTF-8, no NUL, 1..128 bytes.
        return value.encode("utf-8")  # type: ignore[union-attr]
    if kind == "raw32":
        # B1 validation guarantees exact bytes of length 32.
        return value  # type: ignore[return-value]
    raise WitnessReceiptEncodingError(f"unsupported field encoding kind: {kind} for {name}")


def build_unsigned_bytes(receipt: WitnessReceiptV2) -> bytes:
    """Build canonical unsigned bytes: TLV(1)||...||TLV(11), no signature."""
    checked = _revalidate_receipt(receipt)
    chunks: list[bytes] = []
    for tag, name, kind in _UNSIGNED_FIELD_SPECS:
        value_bytes = _encode_field_value(
            name=name, kind=kind, value=getattr(checked, name)
        )
        if len(value_bytes) > 0xFFFFFFFF:
            raise WitnessReceiptEncodingError(f"{name} TLV value exceeds uint32 length")
        chunks.append(
            bytes([tag]) + len(value_bytes).to_bytes(TLV_LENGTH_LEN, "big") + value_bytes
        )
    return b"".join(chunks)


def encode_receipt_v2(receipt: WitnessReceiptV2) -> bytes:
    """Build the full receipt: unsigned TLV bytes plus raw 64-byte signature."""
    checked = _revalidate_receipt(receipt)
    return build_unsigned_bytes(checked) + checked.witness_signature


def _expected_tlv_length_ok(*, kind: str, length: int) -> bool:
    if kind == "utf8":
        return STRING_MIN_BYTES <= length <= STRING_MAX_BYTES
    if kind == "uint8":
        return length == UINT8_LEN
    if kind == "uint64":
        return length == UINT64_LEN
    if kind == "raw32":
        return length == DIGEST_LEN
    return False


def _decode_field_value(*, name: str, kind: str, raw: bytes) -> object:
    if kind == "utf8":
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise WitnessReceiptStringError(f"{name} is not valid UTF-8") from exc
        if "\x00" in text:
            raise WitnessReceiptStringError(f"{name} must not contain NUL")
        return text
    if kind in ("uint8", "uint64"):
        return int.from_bytes(raw, "big")
    if kind == "raw32":
        return raw
    raise WitnessReceiptEncodingError(f"unsupported field decoding kind: {kind} for {name}")


def decode_receipt_v2(data: bytes) -> WitnessReceiptV2:
    """Strictly parse a full v2 receipt; fail closed on any structural deviation."""
    if type(data) is not bytes:
        raise WitnessReceiptEncodingError(
            f"data must be exact bytes; got {type(data).__name__}"
        )

    total = len(data)
    pos = 0
    values: dict[str, object] = {}

    for expected_tag, name, kind in _UNSIGNED_FIELD_SPECS:
        if pos >= total:
            raise WitnessReceiptEncodingError(f"missing TLV tag {expected_tag}")
        actual_tag = data[pos]
        pos += 1
        if actual_tag != expected_tag:
            raise WitnessReceiptEncodingError(
                f"expected TLV tag {expected_tag}, got {actual_tag} at offset {pos - 1}"
            )

        if total - pos < TLV_LENGTH_LEN:
            raise WitnessReceiptEncodingError(
                f"truncated TLV length prefix for tag {expected_tag}"
            )
        length = int.from_bytes(data[pos : pos + TLV_LENGTH_LEN], "big")
        pos += TLV_LENGTH_LEN

        # Check field bounds and real remaining input before extracting any value.
        if not _expected_tlv_length_ok(kind=kind, length=length):
            raise WitnessReceiptEncodingError(
                f"invalid TLV length {length} for tag {expected_tag} ({name})"
            )
        if length > total - pos:
            raise WitnessReceiptEncodingError(
                f"truncated TLV value for tag {expected_tag}: need {length}, have {total - pos}"
            )

        raw = data[pos : pos + length]
        pos += length
        values[name] = _decode_field_value(name=name, kind=kind, raw=raw)

    remaining = total - pos
    if remaining != SIGNATURE_LEN:
        raise WitnessReceiptEncodingError(
            f"signature suffix must be exactly {SIGNATURE_LEN} bytes; got {remaining}"
        )
    values["witness_signature"] = data[pos:total]

    # B1 validation still applies to decoded values (e.g. version == 2).
    return WitnessReceiptV2(**values)  # type: ignore[arg-type]


__all__ = [
    "SCHEMA_VERSION",
    "UINT8_MAX",
    "UINT64_MAX",
    "STRING_MIN_BYTES",
    "STRING_MAX_BYTES",
    "DIGEST_LEN",
    "SIGNATURE_LEN",
    "TLV_LENGTH_LEN",
    "WitnessReceiptFieldError",
    "WitnessReceiptVersionError",
    "WitnessReceiptStringError",
    "WitnessReceiptIntegerError",
    "WitnessReceiptBytesError",
    "WitnessReceiptEncodingError",
    "WitnessReceiptV2",
    "build_unsigned_bytes",
    "encode_receipt_v2",
    "decode_receipt_v2",
]
