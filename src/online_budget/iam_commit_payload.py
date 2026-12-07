"""COMMIT v1 strict TLV payload decoder (Stage B / B6-C).

This module performs only the physical payload parsing and independent field
encoding validation defined by DEC02 REV2 \u00a79 (Layer 1 / Layer 2 plus the
canonical tag-order check).  It does NOT verify the embedded JointDecision,
does NOT bind COMMIT fields to a JointDecision, and does NOT produce any final
recovery verdict such as ``VALID_COMMIT_PRESENT`` or ``COMMIT_PRECHECK``.

The wire format is fixed::

    tag(uint8) || length(uint32 BE) || value

with tags 1..13 each appearing exactly once.  Tag 7 carries the complete
JointDecision bytes verbatim.  Tag 12 (``revocation_epoch``) must be physically
present as 8 bytes; a missing tag is never interpreted as a default zero.
"""

from __future__ import annotations

from dataclasses import dataclass

# --- frozen wire constants -----------------------------------------------------

DOMAIN_PAYLOAD: bytes = b"IAM2-PAYLOAD-v1\x00"

COMMIT_FRAME_VERSION: int = 0x0002
COMMIT_FRAME_TYPE: int = 1

MAX_PAYLOAD_LENGTH: int = 1_048_383
MAX_JD_LENGTH: int = 1218

TLV_LENGTH_BYTES: int = 4
TAG_COUNT: int = 13

UINT8_LEN: int = 1
UINT64_LEN: int = 8
INT64_LEN: int = 8
DIGEST_LEN: int = 32
ACTIVATION_ID_MIN_BYTES: int = 1
ACTIVATION_ID_MAX_BYTES: int = 128
DURABILITY_LEVEL_MAX: int = 4

# --- primary error classes (mutually exclusive) -------------------------------

PAYLOAD_STRUCTURE: str = "PAYLOAD_STRUCTURE"
PAYLOAD_FIELD_ENCODING: str = "PAYLOAD_FIELD_ENCODING"
PAYLOAD_CANONICAL: str = "PAYLOAD_CANONICAL"
PAYLOAD_SEMANTIC: str = "PAYLOAD_SEMANTIC"

# Diagnostic labels (informational only; not additional primary error classes).
DIAG_EMPTY_PAYLOAD = "EMPTY_PAYLOAD"
DIAG_PAYLOAD_TOO_LARGE = "PAYLOAD_TOO_LARGE"
DIAG_TRUNCATED_TLV_HEADER = "TRUNCATED_TLV_HEADER"
DIAG_LENGTH_EXCEEDS_REMAINING = "LENGTH_EXCEEDS_REMAINING"
DIAG_UNKNOWN_TAG = "UNKNOWN_TAG"
DIAG_DUPLICATE_TAG = "DUPLICATE_TAG"
DIAG_MISSING_REQUIRED_TAG = "MISSING_REQUIRED_TAG"
DIAG_TRAILING_BYTES = "TRAILING_BYTES"
DIAG_FIXED_LENGTH_MISMATCH = "FIXED_LENGTH_MISMATCH"
DIAG_INVALID_UTF8 = "INVALID_UTF8"
DIAG_INTEGER_ENCODING_LENGTH = "INTEGER_ENCODING_LENGTH"
DIAG_ENUM_OUT_OF_RANGE = "ENUM_OUT_OF_RANGE"
DIAG_JD_LENGTH_OUT_OF_RANGE = "JD_LENGTH_OUT_OF_RANGE"
DIAG_ACTIVATION_ID_LENGTH = "ACTIVATION_ID_LENGTH_OUT_OF_RANGE"
DIAG_FORBIDDEN_NUL = "FORBIDDEN_NUL"
DIAG_NON_CANONICAL_TAG_ORDER = "NON_CANONICAL_TAG_ORDER"


class CommitPayloadDecodeError(ValueError):
    """A deterministic COMMIT payload decoding failure.

    ``code`` is one of the four mutually exclusive primary classes;
    ``diagnostic_code`` is an informational label for logs and assertions.
    """

    def __init__(self, code: str, diagnostic_code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.diagnostic_code = diagnostic_code
        self.message = message


@dataclass(frozen=True)
class CommitPayloadV1:
    """Immutable result of a strict COMMIT v1 payload decode.

    Digest fields are raw 32 bytes.  ``joint_decision_bytes`` preserves the
    complete tag-7 value verbatim (no re-encoding, reordering or signing).
    """

    activation_id: str
    activation_sequence: int
    config_version: int
    service_config_digest: bytes
    executor_config_digest: bytes
    manifest_digest: bytes
    joint_decision_bytes: bytes
    decided_by: str
    key_id: str
    not_before: int
    expiry: int
    revocation_epoch: int
    durability_level: int


# (tag, field name, expected kind) -- canonical order is exactly 1..13.
_FIELD_SPECS: tuple[tuple[int, str, str], ...] = (
    (1, "activation_id", "utf8"),
    (2, "activation_sequence", "uint64"),
    (3, "config_version", "uint64"),
    (4, "service_config_digest", "raw32"),
    (5, "executor_config_digest", "raw32"),
    (6, "manifest_digest", "raw32"),
    (7, "joint_decision_bytes", "jd"),
    (8, "decided_by", "utf8_nul_forbidden"),
    (9, "key_id", "utf8_nul_forbidden"),
    (10, "not_before", "int64"),
    (11, "expiry", "int64"),
    (12, "revocation_epoch", "uint64"),
    (13, "durability_level", "uint8"),
)


def _structure(diagnostic: str, message: str) -> CommitPayloadDecodeError:
    return CommitPayloadDecodeError(PAYLOAD_STRUCTURE, diagnostic, message)


def _field_encoding(diagnostic: str, message: str) -> CommitPayloadDecodeError:
    return CommitPayloadDecodeError(PAYLOAD_FIELD_ENCODING, diagnostic, message)


def _scan_tlv(data: bytes) -> tuple[dict[int, bytes], list[int]]:
    """Layer 1: parse every TLV, collect values and the observed tag sequence.

    Structural errors return immediately; canonical order is NOT judged here.
    """
    total = len(data)
    if total == 0:
        raise _structure(DIAG_EMPTY_PAYLOAD, "empty COMMIT payload")
    if total > MAX_PAYLOAD_LENGTH:
        raise _structure(
            DIAG_PAYLOAD_TOO_LARGE,
            f"payload length {total} exceeds {MAX_PAYLOAD_LENGTH}",
        )

    values: dict[int, bytes] = {}
    tag_sequence: list[int] = []
    pos = 0
    while pos < total:
        remaining = total - pos
        if remaining < 1 + TLV_LENGTH_BYTES:
            if len(values) == TAG_COUNT:
                raise _structure(
                    DIAG_TRAILING_BYTES,
                    f"{remaining} trailing byte(s) after all required tags",
                )
            raise _structure(
                DIAG_TRUNCATED_TLV_HEADER,
                f"truncated TLV header at offset {pos}: {remaining} byte(s) left",
            )

        tag = data[pos]
        pos += 1
        if tag < 1 or tag > TAG_COUNT:
            raise _structure(DIAG_UNKNOWN_TAG, f"unknown TLV tag {tag}")
        if tag in values:
            raise _structure(DIAG_DUPLICATE_TAG, f"duplicate TLV tag {tag}")

        length = int.from_bytes(data[pos : pos + TLV_LENGTH_BYTES], "big")
        pos += TLV_LENGTH_BYTES
        if length > total - pos:
            raise _structure(
                DIAG_LENGTH_EXCEEDS_REMAINING,
                f"tag {tag} length {length} exceeds remaining {total - pos}",
            )

        values[tag] = data[pos : pos + length]
        tag_sequence.append(tag)
        pos += length

    missing = [tag for tag in range(1, TAG_COUNT + 1) if tag not in values]
    if missing:
        raise _structure(
            DIAG_MISSING_REQUIRED_TAG,
            f"missing required TLV tag(s): {missing}",
        )
    return values, tag_sequence


def _decode_utf8(raw: bytes, *, name: str, forbid_nul: bool) -> str:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise _field_encoding(
            DIAG_INVALID_UTF8, f"{name} is not valid UTF-8"
        ) from exc
    if forbid_nul and "\x00" in text:
        raise _field_encoding(DIAG_FORBIDDEN_NUL, f"{name} must not contain NUL")
    return text


def _decode_fields(values: dict[int, bytes]) -> CommitPayloadV1:
    """Layer 2: independent per-field encoding and value-range checks."""
    decoded: dict[str, object] = {}

    for tag, name, kind in _FIELD_SPECS:
        raw = values[tag]
        length = len(raw)

        if kind in ("uint64", "int64"):
            expected = UINT64_LEN if kind == "uint64" else INT64_LEN
            if length != expected:
                raise _field_encoding(
                    DIAG_INTEGER_ENCODING_LENGTH,
                    f"tag {tag} {name} must be exactly {expected} bytes; got {length}",
                )
            decoded[name] = int.from_bytes(raw, "big", signed=(kind == "int64"))
        elif kind == "raw32":
            if length != DIGEST_LEN:
                raise _field_encoding(
                    DIAG_FIXED_LENGTH_MISMATCH,
                    f"tag {tag} {name} must be exactly {DIGEST_LEN} bytes; got {length}",
                )
            decoded[name] = raw
        elif kind == "jd":
            if length < 1 or length > MAX_JD_LENGTH:
                raise _field_encoding(
                    DIAG_JD_LENGTH_OUT_OF_RANGE,
                    f"tag {tag} {name} length {length} outside [1,{MAX_JD_LENGTH}]",
                )
            decoded[name] = raw
        elif kind == "uint8":
            if length != UINT8_LEN:
                raise _field_encoding(
                    DIAG_FIXED_LENGTH_MISMATCH,
                    f"tag {tag} {name} must be exactly 1 byte; got {length}",
                )
            value = raw[0]
            if value > DURABILITY_LEVEL_MAX:
                raise _field_encoding(
                    DIAG_ENUM_OUT_OF_RANGE,
                    f"tag {tag} {name} {value} outside [0,{DURABILITY_LEVEL_MAX}]",
                )
            decoded[name] = value
        elif kind in ("utf8", "utf8_nul_forbidden"):
            text = _decode_utf8(raw, name=name, forbid_nul=(kind == "utf8_nul_forbidden"))
            if kind == "utf8":
                encoded_len = len(raw)
                if not (ACTIVATION_ID_MIN_BYTES <= encoded_len <= ACTIVATION_ID_MAX_BYTES):
                    raise _field_encoding(
                        DIAG_ACTIVATION_ID_LENGTH,
                        f"tag {tag} {name} UTF-8 length {encoded_len} outside "
                        f"[{ACTIVATION_ID_MIN_BYTES},{ACTIVATION_ID_MAX_BYTES}]",
                    )
            else:
                # decided_by / key_id: non-empty, NUL-free, no arbitrary 128B cap.
                if len(raw) == 0:
                    raise _field_encoding(
                        DIAG_INVALID_UTF8, f"tag {tag} {name} must not be empty"
                    )
            decoded[name] = text
        else:  # pragma: no cover - all kinds are covered above
            raise AssertionError(f"unhandled field kind {kind!r}")

    return CommitPayloadV1(
        activation_id=str(decoded["activation_id"]),
        activation_sequence=int(decoded["activation_sequence"]),
        config_version=int(decoded["config_version"]),
        service_config_digest=bytes(decoded["service_config_digest"]),  # type: ignore[arg-type]
        executor_config_digest=bytes(decoded["executor_config_digest"]),  # type: ignore[arg-type]
        manifest_digest=bytes(decoded["manifest_digest"]),  # type: ignore[arg-type]
        joint_decision_bytes=bytes(decoded["joint_decision_bytes"]),  # type: ignore[arg-type]
        decided_by=str(decoded["decided_by"]),
        key_id=str(decoded["key_id"]),
        not_before=int(decoded["not_before"]),
        expiry=int(decoded["expiry"]),
        revocation_epoch=int(decoded["revocation_epoch"]),
        durability_level=int(decoded["durability_level"]),
    )


def decode_commit_payload(payload: bytes) -> CommitPayloadV1:
    """Strictly decode a COMMIT v1 payload into an immutable value object.

    Error priority (first failing layer wins):

    1. ``PAYLOAD_STRUCTURE`` -- TLV framing, unknown/duplicate/missing tags,
       trailing bytes, payload size.
    2. ``PAYLOAD_FIELD_ENCODING`` -- per-field length, UTF-8, integer width,
       enum range, tag-7 length.
    3. ``PAYLOAD_CANONICAL`` -- tag sequence must be exactly 1..13.

    No JointDecision verification, semantic binding or final verdict occurs.
    """
    if type(payload) is not bytes:
        raise _structure(DIAG_EMPTY_PAYLOAD, "payload must be exact bytes")
    values, tag_sequence = _scan_tlv(payload)
    result = _decode_fields(values)
    if tag_sequence != list(range(1, TAG_COUNT + 1)):
        raise CommitPayloadDecodeError(
            PAYLOAD_CANONICAL,
            DIAG_NON_CANONICAL_TAG_ORDER,
            f"TLV tags must be in canonical order 1..13; got {tag_sequence}",
        )
    return result


__all__ = [
    "DOMAIN_PAYLOAD",
    "COMMIT_FRAME_VERSION",
    "COMMIT_FRAME_TYPE",
    "MAX_PAYLOAD_LENGTH",
    "MAX_JD_LENGTH",
    "PAYLOAD_STRUCTURE",
    "PAYLOAD_FIELD_ENCODING",
    "PAYLOAD_CANONICAL",
    "PAYLOAD_SEMANTIC",
    "CommitPayloadDecodeError",
    "CommitPayloadV1",
    "decode_commit_payload",
]
