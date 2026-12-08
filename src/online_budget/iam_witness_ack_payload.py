"""WITNESS_ACK Envelope v1 strict decoder (payload layer only).

Frozen / approved sources:

* D2-AUTH-001 (``2026-12-07``) approves the independent payload domain
  ``IAM2-WITNESS-ACK-PAYLOAD-v1\\0`` (28B) for ``(0x0002, 2)`` and the
  Envelope v1 encoding with the allowed version set ``{1}``.
* I1.0-WITNESS-ACK-PROTOCOL-CLOSURE.md §4.2 / §4.3 fix the field layout:
  ``u16BE envelope_version``, ``u32BE receipt_v2_length``, the complete
  Receipt v2 encoding, then mirror TLVs ``20 -> 21 -> 22`` where tag 20 is a
  1-128 byte UTF-8 ``external_witness_id``, tag 21 is a ``u64BE``
  ``witness_counter`` with a length prefix of exactly 8, and tag 22 is a
  raw32 ``confirmed_record_digest``.

This module decodes only the payload bytes handed in by the CCJ frame layer.
It deliberately does NOT parse CCJ frames, verify ``payload_digest``, verify
Writer or Witness signatures, compare mirror fields against Receipt v2 fields
(nine-step steps 7-9), advance a witness counter, or touch any persistent
state. Mirror values are extracted verbatim; equality with Receipt v2 fields
belongs to a later validation stage.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final

from online_budget.iam_witness_receipt import (
    DIGEST_LEN,
    STRING_MAX_BYTES,
    STRING_MIN_BYTES,
    UINT64_LEN,
    WitnessReceiptFieldError,
    WitnessReceiptV2,
    decode_receipt_v2,
)

__all__ = [
    "ENVELOPE_VERSION_V1",
    "ALLOWED_ENVELOPE_VERSIONS",
    "MIRROR_TAG_EXTERNAL_WITNESS_ID",
    "MIRROR_TAG_WITNESS_COUNTER",
    "MIRROR_TAG_CONFIRMED_RECORD_DIGEST",
    "WitnessAckPayloadError",
    "WitnessAckEnvelopeVersionError",
    "WitnessAckEnvelopeTruncated",
    "WitnessAckEnvelopeTrailingBytes",
    "WitnessAckFieldUnknownTag",
    "WitnessAckFieldDuplicateTag",
    "WitnessAckFieldOrderError",
    "WitnessAckFieldLengthError",
    "WitnessAckFieldEncodingError",
    "WitnessAckEnvelopeV1",
    "decode_witness_ack_envelope_v1",
]

ENVELOPE_VERSION_V1: Final[int] = 1
ALLOWED_ENVELOPE_VERSIONS: Final[frozenset[int]] = frozenset({ENVELOPE_VERSION_V1})

MIRROR_TAG_EXTERNAL_WITNESS_ID: Final[int] = 20
MIRROR_TAG_WITNESS_COUNTER: Final[int] = 21
MIRROR_TAG_CONFIRMED_RECORD_DIGEST: Final[int] = 22

ENVELOPE_VERSION_LEN: Final[int] = 2
RECEIPT_LENGTH_LEN: Final[int] = 4
TLV_LENGTH_LEN: Final[int] = 4

_MIRROR_TAGS: Final[tuple[int, ...]] = (
    MIRROR_TAG_EXTERNAL_WITNESS_ID,
    MIRROR_TAG_WITNESS_COUNTER,
    MIRROR_TAG_CONFIRMED_RECORD_DIGEST,
)


class WitnessAckPayloadError(ValueError):
    """Base class for every fail-closed WITNESS_ACK payload decode failure."""

    code = "WITNESS_ACK_PAYLOAD_ERROR"

    def __init__(self, message: str, *, offset: int | None = None) -> None:
        self.offset = offset
        location = "" if offset is None else f" at offset={offset}"
        super().__init__(f"{self.code}{location}: {message}")


class WitnessAckEnvelopeVersionError(WitnessAckPayloadError):
    """The envelope version is outside the approved set ``{1}``."""

    code = "WITNESS_ENVELOPE_UNSUPPORTED_VERSION"


class WitnessAckEnvelopeTruncated(WitnessAckPayloadError):
    """Declared bytes (or a required field) are missing from the payload."""

    code = "WITNESS_ENVELOPE_TRUNCATED"


class WitnessAckEnvelopeTrailingBytes(WitnessAckPayloadError):
    """Bytes remain after the complete Envelope v1 structure."""

    code = "WITNESS_ENVELOPE_TRAILING_BYTES"


class WitnessAckFieldUnknownTag(WitnessAckPayloadError):
    """A mirror tag outside the approved 20/21/22 set was encountered."""

    code = "WITNESS_PAYLOAD_FIELD_UNKNOWN_TAG"


class WitnessAckFieldDuplicateTag(WitnessAckPayloadError):
    """A mirror tag appeared more than once."""

    code = "WITNESS_PAYLOAD_FIELD_DUPLICATE_TAG"


class WitnessAckFieldOrderError(WitnessAckPayloadError):
    """Mirror tags were not encoded in the canonical 20 -> 21 -> 22 order."""

    code = "WITNESS_PAYLOAD_FIELD_ORDER_INVALID"


class WitnessAckFieldLengthError(WitnessAckPayloadError):
    """A mirror TLV length violates its approved fixed or bounded length."""

    code = "WITNESS_PAYLOAD_FIELD_LENGTH_INVALID"


class WitnessAckFieldEncodingError(WitnessAckPayloadError):
    """A field value (or the embedded Receipt v2) violates its encoding rules."""

    code = "WITNESS_PAYLOAD_FIELD_ENCODING_INVALID"


@dataclass(frozen=True)
class WitnessAckEnvelopeV1:
    """Immutable Envelope v1 decode result with the original Receipt bytes.

    ``receipt_bytes`` is kept verbatim for later evidence binding. The three
    ``mirror_*`` values are the outer TLV values exactly as encoded; their
    equality with ``receipt`` fields is a later validation step.
    """

    envelope_version: int
    receipt_length: int
    receipt_bytes: bytes
    receipt: WitnessReceiptV2
    mirror_external_witness_id: str
    mirror_witness_counter: int
    mirror_confirmed_record_digest: bytes


def _tag_error(
    *,
    actual_tag: int,
    expected_tag: int,
    seen_tags: frozenset[int],
    offset: int,
) -> WitnessAckPayloadError:
    if actual_tag in seen_tags:
        return WitnessAckFieldDuplicateTag(f"tag {actual_tag} appeared twice", offset=offset)
    if actual_tag in _MIRROR_TAGS:
        return WitnessAckFieldOrderError(
            f"expected tag {expected_tag}, got tag {actual_tag}", offset=offset
        )
    return WitnessAckFieldUnknownTag(
        f"unknown mirror tag {actual_tag} (expected tag {expected_tag})", offset=offset
    )


def decode_witness_ack_envelope_v1(payload: bytes) -> WitnessAckEnvelopeV1:
    """Strictly decode one WITNESS_ACK Envelope v1 payload.

    Fail-closed on: non-bytes input, unknown envelope version, truncated
    header/Receipt/mirror TLVs, malformed embedded Receipt v2, unknown,
    duplicate or reordered mirror tags, invalid mirror lengths/encodings, and
    trailing bytes after tag 22.
    """
    if type(payload) is not bytes:
        raise WitnessAckPayloadError(
            f"payload must be exact bytes; got {type(payload).__name__}"
        )

    total = len(payload)
    if total < ENVELOPE_VERSION_LEN:
        raise WitnessAckEnvelopeTruncated(
            f"payload length {total} is shorter than envelope_version",
            offset=0,
        )

    envelope_version = int.from_bytes(payload[0:ENVELOPE_VERSION_LEN], "big")
    if envelope_version not in ALLOWED_ENVELOPE_VERSIONS:
        raise WitnessAckEnvelopeVersionError(
            f"envelope_version={envelope_version}", offset=0
        )

    if total < ENVELOPE_VERSION_LEN + RECEIPT_LENGTH_LEN:
        raise WitnessAckEnvelopeTruncated(
            "payload is shorter than receipt_v2_length", offset=ENVELOPE_VERSION_LEN
        )

    receipt_length = int.from_bytes(
        payload[ENVELOPE_VERSION_LEN : ENVELOPE_VERSION_LEN + RECEIPT_LENGTH_LEN], "big"
    )
    receipt_start = ENVELOPE_VERSION_LEN + RECEIPT_LENGTH_LEN
    receipt_end = receipt_start + receipt_length
    if receipt_end > total:
        raise WitnessAckEnvelopeTruncated(
            f"receipt_v2_length={receipt_length} exceeds remaining "
            f"{total - receipt_start} bytes",
            offset=ENVELOPE_VERSION_LEN,
        )

    receipt_bytes = payload[receipt_start:receipt_end]
    try:
        receipt = decode_receipt_v2(receipt_bytes)
    except WitnessReceiptFieldError as exc:
        raise WitnessAckFieldEncodingError(
            f"embedded Receipt v2 decode failed: {exc}", offset=receipt_start
        ) from exc

    pos = receipt_end
    seen_tags: set[int] = set()
    mirror_external_witness_id: str | None = None
    mirror_witness_counter: int | None = None
    mirror_confirmed_record_digest: bytes | None = None

    for expected_tag in _MIRROR_TAGS:
        if pos >= total:
            raise WitnessAckEnvelopeTruncated(
                f"missing mirror tag {expected_tag}", offset=pos
            )
        actual_tag = payload[pos]
        if actual_tag != expected_tag:
            raise _tag_error(
                actual_tag=actual_tag,
                expected_tag=expected_tag,
                seen_tags=frozenset(seen_tags),
                offset=pos,
            )
        seen_tags.add(actual_tag)
        pos += 1

        if total - pos < TLV_LENGTH_LEN:
            raise WitnessAckEnvelopeTruncated(
                f"truncated TLV length prefix for tag {actual_tag}", offset=pos
            )
        value_length = int.from_bytes(payload[pos : pos + TLV_LENGTH_LEN], "big")
        pos += TLV_LENGTH_LEN

        if value_length > total - pos:
            raise WitnessAckEnvelopeTruncated(
                f"tag {actual_tag} declares {value_length} value bytes, only "
                f"{total - pos} remain",
                offset=pos,
            )
        value = payload[pos : pos + value_length]
        pos += value_length

        if actual_tag == MIRROR_TAG_EXTERNAL_WITNESS_ID:
            if not (STRING_MIN_BYTES <= value_length <= STRING_MAX_BYTES):
                raise WitnessAckFieldLengthError(
                    f"external_witness_id length {value_length} is outside "
                    f"[{STRING_MIN_BYTES},{STRING_MAX_BYTES}]",
                    offset=pos - value_length,
                )
            try:
                text = value.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise WitnessAckFieldEncodingError(
                    "external_witness_id is not valid UTF-8",
                    offset=pos - value_length,
                ) from exc
            if "\x00" in text:
                raise WitnessAckFieldEncodingError(
                    "external_witness_id must not contain NUL",
                    offset=pos - value_length,
                )
            mirror_external_witness_id = text
        elif actual_tag == MIRROR_TAG_WITNESS_COUNTER:
            if value_length != UINT64_LEN:
                raise WitnessAckFieldLengthError(
                    f"witness_counter length must be {UINT64_LEN}; got {value_length}",
                    offset=pos - value_length,
                )
            mirror_witness_counter = int.from_bytes(value, "big")
        else:  # MIRROR_TAG_CONFIRMED_RECORD_DIGEST
            if value_length != DIGEST_LEN:
                raise WitnessAckFieldLengthError(
                    f"confirmed_record_digest length must be {DIGEST_LEN}; "
                    f"got {value_length}",
                    offset=pos - value_length,
                )
            mirror_confirmed_record_digest = value

    if pos != total:
        raise WitnessAckEnvelopeTrailingBytes(
            f"{total - pos} trailing bytes after tag {MIRROR_TAG_CONFIRMED_RECORD_DIGEST}",
            offset=pos,
        )

    # The loop above always populates all three mirrors on success.
    assert mirror_external_witness_id is not None
    assert mirror_witness_counter is not None
    assert mirror_confirmed_record_digest is not None

    return WitnessAckEnvelopeV1(
        envelope_version=envelope_version,
        receipt_length=receipt_length,
        receipt_bytes=receipt_bytes,
        receipt=receipt,
        mirror_external_witness_id=mirror_external_witness_id,
        mirror_witness_counter=mirror_witness_counter,
        mirror_confirmed_record_digest=mirror_confirmed_record_digest,
    )
