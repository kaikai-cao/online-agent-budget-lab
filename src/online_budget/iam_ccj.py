"""Isolated IAM Configuration Commit Journal (CCJ) parser and candidate scan.

MVP-01 scope:
  * strict physical frame parsing only;
  * basic current-prefix structure checks;
  * COMMIT_CANDIDATE_SCAN with four candidate states.

This module intentionally does NOT:
  * verify Writer frame signatures or any inner signature;
  * verify Trust Root / Bootstrap Anchor;
  * decide whether a COMMIT is valid;
  * read BEJ, IS, ES, ECLS, or any SQLite store;
  * modify the existing BEJ ``journal.py`` implementation.

Frozen encoding inherited from R3.2.3 §3.3 / R3.2.4 §5 / R3.2.9 §10:
  header = magic(4) + version(uint16BE) + type(uint8) + header_length(uint16BE)
           + record_length(uint32BE) + sequence(uint64BE)
           + previous_record_digest(raw32) + payload_length(uint32BE)
  header_length == 57; record_length == 193 + payload_length;
  MAX_RECORD_LEN == 1048576; commit_marker == b"CMT\\0END!" (8 bytes).

Domain constants use the byte lengths fixed by R3.2.9 §10.1:
  DOMAIN_PAYLOAD=16, DOMAIN_RECORD=15, DOMAIN_SIGNATURE=12 bytes.

D2-AUTH-001 (2026-12-07) approves one independent payload domain:
  (frame_version=0x0002, frame_type=2) -> DOMAIN_PAYLOAD_WITNESS_ACK_V1 (28B).
All other supported frame types keep the existing shared DOMAIN_PAYLOAD; their
authorization states are unchanged by this module.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass
from enum import Enum
from typing import Final

__all__ = [
    "CcjFrame",
    "CcjPrefix",
    "CcjParseError",
    "CcjStructuralError",
    "CcjMidCorruption",
    "CcjTailPartial",
    "CcjUnsupportedVersion",
    "CcjUnsupportedType",
    "CcjUnknownHeaderFormat",
    "CcjLengthOverflow",
    "CcjFrameTooLarge",
    "CcjFrameLengthInconsistent",
    "CcjCommitMarkerInvalid",
    "CcjDigestMismatch",
    "CcjSequenceGap",
    "CcjPrevDigestMismatch",
    "CommitCandidateStatus",
    "DOMAIN_PAYLOAD_WITNESS_ACK_V1",
    "payload_digest_domain",
    "parse_ccj_bytes",
    "scan_commit_candidate",
]

MAGIC: Final[bytes] = b"IAM2"
VERSION: Final[int] = 0x0002

FRAME_TYPE_COMMIT: Final[int] = 1
FRAME_TYPE_WITNESS_ACK: Final[int] = 2
FRAME_TYPE_SERVING_ADMITTED: Final[int] = 3
FRAME_TYPE_ACTIVATION_REVOCATION: Final[int] = 4

# R3.2.9 §8.9.1 fixes the independent revocation frame at the suggested type 4.
SUPPORTED_FRAME_TYPES: Final[frozenset[int]] = frozenset(
    {
        FRAME_TYPE_COMMIT,
        FRAME_TYPE_WITNESS_ACK,
        FRAME_TYPE_SERVING_ADMITTED,
        FRAME_TYPE_ACTIVATION_REVOCATION,
    }
)

# R3.2.10 §1.2: frames that reference a COMMIT by digest/equivalent binding.
COMMIT_DEPENDENT_FRAME_TYPES: Final[frozenset[int]] = frozenset(
    {
        FRAME_TYPE_WITNESS_ACK,
        FRAME_TYPE_SERVING_ADMITTED,
        FRAME_TYPE_ACTIVATION_REVOCATION,
    }
)

HEADER_SIZE: Final[int] = 57
FRAME_OVERHEAD: Final[int] = 193
MAX_RECORD_LEN: Final[int] = 1_048_576
UINT32_MAX: Final[int] = 0xFFFFFFFF

COMMIT_MARKER: Final[bytes] = b"CMT\x00END!"
DIGEST_SIZE: Final[int] = 32
SIGNATURE_SIZE: Final[int] = 64

HEADER_STRUCT: Final[struct.Struct] = struct.Struct(">4sHBHIQ32sI")
# magic(4) + version(2) + type(1) + header_length(2) + record_length(4)
# + sequence(8) + previous_digest(32) + payload_length(4) = 57

DOMAIN_PAYLOAD: Final[bytes] = b"IAM2-PAYLOAD-v1\x00"
# D2-AUTH-001 (2026-12-07): WITNESS_ACK v1 uses its own 28-byte payload domain.
DOMAIN_PAYLOAD_WITNESS_ACK_V1: Final[bytes] = b"IAM2-WITNESS-ACK-PAYLOAD-v1\x00"
DOMAIN_RECORD: Final[bytes] = b"IAM2-RECORD-v1\x00"
DOMAIN_SIGNATURE: Final[bytes] = b"IAM2-SIG-v1\x00"

FIRST_SEQUENCE: Final[int] = 1


class CcjParseError(ValueError):
    """Base class for fail-closed CCJ parse failures."""

    code = "CCJ_PARSE_ERROR"

    def __init__(self, message: str, *, offset: int | None = None) -> None:
        self.offset = offset
        super().__init__(f"{self.code} at offset={offset}: {message}")


class CcjStructuralError(CcjParseError):
    """Deterministic structural corruption in a readable frame."""

    code = "STRUCTURAL_CORRUPTION"


class CcjMidCorruption(CcjParseError):
    """Corruption between complete frames; never treated as an empty prefix."""

    code = "MID_CORRUPTION"

    def __init__(
        self,
        message: str,
        *,
        offset: int | None = None,
        later_magic_offset: int | None = None,
    ) -> None:
        self.later_magic_offset = later_magic_offset
        super().__init__(message, offset=offset)


class CcjTailPartial(CcjParseError):
    """Incomplete bytes at the physical tail; not an empty CCJ."""

    code = "TAIL_PARTIAL"

    def __init__(
        self,
        message: str,
        *,
        offset: int | None = None,
        remaining_bytes: int = 0,
        declared_record_length: int | None = None,
    ) -> None:
        self.remaining_bytes = remaining_bytes
        self.declared_record_length = declared_record_length
        super().__init__(message, offset=offset)


class CcjUnsupportedVersion(CcjStructuralError):
    code = "UNSUPPORTED_VERSION"


class CcjUnsupportedType(CcjStructuralError):
    code = "UNSUPPORTED_TYPE"


class CcjUnknownHeaderFormat(CcjStructuralError):
    code = "UNKNOWN_HEADER_FORMAT"


class CcjLengthOverflow(CcjStructuralError):
    code = "LENGTH_OVERFLOW"


class CcjFrameTooLarge(CcjStructuralError):
    code = "FRAME_TOO_LARGE"


class CcjFrameLengthInconsistent(CcjStructuralError):
    code = "FRAME_LENGTH_INCONSISTENT"


class CcjCommitMarkerInvalid(CcjStructuralError):
    code = "COMMIT_MARKER_INVALID"


class CcjDigestMismatch(CcjStructuralError):
    code = "DIGEST_MISMATCH"


class CcjSequenceGap(CcjStructuralError):
    code = "SEQUENCE_GAP"


class CcjPrevDigestMismatch(CcjStructuralError):
    code = "PREV_DIGEST_MISMATCH"


@dataclass(frozen=True)
class CcjFrame:
    """One physically parsed CCJ frame with original bytes preserved."""

    offset: int
    version: int
    frame_type: int
    sequence: int
    previous_record_digest: bytes
    header_bytes: bytes
    payload: bytes
    payload_digest: bytes
    commit_marker: bytes
    record_digest: bytes
    frame_signature: bytes
    frame_body_without_signature: bytes
    raw_bytes: bytes

    @property
    def signature_input(self) -> bytes:
        """Writer signature input per R3.2.9 §6.5; not verified in MVP-01."""
        return DOMAIN_SIGNATURE + self.frame_body_without_signature

    @property
    def is_commit_candidate(self) -> bool:
        return self.frame_type == FRAME_TYPE_COMMIT

    @property
    def depends_on_commit(self) -> bool:
        return self.frame_type in COMMIT_DEPENDENT_FRAME_TYPES


@dataclass(frozen=True)
class CcjPrefix:
    """A strictly scanned CCJ prefix.

    ``tail_partial`` is kept as a declared field for API clarity. The current
    parser fails closed with :class:`CcjTailPartial` instead of returning a
    prefix that contains an incomplete frame.
    """

    frames: tuple[CcjFrame, ...]
    raw_bytes: bytes
    tail_partial: None = None


class CommitCandidateStatus(str, Enum):
    """Four candidate states only; no final COMMIT validity output."""

    EMPTY_CCJ = "EMPTY_CCJ"
    NO_COMMIT_NO_DEPENDENCY = "NO_COMMIT_NO_DEPENDENCY"
    NO_COMMIT_WITH_DEPENDENCY = "NO_COMMIT_WITH_DEPENDENCY"
    COMMIT_CANDIDATE_PRESENT = "COMMIT_CANDIDATE_PRESENT"


def _sha256_with_domain(domain: bytes, value: bytes) -> bytes:
    return hashlib.sha256(domain + value).digest()


def payload_digest_domain(*, version: int, frame_type: int) -> bytes:
    """Select the payload digest domain from the structurally parsed header.

    The mapping is fixed by D2-AUTH-001: ``(0x0002, 2)`` selects the
    independent 28-byte WITNESS_ACK v1 domain. Every other supported frame
    type keeps the existing shared domain. Selection never inspects payload
    bytes and never consults the payload-internal envelope version; unknown
    frame versions/types fail closed.
    """
    if version != VERSION:
        raise CcjUnsupportedVersion(f"version={version}")
    if frame_type not in SUPPORTED_FRAME_TYPES:
        raise CcjUnsupportedType(f"type={frame_type}")
    if frame_type == FRAME_TYPE_WITNESS_ACK:
        return DOMAIN_PAYLOAD_WITNESS_ACK_V1
    return DOMAIN_PAYLOAD


def _looks_like_frame_header(buf: bytes, offset: int) -> bool:
    """Recognise a later frame boundary by structural fields only.

    Boundary recognition is deliberately separate from frame validation: an
    unsupported version or an unknown frame type does not stop these bytes from
    being a later frame boundary. Unknown types still fail closed with
    :class:`CcjUnsupportedType` when the parser actually reaches that frame.
    A complete frozen header with self-consistent length fields keeps accidental
    MAGIC bytes inside a payload from being mistaken for a frame boundary.
    """
    if offset < 0 or offset + HEADER_SIZE > len(buf):
        return False
    (
        magic,
        _version,
        _frame_type,
        header_length,
        record_length,
        _sequence,
        _previous_digest,
        payload_length,
    ) = HEADER_STRUCT.unpack_from(buf, offset)
    if magic != MAGIC:
        return False
    if header_length != HEADER_SIZE:
        return False
    if payload_length > UINT32_MAX - FRAME_OVERHEAD:
        return False
    if record_length != FRAME_OVERHEAD + payload_length:
        return False
    if record_length > MAX_RECORD_LEN:
        return False
    return True


def _later_frame_magic(buf: bytes, offset: int) -> int | None:
    """Find a plausible later frame start, avoiding payload byte false positives.

    The version field is deliberately not constrained: a later frame whose
    version is unsupported still proves the current frame is not at the
    physical tail. Structural header recognition replaces version equality.
    """
    search_from = offset + len(MAGIC)
    while search_from < len(buf):
        found = buf.find(MAGIC, search_from)
        if found < 0:
            return None
        if _looks_like_frame_header(buf, found):
            return found
        search_from = found + 1
    return None


def _incomplete_frame_error(
    buf: bytes,
    offset: int,
    declared_record_length: int | None,
) -> CcjParseError:
    """Classify incomplete bytes as TAIL_PARTIAL or MID_CORRUPTION."""
    remaining = len(buf) - offset
    later = _later_frame_magic(buf, offset)
    if later is not None:
        return CcjMidCorruption(
            "incomplete frame before a later frame header",
            offset=offset,
            later_magic_offset=later,
        )
    return CcjTailPartial(
        "incomplete frame at physical tail",
        offset=offset,
        remaining_bytes=remaining,
        declared_record_length=declared_record_length,
    )


def parse_ccj_bytes(data: bytes) -> CcjPrefix:
    """Parse CCJ bytes with strict framing and basic prefix checks.

    This function verifies structure, lengths, marker, intra-frame digests,
    sequence continuity and previous-record-digest linkage. It does not verify
    signatures, Trust Root, Bootstrap Anchor, or COMMIT validity.
    """
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("data must be bytes-like")

    buf = bytes(data)
    frames: list[CcjFrame] = []
    offset = 0
    expected_sequence = FIRST_SEQUENCE
    previous_record_digest: bytes | None = None

    while offset < len(buf):
        remaining = len(buf) - offset
        if remaining < HEADER_SIZE:
            raise _incomplete_frame_error(buf, offset, None)

        (
            magic,
            version,
            frame_type,
            header_length,
            record_length,
            sequence,
            previous_digest,
            payload_length,
        ) = HEADER_STRUCT.unpack_from(buf, offset)

        if magic != MAGIC:
            later = _later_frame_magic(buf, offset + len(MAGIC))
            raise CcjMidCorruption(
                "invalid magic at frame boundary",
                offset=offset,
                later_magic_offset=later,
            )
        if version != VERSION:
            raise CcjUnsupportedVersion(f"version={version}", offset=offset)
        if frame_type not in SUPPORTED_FRAME_TYPES:
            raise CcjUnsupportedType(f"type={frame_type}", offset=offset)
        if header_length != HEADER_SIZE:
            raise CcjUnknownHeaderFormat(
                f"header_length={header_length}", offset=offset
            )
        if payload_length > UINT32_MAX - FRAME_OVERHEAD:
            raise CcjLengthOverflow(f"payload_length={payload_length}", offset=offset)
        if record_length > MAX_RECORD_LEN:
            raise CcjFrameTooLarge(f"record_length={record_length}", offset=offset)
        if record_length != FRAME_OVERHEAD + payload_length:
            raise CcjFrameLengthInconsistent(
                f"record_length={record_length}, payload_length={payload_length}",
                offset=offset,
            )

        # Domain selection happens before any payload byte is consumed and is
        # keyed only by the parsed frame header.
        payload_domain = payload_digest_domain(version=version, frame_type=frame_type)

        end = offset + record_length
        if end > len(buf):
            raise _incomplete_frame_error(buf, offset, record_length)

        header_bytes = buf[offset : offset + HEADER_SIZE]
        payload_start = offset + HEADER_SIZE
        payload_end = payload_start + payload_length
        payload = buf[payload_start:payload_end]

        payload_digest_start = payload_end
        payload_digest_end = payload_digest_start + DIGEST_SIZE
        payload_digest = buf[payload_digest_start:payload_digest_end]
        expected_payload_digest = _sha256_with_domain(payload_domain, payload)
        if payload_digest != expected_payload_digest:
            raise CcjDigestMismatch("payload_digest mismatch", offset=offset)

        marker_start = payload_digest_end
        marker_end = marker_start + len(COMMIT_MARKER)
        commit_marker = buf[marker_start:marker_end]
        if commit_marker != COMMIT_MARKER:
            raise CcjCommitMarkerInvalid(
                "commit_marker is structural only, not a durability proof",
                offset=offset,
            )

        record_core_end = marker_end
        record_core = buf[offset:record_core_end]
        record_digest_start = record_core_end
        record_digest_end = record_digest_start + DIGEST_SIZE
        record_digest = buf[record_digest_start:record_digest_end]
        expected_record_digest = _sha256_with_domain(DOMAIN_RECORD, record_core)
        if record_digest != expected_record_digest:
            raise CcjDigestMismatch("record_digest mismatch", offset=offset)

        signature_start = record_digest_end
        frame_signature = buf[signature_start:end]
        if len(frame_signature) != SIGNATURE_SIZE:
            raise CcjStructuralError(
                f"signature length={len(frame_signature)}", offset=offset
            )

        if sequence != expected_sequence:
            raise CcjSequenceGap(
                f"sequence={sequence}, expected={expected_sequence}", offset=offset
            )
        if previous_record_digest is None:
            # Genesis digest depends on Trust Root and is intentionally not
            # verified in MVP-01. The first frame's previous digest is retained.
            pass
        elif previous_digest != previous_record_digest:
            raise CcjPrevDigestMismatch(
                "previous_record_digest does not match prior record_digest",
                offset=offset,
            )

        frame = CcjFrame(
            offset=offset,
            version=version,
            frame_type=frame_type,
            sequence=sequence,
            previous_record_digest=previous_digest,
            header_bytes=header_bytes,
            payload=payload,
            payload_digest=payload_digest,
            commit_marker=commit_marker,
            record_digest=record_digest,
            frame_signature=frame_signature,
            frame_body_without_signature=buf[offset:record_digest_end],
            raw_bytes=buf[offset:end],
        )
        frames.append(frame)

        offset = end
        expected_sequence += 1
        previous_record_digest = record_digest

    return CcjPrefix(frames=tuple(frames), raw_bytes=buf)


def scan_commit_candidate(parsed_prefix: CcjPrefix) -> CommitCandidateStatus:
    """Return a candidate state only; never a final COMMIT validity result."""
    if not parsed_prefix.frames:
        return CommitCandidateStatus.EMPTY_CCJ
    if any(frame.is_commit_candidate for frame in parsed_prefix.frames):
        return CommitCandidateStatus.COMMIT_CANDIDATE_PRESENT
    if any(frame.depends_on_commit for frame in parsed_prefix.frames):
        return CommitCandidateStatus.NO_COMMIT_WITH_DEPENDENCY
    return CommitCandidateStatus.NO_COMMIT_NO_DEPENDENCY
