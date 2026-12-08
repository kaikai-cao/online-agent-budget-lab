"""RuntimeBindingRecordV1 codec and Ed25519 signing.

Implements the frozen contract ``I1.3-B-DESIGN-001-R3.2.1`` §9.7 only:

- independent TLV schema (tags 0x01..0x0C, strict ascending order);
- canonical unsigned record bytes = TLV(0x01..0x0B), signature (0x0C) excluded;
- signing input = ``SIG_DOMAIN || unsigned record bytes`` where
  ``SIG_DOMAIN = b"OA-RT-BINDING-RECORD-v1\\x00"`` (24 bytes);
- Ed25519 signature over that input.

This module proves nothing about business fields (agent identity, tool
arguments, allocation state).  It only guarantees byte-level canonical
encoding and possession of the signing key.
"""

from __future__ import annotations

import re
import uuid
from dataclasses import dataclass
from typing import Final

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

__all__ = [
    "FR_MODULUS",
    "RuntimeBindingRecordError",
    "RuntimeBindingRecordV1",
    "SIG_DOMAIN",
    "decode_runtime_binding_record",
    "encode_runtime_binding_record",
    "runtime_binding_signing_message",
    "sign_runtime_binding_record",
    "verify_runtime_binding_record",
]

# BLS12-381 scalar field modulus (same Fr as R_auth / O2).
FR_MODULUS: Final[int] = 0x73EDA753299D7D483339D80809A1D80553BDA402FFFE5BFEFFFFFFFF00000001

SIG_DOMAIN: Final[bytes] = b"OA-RT-BINDING-RECORD-v1\x00"
SIG_DOMAIN_LENGTH: Final[int] = 24
SIGNATURE_LENGTH: Final[int] = 64
FR_LENGTH: Final[int] = 32

_TAG_SCHEMA_VERSION: Final[int] = 0x01
_TAG_OPERATION_ID: Final[int] = 0x02
_TAG_CALL_COMMIT: Final[int] = 0x03
_TAG_AUTHORIZATION_REQUEST_ID: Final[int] = 0x04
_TAG_VK_SET_ID: Final[int] = 0x05
_TAG_PROOF_BUNDLE_DIGEST: Final[int] = 0x06
_TAG_ALLOCATION_BINDING_COMMIT: Final[int] = 0x07
_TAG_ISSUED_AT: Final[int] = 0x08
_TAG_EXPIRES_AT: Final[int] = 0x09
_TAG_BINDING_KEY_ID: Final[int] = 0x0A
_TAG_KEY_EPOCH: Final[int] = 0x0B
_TAG_SIGNATURE: Final[int] = 0x0C

_UNSIGNED_TAGS: Final[tuple[int, ...]] = (
    _TAG_SCHEMA_VERSION,
    _TAG_OPERATION_ID,
    _TAG_CALL_COMMIT,
    _TAG_AUTHORIZATION_REQUEST_ID,
    _TAG_VK_SET_ID,
    _TAG_PROOF_BUNDLE_DIGEST,
    _TAG_ALLOCATION_BINDING_COMMIT,
    _TAG_ISSUED_AT,
    _TAG_EXPIRES_AT,
    _TAG_BINDING_KEY_ID,
    _TAG_KEY_EPOCH,
)

_OPERATION_ID_RE = re.compile(r"^[a-z0-9._-]{1,128}$")
_IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_U64_MAX: Final[int] = (1 << 64) - 1


class RuntimeBindingRecordError(ValueError):
    """Raised when a record violates the frozen canonical encoding."""

    def __init__(self, code: str, message: str | None = None) -> None:
        self.code = code
        super().__init__(message or code)


@dataclass(frozen=True)
class RuntimeBindingRecordV1:
    """Canonical RuntimeBindingRecordV1 (all fields required)."""

    operation_id: str
    call_commit: bytes
    authorization_request_id: str
    vk_set_id: str
    proof_bundle_digest: bytes
    allocation_binding_commit: bytes
    issued_at: int
    expires_at: int
    binding_key_id: str
    key_epoch: int
    signature: bytes = bytes(SIGNATURE_LENGTH)
    schema_version: int = 1

    def __post_init__(self) -> None:
        # Deep immutability: copy mutable buffers so external mutations cannot
        # change the frozen record (TLV layout and signature stay untouched).
        for field_name in (
            "call_commit",
            "proof_bundle_digest",
            "allocation_binding_commit",
            "signature",
        ):
            value = getattr(self, field_name)
            if isinstance(value, bytearray):
                object.__setattr__(self, field_name, bytes(value))
        _validate_schema_version(self.schema_version)
        _validate_operation_id(self.operation_id)
        _validate_fr(self.call_commit, "call_commit")
        _validate_uuid(self.authorization_request_id)
        _validate_identifier(self.vk_set_id, "vk_set_id")
        _validate_digest(self.proof_bundle_digest, "proof_bundle_digest")
        _validate_fr(self.allocation_binding_commit, "allocation_binding_commit")
        _validate_u64(self.issued_at, "issued_at")
        _validate_u64(self.expires_at, "expires_at")
        if self.expires_at <= self.issued_at:
            raise RuntimeBindingRecordError("INVALID_VALIDITY_WINDOW")
        _validate_identifier(self.binding_key_id, "binding_key_id")
        _validate_u64(self.key_epoch, "key_epoch")
        if self.key_epoch == 0:
            raise RuntimeBindingRecordError("INVALID_KEY_EPOCH")
        if not isinstance(self.signature, (bytes, bytearray)):
            raise RuntimeBindingRecordError("INVALID_SIGNATURE_TYPE")
        if len(self.signature) != SIGNATURE_LENGTH:
            raise RuntimeBindingRecordError("INVALID_SIGNATURE_LENGTH")


def _validate_schema_version(value: int) -> None:
    if isinstance(value, bool) or not isinstance(value, int) or value != 1:
        raise RuntimeBindingRecordError("UNSUPPORTED_SCHEMA_VERSION")


def _validate_operation_id(value: str) -> None:
    if not isinstance(value, str) or not _OPERATION_ID_RE.fullmatch(value):
        raise RuntimeBindingRecordError("INVALID_OPERATION_ID")


def _validate_identifier(value: str, field: str) -> None:
    if not isinstance(value, str) or not _IDENTIFIER_RE.fullmatch(value):
        raise RuntimeBindingRecordError(f"INVALID_{field.upper()}")


def _validate_uuid(value: str) -> None:
    if not isinstance(value, str):
        raise RuntimeBindingRecordError("INVALID_AUTHORIZATION_REQUEST_ID")
    try:
        parsed = uuid.UUID(value)
    except (ValueError, AttributeError, TypeError):
        raise RuntimeBindingRecordError("INVALID_AUTHORIZATION_REQUEST_ID") from None
    if str(parsed) != value or parsed.version != 4:
        raise RuntimeBindingRecordError("INVALID_AUTHORIZATION_REQUEST_ID")


def _validate_fr(value: bytes, field: str) -> None:
    if not isinstance(value, (bytes, bytearray)):
        raise RuntimeBindingRecordError(f"INVALID_{field.upper()}_TYPE")
    if len(value) != FR_LENGTH:
        raise RuntimeBindingRecordError(f"INVALID_{field.upper()}_LENGTH")
    if int.from_bytes(value, "big") >= FR_MODULUS:
        raise RuntimeBindingRecordError(f"NON_CANONICAL_{field.upper()}")


def _validate_digest(value: bytes, field: str) -> None:
    if not isinstance(value, (bytes, bytearray)):
        raise RuntimeBindingRecordError(f"INVALID_{field.upper()}_TYPE")
    if len(value) != 32:
        raise RuntimeBindingRecordError(f"INVALID_{field.upper()}_LENGTH")


def _validate_u64(value: int, field: str) -> None:
    if isinstance(value, bool) or not isinstance(value, int):
        raise RuntimeBindingRecordError(f"INVALID_{field.upper()}_TYPE")
    if not 0 <= value <= _U64_MAX:
        raise RuntimeBindingRecordError(f"INVALID_{field.upper()}_RANGE")


def _tlv(tag: int, value: bytes) -> bytes:
    if not 0 <= len(value) <= 0xFFFF:
        raise RuntimeBindingRecordError("FIELD_TOO_LONG")
    return bytes((tag,)) + len(value).to_bytes(2, "big") + value


def _encode_unsigned(record: RuntimeBindingRecordV1) -> bytes:
    return b"".join(
        (
            _tlv(_TAG_SCHEMA_VERSION, bytes((record.schema_version,))),
            _tlv(_TAG_OPERATION_ID, record.operation_id.encode("utf-8")),
            _tlv(_TAG_CALL_COMMIT, bytes(record.call_commit)),
            _tlv(
                _TAG_AUTHORIZATION_REQUEST_ID,
                record.authorization_request_id.encode("utf-8"),
            ),
            _tlv(_TAG_VK_SET_ID, record.vk_set_id.encode("utf-8")),
            _tlv(_TAG_PROOF_BUNDLE_DIGEST, bytes(record.proof_bundle_digest)),
            _tlv(
                _TAG_ALLOCATION_BINDING_COMMIT,
                bytes(record.allocation_binding_commit),
            ),
            _tlv(_TAG_ISSUED_AT, record.issued_at.to_bytes(8, "big")),
            _tlv(_TAG_EXPIRES_AT, record.expires_at.to_bytes(8, "big")),
            _tlv(_TAG_BINDING_KEY_ID, record.binding_key_id.encode("utf-8")),
            _tlv(_TAG_KEY_EPOCH, record.key_epoch.to_bytes(8, "big")),
        )
    )


def encode_runtime_binding_record(record: RuntimeBindingRecordV1) -> bytes:
    """Return the canonical TLV bytes of ``record`` including the signature."""

    if not isinstance(record, RuntimeBindingRecordV1):
        raise RuntimeBindingRecordError("INVALID_RECORD_TYPE")
    return _encode_unsigned(record) + _tlv(_TAG_SIGNATURE, bytes(record.signature))


def runtime_binding_signing_message(record: RuntimeBindingRecordV1) -> bytes:
    """Return ``SIG_DOMAIN || TLV(0x01..0x0B)`` (signature tag excluded)."""

    if not isinstance(record, RuntimeBindingRecordV1):
        raise RuntimeBindingRecordError("INVALID_RECORD_TYPE")
    return SIG_DOMAIN + _encode_unsigned(record)


def decode_runtime_binding_record(data: bytes) -> RuntimeBindingRecordV1:
    """Parse canonical bytes and re-check byte-for-byte canonicality."""

    if not isinstance(data, (bytes, bytearray)):
        raise RuntimeBindingRecordError("INVALID_INPUT_TYPE")
    raw = bytes(data)
    if not raw:
        raise RuntimeBindingRecordError("EMPTY_INPUT")

    parsed: dict[int, bytes] = {}
    expected_tags = _UNSIGNED_TAGS + (_TAG_SIGNATURE,)
    offset = 0
    position = 0
    while offset < len(raw):
        if len(raw) - offset < 3:
            raise RuntimeBindingRecordError("TRUNCATED_TLV_HEADER")
        tag = raw[offset]
        length = int.from_bytes(raw[offset + 1 : offset + 3], "big")
        offset += 3
        if position >= len(expected_tags) or tag != expected_tags[position]:
            if tag in parsed or tag in expected_tags:
                raise RuntimeBindingRecordError("DUPLICATE_OR_UNEXPECTED_TAG")
            raise RuntimeBindingRecordError("UNKNOWN_TAG")
        if len(raw) - offset < length:
            raise RuntimeBindingRecordError("TRUNCATED_TLV_VALUE")
        parsed[tag] = raw[offset : offset + length]
        offset += length
        position += 1

    if position != len(expected_tags):
        raise RuntimeBindingRecordError("MISSING_REQUIRED_FIELD")

    if len(parsed[_TAG_SCHEMA_VERSION]) != 1:
        raise RuntimeBindingRecordError("INVALID_SCHEMA_VERSION_LENGTH")
    try:
        record = RuntimeBindingRecordV1(
            schema_version=parsed[_TAG_SCHEMA_VERSION][0],
            operation_id=parsed[_TAG_OPERATION_ID].decode("utf-8"),
            call_commit=parsed[_TAG_CALL_COMMIT],
            authorization_request_id=parsed[
                _TAG_AUTHORIZATION_REQUEST_ID
            ].decode("utf-8"),
            vk_set_id=parsed[_TAG_VK_SET_ID].decode("utf-8"),
            proof_bundle_digest=parsed[_TAG_PROOF_BUNDLE_DIGEST],
            allocation_binding_commit=parsed[_TAG_ALLOCATION_BINDING_COMMIT],
            issued_at=int.from_bytes(parsed[_TAG_ISSUED_AT], "big"),
            expires_at=int.from_bytes(parsed[_TAG_EXPIRES_AT], "big"),
            binding_key_id=parsed[_TAG_BINDING_KEY_ID].decode("utf-8"),
            key_epoch=int.from_bytes(parsed[_TAG_KEY_EPOCH], "big"),
            signature=parsed[_TAG_SIGNATURE],
        )
    except UnicodeDecodeError as exc:
        raise RuntimeBindingRecordError("INVALID_UTF8_FIELD") from exc

    # Length checks that the generic TLV loop cannot express.
    for tag, expected in (
        (_TAG_CALL_COMMIT, FR_LENGTH),
        (_TAG_AUTHORIZATION_REQUEST_ID, 36),
        (_TAG_PROOF_BUNDLE_DIGEST, 32),
        (_TAG_ALLOCATION_BINDING_COMMIT, FR_LENGTH),
        (_TAG_ISSUED_AT, 8),
        (_TAG_EXPIRES_AT, 8),
        (_TAG_KEY_EPOCH, 8),
        (_TAG_SIGNATURE, SIGNATURE_LENGTH),
    ):
        if len(parsed[tag]) != expected:
            raise RuntimeBindingRecordError("INVALID_FIELD_LENGTH")

    if encode_runtime_binding_record(record) != raw:
        raise RuntimeBindingRecordError("NON_CANONICAL_ENCODING")
    return record


def sign_runtime_binding_record(
    record: RuntimeBindingRecordV1, private_key: Ed25519PrivateKey
) -> RuntimeBindingRecordV1:
    """Return a new record whose signature covers ``SIG_DOMAIN || unsigned``."""

    if not isinstance(record, RuntimeBindingRecordV1):
        raise RuntimeBindingRecordError("INVALID_RECORD_TYPE")
    if not isinstance(private_key, Ed25519PrivateKey):
        raise RuntimeBindingRecordError("INVALID_PRIVATE_KEY")
    signature = private_key.sign(runtime_binding_signing_message(record))
    return RuntimeBindingRecordV1(
        operation_id=record.operation_id,
        call_commit=record.call_commit,
        authorization_request_id=record.authorization_request_id,
        vk_set_id=record.vk_set_id,
        proof_bundle_digest=record.proof_bundle_digest,
        allocation_binding_commit=record.allocation_binding_commit,
        issued_at=record.issued_at,
        expires_at=record.expires_at,
        binding_key_id=record.binding_key_id,
        key_epoch=record.key_epoch,
        signature=signature,
        schema_version=record.schema_version,
    )


def verify_runtime_binding_record(
    record: RuntimeBindingRecordV1, public_key: Ed25519PublicKey
) -> bool:
    """Return ``True`` only for a well-formed record with a valid signature."""

    if not isinstance(record, RuntimeBindingRecordV1):
        return False
    if not isinstance(public_key, Ed25519PublicKey):
        return False
    if len(record.signature) != SIGNATURE_LENGTH:
        return False
    try:
        public_key.verify(
            bytes(record.signature), runtime_binding_signing_message(record)
        )
    except InvalidSignature:
        return False
    return True
