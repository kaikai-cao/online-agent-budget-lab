"""ParentDelegation codec, signing and digest primitives (T1).

This module implements only the static ParentDelegation envelope defined by
``docs/research/PAPER_PC_1A_PARENT_DELEGATION_PROTOCOL_DESIGN.md`` sections
6.2-6.6.  It deliberately does not implement registry lookup, revocation,
runtime gating, persistence, or any public-input comparison.
"""

from __future__ import annotations

import hashlib
import re
import struct
import uuid
from dataclasses import dataclass, field
from typing import ClassVar, Iterable, Sequence

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .canonical import is_sha256

__all__ = [
    "DOMAIN",
    "SCHEMA_VERSION",
    "DIGEST_DOMAIN",
    "ParentDelegation",
    "DecodedParentDelegation",
    "ParentDelegationError",
    "Scope",
    "encode_scope",
    "encode_signed_message",
    "encode_parent_delegation_wire",
    "decode_parent_delegation_wire",
    "sign_parent_delegation",
    "verify_parent_delegation_wire",
    "parent_delegation_digest",
]

DOMAIN = "P2_5_1_PARENT_DELEGATION_V1"
SCHEMA_VERSION = 1
DIGEST_DOMAIN = "P2_5_1_PARENT_DELEGATION_DIGEST_V1"
SIGNATURE_ALGORITHM = "ed25519"
SIGNATURE_LENGTH = 64

# BLS12-381 scalar field modulus; must match runtime_commitments.FR_MODULUS.
FR_MODULUS = 0x73EDA753299D7D483339D80809A1D80553BDA402FFFE5BFEFFFFFFFF00000001

_MAX_STRING_BYTES = 128
_MAX_LIST_ITEMS = 1024
_LOWER_HEX_RE = re.compile(r"^[0-9a-f]+$")


class ParentDelegationError(ValueError):
    """Raised when a ParentDelegation value or wire encoding is not canonical."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        self.message = message
        super().__init__(f"{code}: {message}")


def _fail(code: str, message: str) -> "ParentDelegationError":
    return ParentDelegationError(code, message)


def _require_int(name: str, value: object, *, minimum: int = 0) -> int:
    if type(value) is not int:
        raise _fail("INVALID_INTEGER", f"{name} must be an int, not {type(value).__name__}")
    if value < minimum:
        raise _fail("INTEGER_OUT_OF_RANGE", f"{name} must be >= {minimum}")
    if value >= 1 << 64:
        raise _fail("UINT64_OVERFLOW", f"{name} must be < 2^64")
    return value


def _require_u64(name: str, value: object, *, minimum: int = 0) -> int:
    return _require_int(name, value, minimum=minimum)


def _require_uuid(name: str, value: object) -> str:
    if not isinstance(value, str):
        raise _fail("INVALID_UUID", f"{name} must be a string")
    try:
        parsed = uuid.UUID(value)
    except (ValueError, AttributeError, TypeError) as exc:
        raise _fail("INVALID_UUID", f"{name} is not a valid UUID") from exc
    canonical = str(parsed)
    if value != canonical:
        raise _fail("NON_CANONICAL_UUID", f"{name} must be a canonical lowercase UUID")
    return value


def _require_hex16(name: str, value: object) -> str:
    if not isinstance(value, str):
        raise _fail("INVALID_HEX16", f"{name} must be a string")
    if len(value) != 32 or not _LOWER_HEX_RE.fullmatch(value):
        raise _fail("INVALID_HEX16", f"{name} must be 32 lowercase hex characters")
    if len(bytes.fromhex(value)) != 16:
        raise _fail("INVALID_HEX16", f"{name} must decode to 16 bytes")
    return value


def _require_fr_hex(name: str, value: object) -> str:
    if not isinstance(value, str):
        raise _fail("INVALID_FR", f"{name} must be a string")
    if len(value) != 64 or not _LOWER_HEX_RE.fullmatch(value):
        raise _fail("INVALID_FR", f"{name} must be 64 lowercase hex characters")
    number = int(value, 16)
    if number >= FR_MODULUS:
        raise _fail("NON_CANONICAL_FR", f"{name} must be < BLS12-381 scalar modulus")
    return value


def _require_text(name: str, value: object, *, max_bytes: int = _MAX_STRING_BYTES) -> str:
    if not isinstance(value, str):
        raise _fail("INVALID_STRING", f"{name} must be a string")
    try:
        encoded = value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise _fail("INVALID_UTF8", f"{name} is not valid UTF-8") from exc
    if not encoded:
        raise _fail("EMPTY_STRING", f"{name} must not be empty")
    if len(encoded) > max_bytes:
        raise _fail("STRING_TOO_LONG", f"{name} exceeds {max_bytes} UTF-8 bytes")
    return value


def _require_sha256(name: str, value: object) -> str:
    if not isinstance(value, str) or not is_sha256(value):
        raise _fail("INVALID_SHA256", f"{name} must be 'sha256:<64 lowercase hex>'")
    return value


def _validate_string_list(name: str, value: object) -> tuple[str, ...]:
    if isinstance(value, (str, bytes, bytearray)) or not isinstance(value, Sequence):
        raise _fail("INVALID_SCOPE_LIST", f"{name} must be a sequence of strings")
    items = tuple(value)
    if not items:
        raise _fail("EMPTY_SCOPE_LIST", f"{name} must not be empty")
    if len(items) > _MAX_LIST_ITEMS:
        raise _fail("SCOPE_LIST_TOO_LONG", f"{name} exceeds {_MAX_LIST_ITEMS} items")
    encoded: list[bytes] = []
    for item in items:
        if not isinstance(item, str):
            raise _fail("INVALID_SCOPE_ITEM", f"{name} items must be strings")
        try:
            encoded.append(item.encode("utf-8"))
        except UnicodeEncodeError as exc:
            raise _fail("INVALID_UTF8", f"{name} contains invalid UTF-8") from exc
    if encoded != sorted(encoded):
        raise _fail("SCOPE_NOT_SORTED", f"{name} must be sorted by raw UTF-8 bytes")
    if len(set(encoded)) != len(encoded):
        raise _fail("SCOPE_DUPLICATE", f"{name} contains duplicates")
    return items


@dataclass(frozen=True)
class Scope:
    """Canonical authorization scope (section 6.3)."""

    op: tuple[str, ...]
    target: tuple[str, ...]
    resource: tuple[str, ...]
    role: tuple[str, ...] | None

    def __post_init__(self) -> None:
        object.__setattr__(self, "op", _validate_string_list("scope.op", self.op))
        object.__setattr__(self, "target", _validate_string_list("scope.target", self.target))
        object.__setattr__(
            self, "resource", _validate_string_list("scope.resource", self.resource)
        )
        if self.role is not None:
            object.__setattr__(self, "role", _validate_string_list("scope.role", self.role))


@dataclass(frozen=True)
class ParentDelegation:
    """Immutable ParentDelegation envelope covering protocol fields 3-25."""

    delegation_id: str
    delegation_serial: str

    parent_agent_id: str
    parent_agent_commitment: str
    parent_key_id: str

    child_agent_id: str
    child_agent_commitment: str
    child_terminal_credential_commitment: str

    root_id: str
    root_authorization_commit: str

    scope: Scope

    tool_name: str
    tool_schema_hash: str

    policy_version: int
    path_depth: int
    max_depth: int
    remaining_depth: int

    cost_cap: int
    issued_at: int
    not_before: int
    expires_at: int

    credential_nonce: str

    signature_algorithm: str = field(default=SIGNATURE_ALGORITHM, init=False)

    domain: ClassVar[str] = DOMAIN
    schema_version: ClassVar[int] = SCHEMA_VERSION

    def __post_init__(self) -> None:
        _require_uuid("delegation_id", self.delegation_id)
        _require_hex16("delegation_serial", self.delegation_serial)

        _require_uuid("parent_agent_id", self.parent_agent_id)
        _require_fr_hex("parent_agent_commitment", self.parent_agent_commitment)
        _require_text("parent_key_id", self.parent_key_id)

        _require_uuid("child_agent_id", self.child_agent_id)
        _require_fr_hex("child_agent_commitment", self.child_agent_commitment)
        _require_fr_hex(
            "child_terminal_credential_commitment",
            self.child_terminal_credential_commitment,
        )

        _require_uuid("root_id", self.root_id)
        _require_fr_hex("root_authorization_commit", self.root_authorization_commit)

        if not isinstance(self.scope, Scope):
            raise _fail("INVALID_SCOPE", "scope must be a Scope instance")

        _require_text("tool_name", self.tool_name)
        _require_sha256("tool_schema_hash", self.tool_schema_hash)

        if _require_u64("policy_version", self.policy_version) != 1:
            raise _fail("INVALID_POLICY_VERSION", "policy_version must be 1 in v1")
        if _require_u64("path_depth", self.path_depth) != 1:
            raise _fail("INVALID_PATH_DEPTH", "path_depth must be 1 in v1")
        if _require_u64("max_depth", self.max_depth) != 1:
            raise _fail("INVALID_MAX_DEPTH", "max_depth must be 1 in v1")
        if _require_u64("remaining_depth", self.remaining_depth) != 0:
            raise _fail("INVALID_REMAINING_DEPTH", "remaining_depth must be 0 in v1")

        if _require_u64("cost_cap", self.cost_cap, minimum=1) < 1:
            raise _fail("INVALID_COST_CAP", "cost_cap must be >= 1")
        _require_u64("issued_at", self.issued_at)
        _require_u64("not_before", self.not_before)
        _require_u64("expires_at", self.expires_at)
        if self.issued_at >= self.expires_at:
            raise _fail("INVALID_TIME_WINDOW", "issued_at must be < expires_at")
        if self.not_before >= self.expires_at:
            raise _fail("INVALID_TIME_WINDOW", "not_before must be < expires_at")

        _require_hex16("credential_nonce", self.credential_nonce)

        if self.signature_algorithm != SIGNATURE_ALGORITHM:
            raise _fail("INVALID_SIGNATURE_ALGORITHM", "signature_algorithm must be ed25519")


@dataclass(frozen=True)
class DecodedParentDelegation:
    envelope: ParentDelegation
    signed_message: bytes
    signature: bytes


def _u32(value: int) -> bytes:
    return struct.pack("<I", value)


def _u64(value: int) -> bytes:
    return struct.pack("<Q", value)


def _encode_text(value: str) -> bytes:
    raw = value.encode("utf-8")
    return _u32(len(raw)) + raw


def _encode_fr(value: str) -> bytes:
    return _u32(32) + bytes.fromhex(value)


def _encode_hex16(value: str) -> bytes:
    return _u32(16) + bytes.fromhex(value)


def _encode_list(items: Iterable[str]) -> bytes:
    materialized = tuple(items)
    parts = [_u32(len(materialized))]
    for item in materialized:
        raw = item.encode("utf-8")
        parts.append(_u32(len(raw)))
        parts.append(raw)
    return b"".join(parts)


def encode_scope(scope: Scope) -> bytes:
    if not isinstance(scope, Scope):
        raise _fail("INVALID_SCOPE", "scope must be a Scope instance")
    parts = [_u32(4), _encode_list(scope.op), _encode_list(scope.target), _encode_list(scope.resource)]
    if scope.role is None:
        parts.append(b"\x00")
    else:
        parts.append(b"\x01" + _encode_list(scope.role))
    return b"".join(parts)


def encode_signed_message(envelope: ParentDelegation) -> bytes:
    if not isinstance(envelope, ParentDelegation):
        raise _fail("INVALID_ENVELOPE", "envelope must be a ParentDelegation")
    parts = [
        DOMAIN.encode("ascii"),
        b"\x00",
        _u32(SCHEMA_VERSION),
        _encode_text(envelope.delegation_id),
        _encode_hex16(envelope.delegation_serial),
        _encode_text(envelope.parent_agent_id),
        _encode_fr(envelope.parent_agent_commitment),
        _encode_text(envelope.parent_key_id),
        _encode_text(envelope.child_agent_id),
        _encode_fr(envelope.child_agent_commitment),
        _encode_fr(envelope.child_terminal_credential_commitment),
        _encode_text(envelope.root_id),
        _encode_fr(envelope.root_authorization_commit),
        encode_scope(envelope.scope),
        _encode_text(envelope.tool_name),
        _encode_text(envelope.tool_schema_hash),
        _u64(envelope.policy_version),
        _u64(envelope.path_depth),
        _u64(envelope.max_depth),
        _u64(envelope.remaining_depth),
        _u64(envelope.cost_cap),
        _u64(envelope.issued_at),
        _u64(envelope.not_before),
        _u64(envelope.expires_at),
        _encode_hex16(envelope.credential_nonce),
        _encode_text(envelope.signature_algorithm),
    ]
    return b"".join(parts)


def encode_parent_delegation_wire(envelope: ParentDelegation, signature: bytes) -> bytes:
    if not isinstance(signature, (bytes, bytearray)) or len(signature) != SIGNATURE_LENGTH:
        raise _fail("INVALID_SIGNATURE", "signature must be exactly 64 bytes")
    signed_message = encode_signed_message(envelope)
    return _u32(len(signed_message)) + signed_message + bytes(signature)


class _Reader:
    __slots__ = ("_data", "_pos")

    def __init__(self, data: bytes) -> None:
        self._data = data
        self._pos = 0

    @property
    def position(self) -> int:
        return self._pos

    def remaining(self) -> int:
        return len(self._data) - self._pos

    def take(self, length: int) -> bytes:
        if length < 0:
            raise _fail("NEGATIVE_LENGTH", "length must not be negative")
        if length > self.remaining():
            raise _fail("TRUNCATED", "not enough bytes in signed message")
        start = self._pos
        self._pos += length
        return self._data[start : self._pos]

    def u32(self) -> int:
        return int.from_bytes(self.take(4), "little")

    def u64(self) -> int:
        return int.from_bytes(self.take(8), "little")

    def text(self) -> str:
        raw = self.take(self.u32())
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise _fail("INVALID_UTF8", "text field is not valid UTF-8") from exc

    def fixed_hex16(self) -> str:
        length = self.u32()
        if length != 16:
            raise _fail("INVALID_HEX16", f"16-byte field has length {length}")
        return self.take(16).hex()

    def fr(self) -> str:
        length = self.u32()
        if length != 32:
            raise _fail("INVALID_FR", f"Fr field has length {length}")
        raw = self.take(32)
        if int.from_bytes(raw, "big") >= FR_MODULUS:
            raise _fail("NON_CANONICAL_FR", "Fr value is not canonical")
        return raw.hex()

    def scope(self) -> Scope:
        if self.u32() != 4:
            raise _fail("INVALID_SCOPE", "scope must contain exactly four fields")
        op = self._list()
        target = self._list()
        resource = self._list()
        marker = self.take(1)
        if marker == b"\x00":
            role = None
        elif marker == b"\x01":
            role = self._list()
        else:
            raise _fail("INVALID_ROLE", "role marker must be 0x00 or 0x01")
        try:
            return Scope(op=op, target=target, resource=resource, role=role)
        except ParentDelegationError:
            raise
        except ValueError as exc:
            raise _fail("INVALID_SCOPE", str(exc)) from exc

    def _list(self) -> tuple[str, ...]:
        count = self.u32()
        if count == 0:
            raise _fail("EMPTY_SCOPE_LIST", "scope list must not be empty")
        if count > _MAX_LIST_ITEMS:
            raise _fail("SCOPE_LIST_TOO_LONG", f"scope list exceeds {_MAX_LIST_ITEMS}")
        values: list[str] = []
        for _ in range(count):
            raw = self.take(self.u32())
            try:
                values.append(raw.decode("utf-8"))
            except UnicodeDecodeError as exc:
                raise _fail("INVALID_UTF8", "scope item is not valid UTF-8") from exc
        return tuple(values)


def _decode_signed_message(signed_message: bytes) -> ParentDelegation:
    prefix = DOMAIN.encode("ascii") + b"\x00"
    if not signed_message.startswith(prefix):
        raise _fail("INVALID_DOMAIN", "signed message domain prefix does not match")
    reader = _Reader(signed_message[len(prefix) :])
    if reader.u32() != SCHEMA_VERSION:
        raise _fail("INVALID_SCHEMA_VERSION", "schema version must be 1")

    delegation_id = reader.text()
    delegation_serial = reader.fixed_hex16()
    parent_agent_id = reader.text()
    parent_agent_commitment = reader.fr()
    parent_key_id = reader.text()
    child_agent_id = reader.text()
    child_agent_commitment = reader.fr()
    child_terminal_credential_commitment = reader.fr()
    root_id = reader.text()
    root_authorization_commit = reader.fr()
    scope = reader.scope()
    tool_name = reader.text()
    tool_schema_hash = reader.text()
    policy_version = reader.u64()
    path_depth = reader.u64()
    max_depth = reader.u64()
    remaining_depth = reader.u64()
    cost_cap = reader.u64()
    issued_at = reader.u64()
    not_before = reader.u64()
    expires_at = reader.u64()
    credential_nonce = reader.fixed_hex16()
    signature_algorithm = reader.text()

    if reader.remaining() != 0:
        raise _fail("TRAILING_BYTES", "signed message has extra trailing bytes")
    if signature_algorithm != SIGNATURE_ALGORITHM:
        raise _fail("INVALID_SIGNATURE_ALGORITHM", "signature_algorithm must be ed25519")

    envelope = ParentDelegation(
        delegation_id=delegation_id,
        delegation_serial=delegation_serial,
        parent_agent_id=parent_agent_id,
        parent_agent_commitment=parent_agent_commitment,
        parent_key_id=parent_key_id,
        child_agent_id=child_agent_id,
        child_agent_commitment=child_agent_commitment,
        child_terminal_credential_commitment=child_terminal_credential_commitment,
        root_id=root_id,
        root_authorization_commit=root_authorization_commit,
        scope=scope,
        tool_name=tool_name,
        tool_schema_hash=tool_schema_hash,
        policy_version=policy_version,
        path_depth=path_depth,
        max_depth=max_depth,
        remaining_depth=remaining_depth,
        cost_cap=cost_cap,
        issued_at=issued_at,
        not_before=not_before,
        expires_at=expires_at,
        credential_nonce=credential_nonce,
    )
    if encode_signed_message(envelope) != signed_message:
        raise _fail("NON_CANONICAL_ENCODING", "signed message does not round-trip canonically")
    return envelope


def decode_parent_delegation_wire(wire: bytes) -> DecodedParentDelegation:
    if not isinstance(wire, (bytes, bytearray)):
        raise _fail("INVALID_WIRE", "wire must be bytes")
    data = bytes(wire)
    if len(data) < 4:
        raise _fail("TRUNCATED", "wire is shorter than the length prefix")
    signed_length = int.from_bytes(data[:4], "little")
    if signed_length > len(data) - 4:
        raise _fail("TRUNCATED", "signed_message length exceeds wire buffer")
    signed_message = data[4 : 4 + signed_length]
    signature = data[4 + signed_length :]
    if len(signature) != SIGNATURE_LENGTH:
        raise _fail("INVALID_SIGNATURE", "wire must end with exactly 64 signature bytes")
    envelope = _decode_signed_message(signed_message)
    return DecodedParentDelegation(
        envelope=envelope, signed_message=signed_message, signature=signature
    )


def sign_parent_delegation(envelope: ParentDelegation, private_key: Ed25519PrivateKey) -> bytes:
    if not isinstance(private_key, Ed25519PrivateKey):
        raise _fail("INVALID_PRIVATE_KEY", "private_key must be an Ed25519PrivateKey")
    return private_key.sign(encode_signed_message(envelope))


def verify_parent_delegation_wire(wire: bytes, public_key: Ed25519PublicKey) -> bool:
    if not isinstance(public_key, Ed25519PublicKey):
        raise _fail("INVALID_PUBLIC_KEY", "public_key must be an Ed25519PublicKey")
    decoded = decode_parent_delegation_wire(wire)
    try:
        public_key.verify(decoded.signature, decoded.signed_message)
    except InvalidSignature:
        return False
    return True


def parent_delegation_digest(signed_message: bytes) -> str:
    if not isinstance(signed_message, (bytes, bytearray)):
        raise _fail("INVALID_DIGEST_INPUT", "signed_message must be bytes")
    prefix = DOMAIN.encode("ascii") + b"\x00"
    if not bytes(signed_message).startswith(prefix):
        raise _fail("INVALID_DIGEST_INPUT", "input is not a canonical signed message")
    payload = DIGEST_DOMAIN.encode("ascii") + b"\x00" + bytes(signed_message)
    return hashlib.sha256(payload).hexdigest()
