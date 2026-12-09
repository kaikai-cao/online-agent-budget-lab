"""Parent Key Registry codec, trust, revision, revocation and verification (T2).

This module implements only the frozen Parent Key Registry semantics defined by
``docs/research/PAPER_PC_1A_PARENT_DELEGATION_PROTOCOL_DESIGN.md`` sections
6.1, 7.1-7.5, 9.4 and 11.1.  It deliberately does not implement the Runtime
Gate, CLI, Budget, Dispatch, Web registration endpoints, the Root Authorization
Anchor, or any Proof / Public-Input comparison.  Those remain in later tasks.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import struct
import tempfile
import threading
import uuid
from contextlib import closing, contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import ClassVar, Iterable, Iterator, Sequence

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .parent_delegation import (
    ParentDelegation,
    decode_parent_delegation_wire,
)
from .runtime_commitments import FR_MODULUS, terminal_exec_agent_commit

__all__ = [
    "AGENT_SUBJECT_MISMATCH",
    "AUTHORITY_KEY_EXPIRED",
    "AUTHORITY_KEY_UNKNOWN",
    "DELEGATION_REVOKED",
    "MAX_REGISTRY_AGE",
    "PARENT_KEY_EXPIRED",
    "PARENT_KEY_LOOKUP_AMBIGUOUS",
    "PARENT_KEY_NOT_YET_VALID",
    "PARENT_KEY_REUSED",
    "PARENT_KEY_REVOKED",
    "PARENT_KEY_UNKNOWN",
    "PARENT_SIGNATURE_INVALID",
    "POP_DOMAIN",
    "REGISTRY_DIGEST_DOMAIN",
    "REGISTRY_DOMAIN",
    "REGISTRY_SCHEMA_VERSION",
    "REGISTRY_SIGNATURE_INVALID",
    "REGISTRY_STALE",
    "REVOCATION_DOMAIN",
    "REVOCATION_PRINCIPAL_MISMATCH",
    "REVOCATION_ROLLBACK",
    "REVOCATION_STATE_CORRUPT",
    "REVOCATION_STATE_MISSING",
    "REVOCATION_STATE_REQUIRED",
    "AgentRecord",
    "AuthorityKeyPin",
    "DecodedParentKeyRegistry",
    "DecodedParentSerialRevocation",
    "KeyRecord",
    "ParentKeyRegistry",
    "ParentRegistryError",
    "RegistryRevocation",
    "RegistryRevisionState",
    "RevocationStore",
    "accept_parent_key_registry",
    "apply_parent_serial_revocation",
    "decode_parent_key_registry_wire",
    "decode_parent_serial_revocation_wire",
    "encode_parent_key_pop_signed_bytes",
    "encode_parent_serial_revocation_signed_bytes",
    "encode_registry_signed_bytes",
    "encode_registry_wire",
    "load_registry_revision",
    "parent_key_registry_digest",
    "persist_registry_revision",
    "verify_parent_delegation_against_registry",
    "verify_parent_key_pop",
    "verify_parent_key_registry_wire",
]

REGISTRY_DOMAIN = "P2_5_1_PARENT_KEY_REGISTRY_V1"
REGISTRY_DIGEST_DOMAIN = "P2_5_1_PARENT_KEY_REGISTRY_DIGEST_V1"
REGISTRY_SCHEMA_VERSION = 1
POP_DOMAIN = "P2_5_1_PARENT_KEY_POP_V1"
REVOCATION_DOMAIN = "P2_5_1_PARENT_DELEGATION_REVOCATION_V1"

SIGNATURE_LENGTH = 64
PUBLIC_KEY_LENGTH = 32
SERIAL_LENGTH = 16
MAX_REGISTRY_AGE = 300

REGISTRY_STALE = "REGISTRY_STALE"
REGISTRY_SIGNATURE_INVALID = "REGISTRY_SIGNATURE_INVALID"
AUTHORITY_KEY_UNKNOWN = "AUTHORITY_KEY_UNKNOWN"
AUTHORITY_KEY_EXPIRED = "AUTHORITY_KEY_EXPIRED"
AGENT_SUBJECT_MISMATCH = "AGENT_SUBJECT_MISMATCH"
PARENT_KEY_UNKNOWN = "PARENT_KEY_UNKNOWN"
PARENT_KEY_REUSED = "PARENT_KEY_REUSED"
PARENT_KEY_LOOKUP_AMBIGUOUS = "PARENT_KEY_LOOKUP_AMBIGUOUS"
PARENT_KEY_NOT_YET_VALID = "PARENT_KEY_NOT_YET_VALID"
PARENT_KEY_EXPIRED = "PARENT_KEY_EXPIRED"
PARENT_KEY_REVOKED = "PARENT_KEY_REVOKED"
PARENT_SIGNATURE_INVALID = "PARENT_SIGNATURE_INVALID"
DELEGATION_REVOKED = "DELEGATION_REVOKED"
REVOCATION_PRINCIPAL_MISMATCH = "REVOCATION_PRINCIPAL_MISMATCH"
REVOCATION_ROLLBACK = "REVOCATION_ROLLBACK"
REVOCATION_STATE_REQUIRED = "REVOCATION_STATE_REQUIRED"
REVOCATION_STATE_MISSING = "REVOCATION_STATE_MISSING"
REVOCATION_STATE_CORRUPT = "REVOCATION_STATE_CORRUPT"

_LOWER_HEX_RE = re.compile(r"^[0-9a-f]+$")
_MAX_STR_BYTES = 128
_MAX_SUBJECT_BYTES = 256
_MAX_COUNT = 1 << 32
_REGISTRY_REVISION_FILE = "registry_revision.json"
_REVOCATION_DB_FILE = "revocations.sqlite3"


class ParentRegistryError(ValueError):
    """Raised when a Registry value, wire, state or verification step fails."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        self.message = message
        super().__init__(f"{code}: {message}")


def _fail(code: str, message: str) -> "ParentRegistryError":
    return ParentRegistryError(code, message)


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
    if value != str(parsed):
        raise _fail("NON_CANONICAL_UUID", f"{name} must be a canonical lowercase UUID")
    return value


def _require_text(
    name: str, value: object, *, max_bytes: int = _MAX_STR_BYTES, allow_empty: bool = False
) -> str:
    if not isinstance(value, str):
        raise _fail("INVALID_STRING", f"{name} must be a string")
    try:
        encoded = value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise _fail("INVALID_UTF8", f"{name} is not valid UTF-8") from exc
    if not encoded and not allow_empty:
        raise _fail("EMPTY_STRING", f"{name} must not be empty")
    if len(encoded) > max_bytes:
        raise _fail("STRING_TOO_LONG", f"{name} exceeds {max_bytes} UTF-8 bytes")
    return value


def _require_fr_bytes(name: str, value: object) -> bytes:
    if not isinstance(value, (bytes, bytearray)):
        raise _fail("INVALID_FR", f"{name} must be bytes")
    raw = bytes(value)
    if len(raw) != 32:
        raise _fail("INVALID_FR", f"{name} must be exactly 32 bytes")
    if int.from_bytes(raw, "big") >= FR_MODULUS:
        raise _fail("NON_CANONICAL_FR", f"{name} must be < BLS12-381 scalar modulus")
    return raw


def _require_public_key(name: str, value: object) -> bytes:
    if not isinstance(value, (bytes, bytearray)):
        raise _fail("INVALID_PUBLIC_KEY", f"{name} must be bytes")
    raw = bytes(value)
    if len(raw) != PUBLIC_KEY_LENGTH:
        raise _fail("INVALID_PUBLIC_KEY_LENGTH", f"{name} must be exactly 32 bytes")
    return raw


def _require_serial(name: str, value: object) -> bytes:
    if not isinstance(value, (bytes, bytearray)):
        raise _fail("INVALID_SERIAL", f"{name} must be bytes")
    raw = bytes(value)
    if len(raw) != SERIAL_LENGTH:
        raise _fail("INVALID_SERIAL_LENGTH", f"{name} must be exactly 16 bytes")
    return raw


def _require_signature(name: str, value: object) -> bytes:
    if not isinstance(value, (bytes, bytearray)):
        raise _fail("INVALID_SIGNATURE", f"{name} must be bytes")
    raw = bytes(value)
    if len(raw) != SIGNATURE_LENGTH:
        raise _fail("INVALID_SIGNATURE", f"{name} must be exactly 64 bytes")
    return raw


@dataclass(frozen=True)
class AgentRecord:
    """Registry identity mapping ``agent_id <-> zkp_subject_id <-> commitment``."""

    agent_id: str
    zkp_subject_id: str
    agent_commitment: bytes

    def __post_init__(self) -> None:
        _require_uuid("agent_id", self.agent_id)
        _require_text(
            "zkp_subject_id", self.zkp_subject_id, max_bytes=_MAX_SUBJECT_BYTES
        )
        commitment = _require_fr_bytes("agent_commitment", self.agent_commitment)
        object.__setattr__(self, "agent_commitment", commitment)
        expected = terminal_exec_agent_commit(self.zkp_subject_id)
        if commitment != expected:
            raise _fail(
                AGENT_SUBJECT_MISMATCH,
                "agent_commitment must equal AgentCommit(zkp_subject_id)",
            )


@dataclass(frozen=True)
class KeyRecord:
    """Parent signing key registered under a single Agent."""

    agent_id: str
    key_id: str
    public_key: bytes
    not_before: int
    not_after: int
    revoked_at: int | None = None

    def __post_init__(self) -> None:
        _require_uuid("agent_id", self.agent_id)
        _require_text("key_id", self.key_id)
        object.__setattr__(self, "public_key", _require_public_key("public_key", self.public_key))
        _require_u64("not_before", self.not_before)
        _require_u64("not_after", self.not_after)
        if self.not_before >= self.not_after:
            raise _fail("INVALID_KEY_WINDOW", "not_before must be < not_after")
        if self.revoked_at is not None:
            _require_u64("revoked_at", self.revoked_at)


@dataclass(frozen=True)
class RegistryRevocation:
    """Delegation-serial revocation principal ``(agent, key, serial)``."""

    parent_agent_id: str
    parent_key_id: str
    delegation_serial: bytes
    revoked_at: int
    reason: str = ""

    def __post_init__(self) -> None:
        _require_uuid("parent_agent_id", self.parent_agent_id)
        _require_text("parent_key_id", self.parent_key_id)
        object.__setattr__(
            self, "delegation_serial", _require_serial("delegation_serial", self.delegation_serial)
        )
        _require_u64("revoked_at", self.revoked_at)
        _require_text("reason", self.reason, allow_empty=True)


def _sorted_unique(
    records: Sequence[object],
    sort_key,
    dupe_code: str,
    description: str,
) -> tuple[object, ...]:
    materialized = tuple(records)
    keys = [sort_key(record) for record in materialized]
    for previous, current in zip(keys, keys[1:]):
        if current < previous:
            raise _fail("NOT_SORTED", f"{description} must be sorted by raw UTF-8 bytes")
        if current == previous:
            raise _fail(dupe_code, f"duplicate {description} entry")
    return materialized


@dataclass(frozen=True)
class ParentKeyRegistry:
    """A complete, internally consistent Registry revision."""

    revision: int
    authority_key_id: str
    issued_at: int
    valid_until: int
    agents: tuple[AgentRecord, ...]
    keys: tuple[KeyRecord, ...]
    revocations: tuple[RegistryRevocation, ...]

    schema_version: ClassVar[int] = REGISTRY_SCHEMA_VERSION

    def __post_init__(self) -> None:
        _require_u64("revision", self.revision)
        _require_text("authority_key_id", self.authority_key_id)
        _require_u64("issued_at", self.issued_at)
        _require_u64("valid_until", self.valid_until)
        if self.issued_at >= self.valid_until:
            raise _fail("INVALID_VALIDITY_WINDOW", "issued_at must be < valid_until")

        for record in self.agents:
            if not isinstance(record, AgentRecord):
                raise _fail("INVALID_AGENT", "agents must contain AgentRecord values")
        agents = _sorted_unique(
            self.agents,
            lambda record: (record.agent_id.encode("utf-8"),),
            "DUPLICATE_AGENT",
            "agents",
        )
        subject_bytes = [record.zkp_subject_id.encode("utf-8") for record in agents]
        if len(set(subject_bytes)) != len(subject_bytes):
            raise _fail("DUPLICATE_SUBJECT", "a zkp_subject_id must map to exactly one agent")
        object.__setattr__(self, "agents", agents)
        agent_ids = {record.agent_id for record in agents}

        for record in self.keys:
            if not isinstance(record, KeyRecord):
                raise _fail("INVALID_KEY", "keys must contain KeyRecord values")
        keys = _sorted_unique(
            self.keys,
            lambda record: (record.agent_id.encode("utf-8"), record.key_id.encode("utf-8")),
            "DUPLICATE_PARENT_KEY",
            "keys",
        )
        for record in keys:
            if record.agent_id not in agent_ids:
                raise _fail(
                    PARENT_KEY_UNKNOWN,
                    f"key {record.key_id!r} references an unknown agent",
                )
        compound_public = [(record.agent_id.encode(), record.public_key) for record in keys]
        if len(set(compound_public)) != len(compound_public):
            raise _fail(
                "DUPLICATE_PARENT_PUBLIC_KEY",
                "the same public key may not be registered twice for one agent",
            )
        owner_by_public: dict[bytes, str] = {}
        for record in keys:
            owner = owner_by_public.setdefault(record.public_key, record.agent_id)
            if owner != record.agent_id:
                raise _fail(
                    PARENT_KEY_REUSED,
                    "the same public key may not be registered to two agents",
                )
        object.__setattr__(self, "keys", keys)

        for record in self.revocations:
            if not isinstance(record, RegistryRevocation):
                raise _fail("INVALID_REVOCATION", "revocations must contain RegistryRevocation values")
        revocations = _sorted_unique(
            self.revocations,
            lambda record: (
                record.parent_agent_id.encode("utf-8"),
                record.parent_key_id.encode("utf-8"),
                record.delegation_serial,
            ),
            "DUPLICATE_REVOCATION",
            "revocations",
        )
        object.__setattr__(self, "revocations", revocations)

    def lookup_agent(self, agent_id: str) -> AgentRecord:
        for record in self.agents:
            if record.agent_id == agent_id:
                return record
        raise _fail(PARENT_KEY_UNKNOWN, f"unknown agent_id {agent_id!r}")

    def lookup_key(self, agent_id: str, key_id: str) -> KeyRecord:
        matches = [
            record
            for record in self.keys
            if record.agent_id == agent_id and record.key_id == key_id
        ]
        if not matches:
            raise _fail(
                PARENT_KEY_UNKNOWN,
                f"no key registered for compound lookup ({agent_id!r}, {key_id!r})",
            )
        if len(matches) > 1:
            raise _fail(
                PARENT_KEY_LOOKUP_AMBIGUOUS,
                "compound key lookup did not resolve to exactly one public key",
            )
        return matches[0]


@dataclass(frozen=True)
class AuthorityKeyPin:
    """Offline-pinned Registry Authority public key."""

    key_id: str
    public_key: bytes
    not_after: int | None = None

    def __post_init__(self) -> None:
        _require_text("key_id", self.key_id)
        object.__setattr__(self, "public_key", _require_public_key("public_key", self.public_key))
        if self.not_after is not None:
            _require_u64("not_after", self.not_after)


@dataclass(frozen=True)
class DecodedParentKeyRegistry:
    registry: ParentKeyRegistry
    registry_signed_bytes: bytes
    signature: bytes


@dataclass(frozen=True)
class DecodedParentSerialRevocation:
    revocation: RegistryRevocation
    signed_bytes: bytes
    signature: bytes


def _u32(value: int) -> bytes:
    return struct.pack("<I", value)


def _u64(value: int) -> bytes:
    return struct.pack("<Q", value)


def _tlv(value: str) -> bytes:
    raw = value.encode("utf-8")
    return _u32(len(raw)) + raw


def encode_registry_signed_bytes(registry: ParentKeyRegistry) -> bytes:
    """Encode the exact signed byte string (section 7.1)."""

    if not isinstance(registry, ParentKeyRegistry):
        raise _fail("INVALID_REGISTRY", "registry must be a ParentKeyRegistry")
    parts: list[bytes] = [
        REGISTRY_DOMAIN.encode("ascii"),
        b"\x00",
        _u32(REGISTRY_SCHEMA_VERSION),
        _u64(registry.revision),
        _tlv(registry.authority_key_id),
        _u64(registry.issued_at),
        _u64(registry.valid_until),
        _u32(len(registry.agents)),
    ]
    for agent in registry.agents:
        parts.append(_tlv(agent.agent_id))
        parts.append(_tlv(agent.zkp_subject_id))
        parts.append(agent.agent_commitment)
    parts.append(_u32(len(registry.keys)))
    for key in registry.keys:
        parts.append(_tlv(key.agent_id))
        parts.append(_tlv(key.key_id))
        parts.append(key.public_key)
        parts.append(_u64(key.not_before))
        parts.append(_u64(key.not_after))
        if key.revoked_at is None:
            parts.append(b"\x00")
        else:
            parts.append(b"\x01" + _u64(key.revoked_at))
    parts.append(_u32(len(registry.revocations)))
    for revocation in registry.revocations:
        parts.append(_tlv(revocation.parent_agent_id))
        parts.append(_tlv(revocation.parent_key_id))
        parts.append(revocation.delegation_serial)
        parts.append(_u64(revocation.revoked_at))
        parts.append(_tlv(revocation.reason))
    return b"".join(parts)


def encode_registry_wire(registry: ParentKeyRegistry, signature: bytes) -> bytes:
    signature = _require_signature("signature", signature)
    signed_bytes = encode_registry_signed_bytes(registry)
    return _u32(len(signed_bytes)) + signed_bytes + signature


def parent_key_registry_digest(registry_signed_bytes: bytes) -> str:
    if not isinstance(registry_signed_bytes, (bytes, bytearray)):
        raise _fail("INVALID_DIGEST_INPUT", "registry_signed_bytes must be bytes")
    data = bytes(registry_signed_bytes)
    prefix = REGISTRY_DOMAIN.encode("ascii") + b"\x00"
    if not data.startswith(prefix):
        raise _fail("INVALID_DIGEST_INPUT", "input is not a canonical registry signed message")
    payload = REGISTRY_DIGEST_DOMAIN.encode("ascii") + b"\x00" + data
    return hashlib.sha256(payload).hexdigest()


class _Reader:
    __slots__ = ("_data", "_pos")

    def __init__(self, data: bytes) -> None:
        self._data = data
        self._pos = 0

    def remaining(self) -> int:
        return len(self._data) - self._pos

    def take(self, length: int) -> bytes:
        if length < 0:
            raise _fail("NEGATIVE_LENGTH", "length must not be negative")
        if length > self.remaining():
            raise _fail("TRUNCATED", "not enough bytes in registry buffer")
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

    def bytes32(self, name: str) -> bytes:
        return _require_fr_bytes(name, self.take(32))

    def public_key(self) -> bytes:
        raw = self.take(PUBLIC_KEY_LENGTH)
        if len(raw) != PUBLIC_KEY_LENGTH:
            raise _fail("INVALID_PUBLIC_KEY_LENGTH", "public key must be 32 bytes")
        return raw

    def serial(self) -> bytes:
        return self.take(SERIAL_LENGTH)

    def _count(self) -> int:
        count = self.u32()
        if count > self.remaining():
            raise _fail("TRUNCATED", "count exceeds the remaining buffer")
        return count


def _decode_registry_signed_bytes(signed_bytes: bytes) -> ParentKeyRegistry:
    prefix = REGISTRY_DOMAIN.encode("ascii") + b"\x00"
    if not signed_bytes.startswith(prefix):
        raise _fail("INVALID_DOMAIN", "registry domain prefix does not match")
    reader = _Reader(signed_bytes[len(prefix) :])
    if reader.u32() != REGISTRY_SCHEMA_VERSION:
        raise _fail("INVALID_SCHEMA_VERSION", "schema version must be 1")
    revision = reader.u64()
    authority_key_id = reader.text()
    issued_at = reader.u64()
    valid_until = reader.u64()

    agents: list[AgentRecord] = []
    for _ in range(reader._count()):
        agent_id = reader.text()
        zkp_subject_id = reader.text()
        commitment = reader.bytes32("agent_commitment")
        agents.append(AgentRecord(agent_id, zkp_subject_id, commitment))

    keys: list[KeyRecord] = []
    for _ in range(reader._count()):
        agent_id = reader.text()
        key_id = reader.text()
        public_key = reader.public_key()
        not_before = reader.u64()
        not_after = reader.u64()
        status = reader.take(1)
        if status == b"\x00":
            revoked_at = None
        elif status == b"\x01":
            revoked_at = reader.u64()
        else:
            raise _fail("INVALID_STATUS_BYTE", "key status byte must be 0x00 or 0x01")
        keys.append(KeyRecord(agent_id, key_id, public_key, not_before, not_after, revoked_at))

    revocations: list[RegistryRevocation] = []
    for _ in range(reader._count()):
        parent_agent_id = reader.text()
        parent_key_id = reader.text()
        delegation_serial = reader.serial()
        revoked_at = reader.u64()
        reason = reader.text()
        revocations.append(
            RegistryRevocation(
                parent_agent_id, parent_key_id, delegation_serial, revoked_at, reason
            )
        )

    if reader.remaining() != 0:
        raise _fail("TRAILING_BYTES", "registry signed message has trailing bytes")

    registry = ParentKeyRegistry(
        revision=revision,
        authority_key_id=authority_key_id,
        issued_at=issued_at,
        valid_until=valid_until,
        agents=tuple(agents),
        keys=tuple(keys),
        revocations=tuple(revocations),
    )
    if encode_registry_signed_bytes(registry) != signed_bytes:
        raise _fail("NON_CANONICAL_ENCODING", "registry does not round-trip canonically")
    return registry


def decode_parent_key_registry_wire(wire: bytes) -> DecodedParentKeyRegistry:
    if not isinstance(wire, (bytes, bytearray)):
        raise _fail("INVALID_WIRE", "wire must be bytes")
    data = bytes(wire)
    if len(data) < 4:
        raise _fail("TRUNCATED", "wire is shorter than the length prefix")
    signed_length = int.from_bytes(data[:4], "little")
    if signed_length > len(data) - 4:
        raise _fail("TRUNCATED", "signed bytes length exceeds the wire buffer")
    signed_bytes = data[4 : 4 + signed_length]
    signature = data[4 + signed_length :]
    signature = _require_signature("signature", signature)
    registry = _decode_registry_signed_bytes(signed_bytes)
    return DecodedParentKeyRegistry(
        registry=registry, registry_signed_bytes=signed_bytes, signature=signature
    )


def _normalize_pins(pins: object) -> tuple[AuthorityKeyPin, ...]:
    if isinstance(pins, AuthorityKeyPin):
        return (pins,)
    if isinstance(pins, (str, bytes, bytearray)) or not isinstance(pins, Iterable):
        raise _fail("INVALID_AUTHORITY_PINS", "authority pins must be an iterable")
    materialized = tuple(pins)
    if not materialized:
        raise _fail("INVALID_AUTHORITY_PINS", "at least one authority pin is required")
    for pin in materialized:
        if not isinstance(pin, AuthorityKeyPin):
            raise _fail("INVALID_AUTHORITY_PINS", "authority pins must be AuthorityKeyPin values")
    return materialized


def verify_parent_key_registry_wire(
    wire: bytes,
    authority_key_pins: object,
    *,
    now: int | None = None,
) -> ParentKeyRegistry:
    """Decode, pin-check and Ed25519-verify a Registry wire.

    The trust root never comes from the document itself: only the offline
    ``AuthorityKeyPin`` set may validate ``authority_key_id``.
    """

    decoded = decode_parent_key_registry_wire(wire)
    registry = decoded.registry
    pins = _normalize_pins(authority_key_pins)
    matches = [pin for pin in pins if pin.key_id == registry.authority_key_id]
    if not matches:
        raise _fail(
            AUTHORITY_KEY_UNKNOWN,
            f"authority_key_id {registry.authority_key_id!r} is not pinned",
        )
    if len(matches) > 1:
        raise _fail("AUTHORITY_KEY_AMBIGUOUS", "authority_key_id is pinned more than once")
    pin = matches[0]
    if now is not None:
        _require_u64("now", now)
        if pin.not_after is not None and now >= pin.not_after:
            raise _fail(AUTHORITY_KEY_EXPIRED, "the pinned authority key has expired")
    public_key = Ed25519PublicKey.from_public_bytes(pin.public_key)
    try:
        public_key.verify(decoded.signature, decoded.registry_signed_bytes)
    except InvalidSignature as exc:
        raise _fail(REGISTRY_SIGNATURE_INVALID, "registry authority signature is invalid") from exc
    return registry


@dataclass(frozen=True)
class RegistryRevisionState:
    revision: int
    digest: str
    accepted_at: int


def load_registry_revision(state_dir: str | os.PathLike[str]) -> RegistryRevisionState | None:
    path = Path(state_dir) / _REGISTRY_REVISION_FILE
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise _fail("REGISTRY_STATE_CORRUPT", "persisted revision state is unreadable") from exc
    if not isinstance(data, dict):
        raise _fail("REGISTRY_STATE_CORRUPT", "persisted revision state must be an object")
    revision = data.get("revision")
    digest = data.get("digest")
    accepted_at = data.get("accepted_at")
    if type(revision) is not int or revision < 0:
        raise _fail("REGISTRY_STATE_CORRUPT", "persisted revision must be a u64")
    if (
        not isinstance(digest, str)
        or len(digest) != 64
        or not _LOWER_HEX_RE.fullmatch(digest)
    ):
        raise _fail("REGISTRY_STATE_CORRUPT", "persisted digest must be 64 lowercase hex")
    if type(accepted_at) is not int or accepted_at < 0:
        raise _fail("REGISTRY_STATE_CORRUPT", "persisted accepted_at must be a u64")
    return RegistryRevisionState(revision, digest, accepted_at)


def persist_registry_revision(
    state_dir: str | os.PathLike[str],
    revision: int,
    digest: str,
    accepted_at: int,
) -> None:
    """Atomically persist ``{revision, digest, accepted_at}`` with fsync."""

    _require_u64("revision", revision)
    _require_u64("accepted_at", accepted_at)
    if not isinstance(digest, str) or len(digest) != 64 or not _LOWER_HEX_RE.fullmatch(digest):
        raise _fail("INVALID_DIGEST", "digest must be 64 lowercase hex")
    directory = Path(state_dir)
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / _REGISTRY_REVISION_FILE
    payload = json.dumps(
        {"revision": revision, "digest": digest, "accepted_at": accepted_at},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    descriptor, temp_name = tempfile.mkstemp(prefix=".registry_revision.", dir=directory)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_name, path)
    except BaseException as exc:
        try:
            os.unlink(temp_name)
        except OSError:
            pass
        raise _fail("REGISTRY_STATE_WRITE_FAILED", "failed to persist registry revision") from exc


_REVOCATION_SCHEMA_VERSION = "P2_5_1_REVOCATION_STORE_V1"
_REQUIRED_TABLES: dict[str, tuple[str, ...]] = {
    "serial_revocations": (
        "parent_agent_id",
        "parent_key_id",
        "delegation_serial",
        "revoked_at",
        "reason",
        "source",
    ),
    "key_revocations": ("agent_id", "key_id", "revoked_at"),
    "store_meta": ("id", "integrity_digest"),
}

_THREAD_LOCKS: dict[str, threading.Lock] = {}
_THREAD_LOCKS_GUARD = threading.Lock()


def _thread_lock_for(directory: Path) -> threading.Lock:
    key = str(directory.resolve())
    with _THREAD_LOCKS_GUARD:
        lock = _THREAD_LOCKS.get(key)
        if lock is None:
            lock = threading.Lock()
            _THREAD_LOCKS[key] = lock
    return lock


@contextmanager
def _state_lock(state_dir: str | os.PathLike[str]) -> Iterator[None]:
    """Serialize Registry accept/revocation updates across threads and processes."""

    directory = Path(state_dir)
    directory.mkdir(parents=True, exist_ok=True)
    with _thread_lock_for(directory):
        handle = open(directory / ".registry_accept.lock", "a+b")
        try:
            if os.name == "nt":
                import msvcrt

                handle.seek(0, os.SEEK_END)
                if handle.tell() == 0:
                    handle.write(b"\0")
                    handle.flush()
                handle.seek(0)
                msvcrt.locking(handle.fileno(), msvcrt.LK_LOCK, 1)
            else:
                import fcntl

                fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                if os.name == "nt":
                    handle.seek(0)
                    msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
                else:
                    fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
        finally:
            handle.close()


def _compute_store_digest(connection: sqlite3.Connection) -> str:
    serial_rows = connection.execute(
        "SELECT parent_agent_id, parent_key_id, delegation_serial, revoked_at, reason, source "
        "FROM serial_revocations "
        "ORDER BY parent_agent_id, parent_key_id, delegation_serial, source"
    ).fetchall()
    key_rows = connection.execute(
        "SELECT agent_id, key_id, revoked_at FROM key_revocations ORDER BY agent_id, key_id"
    ).fetchall()
    lines = [_REVOCATION_SCHEMA_VERSION]
    for row in serial_rows:
        lines.append("S|" + "|".join(str(value) for value in row))
    for row in key_rows:
        lines.append("K|" + "|".join(str(value) for value in row))
    return hashlib.sha256("\n".join(lines).encode("utf-8")).hexdigest()


class RevocationStore:
    """SQLite-backed union of Registry and Parent-submitted revocations.

    The store carries an integrity digest over every row.  A pre-existing store
    whose schema, integrity check or digest does not match fails closed instead
    of being silently re-created.  Once an accepted ``registry_revision.json``
    exists, the database must already exist; this check is derived from the
    state directory itself and cannot be bypassed by a caller argument.
    """

    def __init__(self, state_dir: str | os.PathLike[str]) -> None:
        directory = Path(state_dir)
        directory.mkdir(parents=True, exist_ok=True)
        self._path = directory / _REVOCATION_DB_FILE
        revision_exists = load_registry_revision(directory) is not None
        existed = self._path.exists()
        if revision_exists and not existed:
            raise _fail(
                REVOCATION_STATE_MISSING,
                "registry revision exists but the revocations database is missing",
            )
        try:
            with closing(self._connect()) as connection, connection:
                if existed:
                    self._validate_existing(connection)
                else:
                    self._initialize(connection)
        except ParentRegistryError:
            raise
        except (sqlite3.DatabaseError, OSError) as exc:
            raise _fail(
                REVOCATION_STATE_CORRUPT, "the revocations database is unreadable"
            ) from exc

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self._path, timeout=10)

    def _initialize(self, connection: sqlite3.Connection) -> None:
        connection.executescript(
            """
            CREATE TABLE serial_revocations (
                parent_agent_id TEXT NOT NULL,
                parent_key_id TEXT NOT NULL,
                delegation_serial TEXT NOT NULL,
                revoked_at INTEGER NOT NULL,
                reason TEXT NOT NULL,
                source TEXT NOT NULL CHECK (source IN ('registry', 'local')),
                PRIMARY KEY (
                    parent_agent_id, parent_key_id, delegation_serial, source
                )
            );
            CREATE TABLE key_revocations (
                agent_id TEXT NOT NULL,
                key_id TEXT NOT NULL,
                revoked_at INTEGER NOT NULL,
                PRIMARY KEY (agent_id, key_id)
            );
            CREATE TABLE store_meta (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                integrity_digest TEXT NOT NULL
            );
            """
        )
        self._refresh_meta(connection)

    def _validate_existing(self, connection: sqlite3.Connection) -> None:
        check = connection.execute("PRAGMA integrity_check").fetchone()
        if not check or check[0] != "ok":
            raise _fail(REVOCATION_STATE_CORRUPT, "revocations database integrity check failed")
        for table, columns in _REQUIRED_TABLES.items():
            info = connection.execute(f"PRAGMA table_info({table})").fetchall()
            names = {row[1] for row in info}
            if not set(columns).issubset(names):
                raise _fail(
                    REVOCATION_STATE_CORRUPT,
                    f"revocations database is missing table or columns: {table}",
                )
        meta = connection.execute(
            "SELECT integrity_digest FROM store_meta WHERE id = 1"
        ).fetchone()
        if meta is None:
            raise _fail(REVOCATION_STATE_CORRUPT, "revocations database has no integrity metadata")
        if meta[0] != _compute_store_digest(connection):
            raise _fail(
                REVOCATION_STATE_CORRUPT,
                "revocations database content does not match its integrity metadata",
            )

    def _refresh_meta(self, connection: sqlite3.Connection) -> None:
        digest = _compute_store_digest(connection)
        connection.execute(
            "INSERT INTO store_meta (id, integrity_digest) VALUES (1, ?) "
            "ON CONFLICT (id) DO UPDATE SET integrity_digest = excluded.integrity_digest",
            (digest,),
        )

    def check_registry_monotonic(self, registry: ParentKeyRegistry) -> None:
        with closing(self._connect()) as connection, connection:
            rows = connection.execute(
                "SELECT parent_agent_id, parent_key_id, delegation_serial, revoked_at "
                "FROM serial_revocations WHERE source = 'registry'"
            ).fetchall()
            targets = {
                (record.parent_agent_id, record.parent_key_id, record.delegation_serial.hex()):
                record.revoked_at
                for record in registry.revocations
            }
            for agent_id, key_id, serial_hex, revoked_at in rows:
                compound = (agent_id, key_id, serial_hex)
                if compound not in targets:
                    raise _fail(
                        REVOCATION_ROLLBACK,
                        "a previously accepted registry serial revocation is missing",
                    )
                if targets[compound] < revoked_at:
                    raise _fail(
                        REVOCATION_ROLLBACK,
                        "a registry serial revocation timestamp moved backwards",
                    )
            key_rows = connection.execute(
                "SELECT agent_id, key_id, revoked_at FROM key_revocations"
            ).fetchall()
            keys = {(record.agent_id, record.key_id): record for record in registry.keys}
            for agent_id, key_id, revoked_at in key_rows:
                record = keys.get((agent_id, key_id))
                if record is None:
                    raise _fail(
                        REVOCATION_ROLLBACK,
                        "a previously revoked parent key disappeared from the registry",
                    )
                if record.revoked_at is None:
                    raise _fail(
                        REVOCATION_ROLLBACK,
                        "a revoked parent key may not be restored to revoked_at = null",
                    )
                if record.revoked_at != revoked_at:
                    raise _fail(
                        REVOCATION_ROLLBACK,
                        "a parent key revocation timestamp is not monotonic",
                    )

    def record_registry(self, registry: ParentKeyRegistry) -> None:
        with closing(self._connect()) as connection, connection:
            for record in registry.revocations:
                connection.execute(
                    """
                    INSERT INTO serial_revocations (
                        parent_agent_id, parent_key_id, delegation_serial,
                        revoked_at, reason, source
                    ) VALUES (?, ?, ?, ?, ?, 'registry')
                    ON CONFLICT (
                        parent_agent_id, parent_key_id, delegation_serial, source
                    ) DO UPDATE SET
                        revoked_at = MAX(revoked_at, excluded.revoked_at),
                        reason = CASE WHEN excluded.revoked_at >= revoked_at
                                      THEN excluded.reason ELSE reason END
                    """,
                    (
                        record.parent_agent_id,
                        record.parent_key_id,
                        record.delegation_serial.hex(),
                        record.revoked_at,
                        record.reason,
                    ),
                )
            for record in registry.keys:
                if record.revoked_at is None:
                    continue
                connection.execute(
                    """
                    INSERT INTO key_revocations (agent_id, key_id, revoked_at)
                    VALUES (?, ?, ?)
                    ON CONFLICT (agent_id, key_id) DO UPDATE SET
                        revoked_at = excluded.revoked_at
                    """,
                    (record.agent_id, record.key_id, record.revoked_at),
                )
            self._refresh_meta(connection)

    def record_local(self, revocation: RegistryRevocation) -> None:
        with closing(self._connect()) as connection, connection:
            connection.execute(
                """
                INSERT INTO serial_revocations (
                    parent_agent_id, parent_key_id, delegation_serial,
                    revoked_at, reason, source
                ) VALUES (?, ?, ?, ?, ?, 'local')
                ON CONFLICT (
                    parent_agent_id, parent_key_id, delegation_serial, source
                ) DO UPDATE SET
                    revoked_at = MAX(revoked_at, excluded.revoked_at),
                    reason = CASE WHEN excluded.revoked_at >= revoked_at
                                  THEN excluded.reason ELSE reason END
                """,
                (
                    revocation.parent_agent_id,
                    revocation.parent_key_id,
                    revocation.delegation_serial.hex(),
                    revocation.revoked_at,
                    revocation.reason,
                ),
            )
            self._refresh_meta(connection)

    def serial_revoked_at(
        self, parent_agent_id: str, parent_key_id: str, delegation_serial: bytes
    ) -> int | None:
        with closing(self._connect()) as connection, connection:
            row = connection.execute(
                "SELECT MAX(revoked_at) FROM serial_revocations "
                "WHERE parent_agent_id = ? AND parent_key_id = ? AND delegation_serial = ?",
                (parent_agent_id, parent_key_id, delegation_serial.hex()),
            ).fetchone()
        return row[0] if row and row[0] is not None else None

    def key_revoked_at(self, agent_id: str, key_id: str) -> int | None:
        with closing(self._connect()) as connection, connection:
            row = connection.execute(
                "SELECT revoked_at FROM key_revocations WHERE agent_id = ? AND key_id = ?",
                (agent_id, key_id),
            ).fetchone()
        return row[0] if row is not None else None


def accept_parent_key_registry(
    wire: bytes,
    authority_key_pins: object,
    *,
    state_dir: str | os.PathLike[str],
    now: int,
) -> ParentKeyRegistry:
    """Verify freshness/revision/revocations and atomically accept a Registry."""

    _require_u64("now", now)
    registry = verify_parent_key_registry_wire(wire, authority_key_pins, now=now)
    if not (registry.issued_at <= now < registry.valid_until):
        raise _fail(REGISTRY_STALE, "registry is outside its issued_at/valid_until window")
    if now - registry.issued_at > MAX_REGISTRY_AGE:
        raise _fail(REGISTRY_STALE, "registry exceeds MAX_REGISTRY_AGE seconds")

    signed_bytes = encode_registry_signed_bytes(registry)
    digest = parent_key_registry_digest(signed_bytes)

    with _state_lock(state_dir):
        persisted = load_registry_revision(state_dir)
        store = RevocationStore(state_dir)
        if persisted is not None:
            if registry.revision < persisted.revision:
                raise _fail("REGISTRY_REVISION_ROLLBACK", "registry revision moved backwards")
            if registry.revision == persisted.revision:
                if digest != persisted.digest:
                    raise _fail(
                        "REGISTRY_DIGEST_CONFLICT",
                        "same revision with a different registry digest",
                    )
                # Idempotent refresh still proves the revocation state is intact.
                store.check_registry_monotonic(registry)
                store.record_registry(registry)
                return registry

        store.check_registry_monotonic(registry)
        store.record_registry(registry)
        persist_registry_revision(state_dir, registry.revision, digest, now)
    return registry


def encode_parent_key_pop_signed_bytes(
    agent_id: str, key_id: str, public_key: bytes
) -> bytes:
    """Encode the exact Parent Key Proof-of-Possession signed bytes."""

    _require_uuid("agent_id", agent_id)
    _require_text("key_id", key_id)
    public_key = _require_public_key("public_key", public_key)
    return b"".join(
        [
            POP_DOMAIN.encode("ascii"),
            b"\x00",
            _u32(REGISTRY_SCHEMA_VERSION),
            _tlv(agent_id),
            _tlv(key_id),
            public_key,
        ]
    )


def verify_parent_key_pop(
    agent_id: str,
    key_id: str,
    public_key: bytes,
    pop_signature: bytes,
) -> bool:
    """Verify that the applicant controls the private key for ``public_key``."""

    signed_bytes = encode_parent_key_pop_signed_bytes(agent_id, key_id, public_key)
    signature = _require_signature("pop_signature", pop_signature)
    verifier = Ed25519PublicKey.from_public_bytes(bytes(public_key))
    try:
        verifier.verify(signature, signed_bytes)
    except InvalidSignature:
        return False
    return True


def encode_parent_serial_revocation_signed_bytes(
    revocation: RegistryRevocation,
) -> bytes:
    if not isinstance(revocation, RegistryRevocation):
        raise _fail("INVALID_REVOCATION", "revocation must be a RegistryRevocation")
    return b"".join(
        [
            REVOCATION_DOMAIN.encode("ascii"),
            b"\x00",
            _u32(REGISTRY_SCHEMA_VERSION),
            _tlv(revocation.parent_agent_id),
            _tlv(revocation.parent_key_id),
            revocation.delegation_serial,
            _u64(revocation.revoked_at),
        ]
    )


def decode_parent_serial_revocation_wire(wire: bytes) -> DecodedParentSerialRevocation:
    if not isinstance(wire, (bytes, bytearray)):
        raise _fail("INVALID_WIRE", "wire must be bytes")
    data = bytes(wire)
    if len(data) < 4:
        raise _fail("TRUNCATED", "wire is shorter than the length prefix")
    signed_length = int.from_bytes(data[:4], "little")
    if signed_length > len(data) - 4:
        raise _fail("TRUNCATED", "signed bytes length exceeds the wire buffer")
    signed_bytes = data[4 : 4 + signed_length]
    signature = _require_signature("signature", data[4 + signed_length :])

    prefix = REVOCATION_DOMAIN.encode("ascii") + b"\x00"
    if not signed_bytes.startswith(prefix):
        raise _fail("INVALID_DOMAIN", "revocation domain prefix does not match")
    reader = _Reader(signed_bytes[len(prefix) :])
    if reader.u32() != REGISTRY_SCHEMA_VERSION:
        raise _fail("INVALID_SCHEMA_VERSION", "schema version must be 1")
    parent_agent_id = reader.text()
    parent_key_id = reader.text()
    delegation_serial = reader.take(SERIAL_LENGTH)
    revoked_at = reader.u64()
    if reader.remaining() != 0:
        raise _fail("TRAILING_BYTES", "revocation signed message has trailing bytes")
    revocation = RegistryRevocation(
        parent_agent_id, parent_key_id, delegation_serial, revoked_at, ""
    )
    if encode_parent_serial_revocation_signed_bytes(revocation) != signed_bytes:
        raise _fail("NON_CANONICAL_ENCODING", "revocation does not round-trip canonically")
    return DecodedParentSerialRevocation(
        revocation=revocation, signed_bytes=signed_bytes, signature=signature
    )


def _unwrap_envelope(credential: object) -> ParentDelegation:
    envelope = getattr(credential, "envelope", credential)
    if not isinstance(envelope, ParentDelegation):
        raise _fail("INVALID_CREDENTIAL", "credential must be a ParentDelegation")
    return envelope


def apply_parent_serial_revocation(
    revocation_wire: bytes,
    credential: object,
    registry: ParentKeyRegistry,
    state_dir: str | os.PathLike[str],
) -> RegistryRevocation:
    """Verify a Parent-signed serial revocation, then persist it locally."""

    if not isinstance(registry, ParentKeyRegistry):
        raise _fail("INVALID_REGISTRY", "registry must be a ParentKeyRegistry")
    decoded = decode_parent_serial_revocation_wire(revocation_wire)
    revocation = decoded.revocation
    key = registry.lookup_key(revocation.parent_agent_id, revocation.parent_key_id)
    verifier = Ed25519PublicKey.from_public_bytes(key.public_key)
    try:
        verifier.verify(decoded.signature, decoded.signed_bytes)
    except InvalidSignature as exc:
        raise _fail(PARENT_SIGNATURE_INVALID, "revocation signature is invalid") from exc

    envelope = _unwrap_envelope(credential)
    if (
        envelope.parent_agent_id != revocation.parent_agent_id
        or envelope.parent_key_id != revocation.parent_key_id
        or bytes.fromhex(envelope.delegation_serial) != revocation.delegation_serial
    ):
        raise _fail(
            REVOCATION_PRINCIPAL_MISMATCH,
            "revocation principal does not match the delegation credential",
        )

    with _state_lock(state_dir):
        store = RevocationStore(state_dir)
        store.record_local(revocation)
    return revocation


def verify_parent_delegation_against_registry(
    delegation_wire: bytes,
    registry: ParentKeyRegistry,
    *,
    now: int,
    revocations: RevocationStore | None = None,
) -> ParentDelegation:
    """Run the frozen steps 2-7 against an already trusted Registry.

    Step 1 (Registry trust) is the caller's responsibility; this function never
    consumes an unverified Registry.  The Parent signature is always verified
    before the untrusted ``issued_at`` may influence any key-time decision.
    """

    if not isinstance(registry, ParentKeyRegistry):
        raise _fail("INVALID_REGISTRY", "registry must be a ParentKeyRegistry")
    if not isinstance(revocations, RevocationStore):
        raise _fail(
            REVOCATION_STATE_REQUIRED,
            "a RevocationStore proving serial/key revocation state is required",
        )
    _require_u64("now", now)

    decoded = decode_parent_delegation_wire(delegation_wire)
    envelope = decoded.envelope

    key = registry.lookup_key(envelope.parent_agent_id, envelope.parent_key_id)
    verifier = Ed25519PublicKey.from_public_bytes(key.public_key)
    try:
        verifier.verify(decoded.signature, decoded.signed_message)
    except InvalidSignature as exc:
        raise _fail(PARENT_SIGNATURE_INVALID, "parent delegation signature is invalid") from exc

    if envelope.issued_at < key.not_before:
        raise _fail(
            PARENT_KEY_NOT_YET_VALID,
            "the parent key was not yet valid when the delegation was issued",
        )
    if envelope.issued_at >= key.not_after:
        raise _fail(
            PARENT_KEY_EXPIRED,
            "the parent key had expired when the delegation was issued",
        )
    if now < key.not_before:
        raise _fail(PARENT_KEY_NOT_YET_VALID, "the parent key is not yet valid now")
    if now >= key.not_after:
        raise _fail(PARENT_KEY_EXPIRED, "the parent key has expired now")

    if key.revoked_at is not None and now >= key.revoked_at:
        raise _fail(PARENT_KEY_REVOKED, "the parent key is revoked")
    stored_key_revoked_at = revocations.key_revoked_at(
        envelope.parent_agent_id, envelope.parent_key_id
    )
    if stored_key_revoked_at is not None and now >= stored_key_revoked_at:
        raise _fail(PARENT_KEY_REVOKED, "the parent key has a persisted revocation")

    delegation_serial = bytes.fromhex(envelope.delegation_serial)
    for record in registry.revocations:
        if (
            record.parent_agent_id == envelope.parent_agent_id
            and record.parent_key_id == envelope.parent_key_id
            and record.delegation_serial == delegation_serial
            and now >= record.revoked_at
        ):
            raise _fail(DELEGATION_REVOKED, "the delegation serial is revoked")
    stored_serial_revoked_at = revocations.serial_revoked_at(
        envelope.parent_agent_id, envelope.parent_key_id, delegation_serial
    )
    if stored_serial_revoked_at is not None and now >= stored_serial_revoked_at:
        raise _fail(DELEGATION_REVOKED, "the delegation serial has a persisted revocation")
    return envelope
