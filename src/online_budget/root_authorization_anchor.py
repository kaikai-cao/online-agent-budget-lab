"""Root Authorization Anchor codec, trust, freshness, revision and binding.

Implements the frozen section 7.6 of
``docs/research/PAPER_PC_1A_PARENT_DELEGATION_PROTOCOL_DESIGN.md``.

This module is deliberately limited to the Anchor protocol layer.  It does not
implement the Runtime Gate, CLI, Budget, Dispatch, Web endpoints, the Parent Key
Registry, or Parent Delegation.  The Root Authorization Commitment itself is
produced and independently verified by the existing Rust Native Poseidon helper
and R1CS gadget; this module never re-implements Poseidon.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import struct
import tempfile
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .parent_registry import _state_lock
from .runtime_commitments import FR_MODULUS

__all__ = [
    "ANCHOR_DIGEST_DOMAIN",
    "ANCHOR_DOMAIN",
    "ANCHOR_SCHEMA_VERSION",
    "MAX_ANCHOR_AGE",
    "ROOT_ANCHOR_CONFLICT",
    "ROOT_ANCHOR_MISMATCH",
    "ROOT_ANCHOR_SIGNATURE_INVALID",
    "ROOT_ANCHOR_STALE",
    "ROOT_ANCHOR_STATE_CORRUPT",
    "ROOT_ANCHOR_STATE_WRITE_FAILED",
    "ROOT_AUTHORITY_KEY_AMBIGUOUS",
    "ROOT_AUTHORITY_KEY_CONFLICT",
    "ROOT_AUTHORITY_KEY_EXPIRED",
    "ROOT_AUTHORITY_KEY_REUSED",
    "ROOT_AUTHORITY_KEY_UNKNOWN",
    "DecodedRootAuthorizationAnchor",
    "RootAnchorEntry",
    "RootAnchorState",
    "RootAuthorizationAnchor",
    "RootAuthorityKeyPin",
    "RootAuthorizationAnchorError",
    "accept_root_anchor",
    "decode_root_anchor_wire",
    "encode_anchor_signed_bytes",
    "encode_anchor_wire",
    "load_root_anchor_state",
    "persist_root_anchor_state",
    "root_anchor_digest",
    "verify_root_anchor_wire",
]

ANCHOR_DOMAIN = "P2_5_1_ROOT_AUTHORIZATION_ANCHOR_V1"
ANCHOR_DIGEST_DOMAIN = "P2_5_1_ROOT_ANCHOR_DIGEST_V1"
ANCHOR_SCHEMA_VERSION = 1
MAX_ANCHOR_AGE = 300

SIGNATURE_LENGTH = 64
PUBLIC_KEY_LENGTH = 32
COMMITMENT_LENGTH = 32
MAX_KEY_ID_BYTES = 128

ROOT_ANCHOR_MISMATCH = "ROOT_ANCHOR_MISMATCH"
ROOT_ANCHOR_CONFLICT = "ROOT_ANCHOR_CONFLICT"
ROOT_ANCHOR_STALE = "ROOT_ANCHOR_STALE"
ROOT_ANCHOR_SIGNATURE_INVALID = "ROOT_ANCHOR_SIGNATURE_INVALID"
ROOT_AUTHORITY_KEY_UNKNOWN = "ROOT_AUTHORITY_KEY_UNKNOWN"
ROOT_AUTHORITY_KEY_EXPIRED = "ROOT_AUTHORITY_KEY_EXPIRED"
ROOT_AUTHORITY_KEY_AMBIGUOUS = "ROOT_AUTHORITY_KEY_AMBIGUOUS"
ROOT_AUTHORITY_KEY_CONFLICT = "ROOT_AUTHORITY_KEY_CONFLICT"
ROOT_AUTHORITY_KEY_REUSED = "ROOT_AUTHORITY_KEY_REUSED"
ROOT_ANCHOR_STATE_CORRUPT = "ROOT_ANCHOR_STATE_CORRUPT"
ROOT_ANCHOR_STATE_WRITE_FAILED = "ROOT_ANCHOR_STATE_WRITE_FAILED"

_STATE_FILE = "root_anchor_revision.json"
_LOWER_HEX_RE = re.compile(r"^[0-9a-f]+$")


class RootAuthorizationAnchorError(ValueError):
    """Raised when an Anchor value, wire, state or verification step fails."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        self.message = message
        super().__init__(f"{code}: {message}")


def _fail(code: str, message: str) -> "RootAuthorizationAnchorError":
    return RootAuthorizationAnchorError(code, message)


def _require_u64(name: str, value: object, *, minimum: int = 0) -> int:
    if type(value) is not int:
        raise _fail("INVALID_INTEGER", f"{name} must be an int, not {type(value).__name__}")
    if value < minimum:
        raise _fail("INTEGER_OUT_OF_RANGE", f"{name} must be >= {minimum}")
    if value >= 1 << 64:
        raise _fail("UINT64_OVERFLOW", f"{name} must be < 2^64")
    return value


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


def _require_text(name: str, value: object, *, max_bytes: int = MAX_KEY_ID_BYTES) -> str:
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


def _require_commitment(name: str, value: object) -> bytes:
    if not isinstance(value, (bytes, bytearray)):
        raise _fail("INVALID_COMMITMENT", f"{name} must be bytes")
    raw = bytes(value)
    if len(raw) != COMMITMENT_LENGTH:
        raise _fail("INVALID_COMMITMENT", f"{name} must be exactly 32 bytes")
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


def _require_signature(name: str, value: object) -> bytes:
    if not isinstance(value, (bytes, bytearray)):
        raise _fail("INVALID_SIGNATURE", f"{name} must be bytes")
    raw = bytes(value)
    if len(raw) != SIGNATURE_LENGTH:
        raise _fail("INVALID_SIGNATURE", f"{name} must be exactly 64 bytes")
    return raw


@dataclass(frozen=True)
class RootAuthorizationAnchor:
    root_id: str
    root_authorization_commit: bytes
    root_authority_key_id: str
    revision: int
    issued_at: int
    not_before: int
    expires_at: int

    def __post_init__(self) -> None:
        _require_uuid("root_id", self.root_id)
        object.__setattr__(
            self,
            "root_authorization_commit",
            _require_commitment("root_authorization_commit", self.root_authorization_commit),
        )
        _require_text("root_authority_key_id", self.root_authority_key_id)
        _require_u64("revision", self.revision)
        _require_u64("issued_at", self.issued_at)
        _require_u64("not_before", self.not_before)
        _require_u64("expires_at", self.expires_at)
        if self.not_before >= self.expires_at:
            raise _fail("INVALID_VALIDITY_WINDOW", "not_before must be < expires_at")


@dataclass(frozen=True)
class RootAuthorityKeyPin:
    """Offline Root Authority public key; never derived from the Anchor."""

    key_id: str
    public_key: bytes
    not_after: int | None = None

    def __post_init__(self) -> None:
        _require_text("key_id", self.key_id)
        object.__setattr__(self, "public_key", _require_public_key("public_key", self.public_key))
        if self.not_after is not None:
            _require_u64("not_after", self.not_after)


@dataclass(frozen=True)
class DecodedRootAuthorizationAnchor:
    anchor: RootAuthorizationAnchor
    signed_bytes: bytes
    signature: bytes


def _u32(value: int) -> bytes:
    return struct.pack("<I", value)


def _u64(value: int) -> bytes:
    return struct.pack("<Q", value)


def _tlv(value: str) -> bytes:
    raw = value.encode("utf-8")
    return _u32(len(raw)) + raw


def encode_anchor_signed_bytes(anchor: RootAuthorizationAnchor) -> bytes:
    if not isinstance(anchor, RootAuthorizationAnchor):
        raise _fail("INVALID_ANCHOR", "anchor must be a RootAuthorizationAnchor")
    return b"".join(
        [
            ANCHOR_DOMAIN.encode("ascii"),
            b"\x00",
            _u32(ANCHOR_SCHEMA_VERSION),
            _tlv(anchor.root_id),
            anchor.root_authorization_commit,
            _tlv(anchor.root_authority_key_id),
            _u64(anchor.revision),
            _u64(anchor.issued_at),
            _u64(anchor.not_before),
            _u64(anchor.expires_at),
        ]
    )


def encode_anchor_wire(anchor: RootAuthorizationAnchor, signature: bytes) -> bytes:
    signature = _require_signature("signature", signature)
    signed = encode_anchor_signed_bytes(anchor)
    return _u32(len(signed)) + signed + signature


def root_anchor_digest(signed_bytes: bytes) -> str:
    if not isinstance(signed_bytes, (bytes, bytearray)):
        raise _fail("INVALID_DIGEST_INPUT", "signed_bytes must be bytes")
    data = bytes(signed_bytes)
    if not data.startswith(ANCHOR_DOMAIN.encode("ascii") + b"\x00"):
        raise _fail("INVALID_DIGEST_INPUT", "input is not a canonical anchor signed message")
    return hashlib.sha256(ANCHOR_DIGEST_DOMAIN.encode("ascii") + b"\x00" + data).hexdigest()


class _Reader:
    __slots__ = ("_data", "_pos")

    def __init__(self, data: bytes) -> None:
        self._data = data
        self._pos = 0

    def remaining(self) -> int:
        return len(self._data) - self._pos

    def take(self, length: int) -> bytes:
        if length < 0 or length > self.remaining():
            raise _fail("TRUNCATED", "not enough bytes in anchor buffer")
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


def _decode_signed_bytes(signed_bytes: bytes) -> RootAuthorizationAnchor:
    prefix = ANCHOR_DOMAIN.encode("ascii") + b"\x00"
    if not signed_bytes.startswith(prefix):
        raise _fail("INVALID_DOMAIN", "anchor domain prefix does not match")
    reader = _Reader(signed_bytes[len(prefix) :])
    if reader.u32() != ANCHOR_SCHEMA_VERSION:
        raise _fail("INVALID_SCHEMA_VERSION", "schema version must be 1")
    root_id = reader.text()
    commitment = reader.take(COMMITMENT_LENGTH)
    root_authority_key_id = reader.text()
    revision = reader.u64()
    issued_at = reader.u64()
    not_before = reader.u64()
    expires_at = reader.u64()
    if reader.remaining() != 0:
        raise _fail("TRAILING_BYTES", "anchor signed message has trailing bytes")
    anchor = RootAuthorizationAnchor(
        root_id=root_id,
        root_authorization_commit=commitment,
        root_authority_key_id=root_authority_key_id,
        revision=revision,
        issued_at=issued_at,
        not_before=not_before,
        expires_at=expires_at,
    )
    if encode_anchor_signed_bytes(anchor) != signed_bytes:
        raise _fail("NON_CANONICAL_ENCODING", "anchor does not round-trip canonically")
    return anchor


def decode_root_anchor_wire(wire: bytes) -> DecodedRootAuthorizationAnchor:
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
    anchor = _decode_signed_bytes(signed_bytes)
    return DecodedRootAuthorizationAnchor(
        anchor=anchor, signed_bytes=signed_bytes, signature=signature
    )


def _normalize_root_pins(pins: object) -> tuple[RootAuthorityKeyPin, ...]:
    if isinstance(pins, RootAuthorityKeyPin):
        return (pins,)
    if isinstance(pins, (str, bytes, bytearray)) or not isinstance(pins, Iterable):
        raise _fail("INVALID_AUTHORITY_PINS", "root authority pins must be an iterable")
    materialized = tuple(pins)
    if not materialized:
        raise _fail("INVALID_AUTHORITY_PINS", "at least one root authority pin is required")
    for pin in materialized:
        if not isinstance(pin, RootAuthorityKeyPin):
            raise _fail(
                "INVALID_AUTHORITY_PINS",
                "root authority pins must be RootAuthorityKeyPin values",
            )
    return materialized


def _normalize_parent_pins(pins: object) -> tuple[tuple[str, bytes], ...]:
    if pins is None:
        return ()
    if isinstance(pins, (str, bytes, bytearray)) or not isinstance(pins, Iterable):
        raise _fail("INVALID_PARENT_PINS", "parent authority pins must be an iterable")
    materialized: list[tuple[str, bytes]] = []
    for pin in tuple(pins):
        key_id = getattr(pin, "key_id", None)
        public_key = getattr(pin, "public_key", None)
        if not isinstance(key_id, str):
            raise _fail("INVALID_PARENT_PINS", "parent pin key_id must be a string")
        if not isinstance(public_key, (bytes, bytearray)):
            raise _fail("INVALID_PARENT_PINS", "parent pin public_key must be bytes")
        materialized.append((key_id, bytes(public_key)))
    return tuple(materialized)


def verify_root_anchor_wire(
    wire: bytes,
    root_authority_pins: object,
    *,
    parent_authority_pins: object = (),
    now: int | None = None,
) -> RootAuthorizationAnchor:
    """Decode, check offline pins and Ed25519-verify a Root Anchor wire."""

    decoded = decode_root_anchor_wire(wire)
    anchor = decoded.anchor
    root_pins = _normalize_root_pins(root_authority_pins)
    parent_pins = _normalize_parent_pins(parent_authority_pins)

    key_ids = [pin.key_id for pin in root_pins]
    if len(set(key_ids)) != len(key_ids):
        raise _fail(ROOT_AUTHORITY_KEY_AMBIGUOUS, "a root authority key_id is pinned twice")
    for root_pin in root_pins:
        for parent_key_id, parent_public_key in parent_pins:
            if root_pin.key_id == parent_key_id:
                raise _fail(
                    ROOT_AUTHORITY_KEY_CONFLICT,
                    "Root Authority and Parent Registry Authority must not share a key_id",
                )
            if root_pin.public_key == parent_public_key:
                raise _fail(
                    ROOT_AUTHORITY_KEY_REUSED,
                    "the same Ed25519 public key may not serve both authorities",
                )

    matches = [pin for pin in root_pins if pin.key_id == anchor.root_authority_key_id]
    if not matches:
        raise _fail(
            ROOT_AUTHORITY_KEY_UNKNOWN,
            f"root_authority_key_id {anchor.root_authority_key_id!r} is not pinned",
        )
    if len(matches) > 1:
        raise _fail(ROOT_AUTHORITY_KEY_AMBIGUOUS, "root_authority_key_id is pinned more than once")
    pin = matches[0]
    if now is not None:
        _require_u64("now", now)
        if pin.not_after is not None and now >= pin.not_after:
            raise _fail(ROOT_AUTHORITY_KEY_EXPIRED, "the pinned Root Authority key has expired")
    verifier = Ed25519PublicKey.from_public_bytes(pin.public_key)
    try:
        verifier.verify(decoded.signature, decoded.signed_bytes)
    except InvalidSignature as exc:
        raise _fail(
            ROOT_ANCHOR_SIGNATURE_INVALID, "root anchor authority signature is invalid"
        ) from exc
    return anchor


@dataclass(frozen=True)
class RootAnchorEntry:
    revision: int
    digest: str
    root_authorization_commit: bytes
    accepted_at: int


@dataclass(frozen=True)
class RootAnchorState:
    roots: dict[str, RootAnchorEntry]


def _reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def _require_hex_digest(name: str, value: object) -> str:
    if not isinstance(value, str) or len(value) != 64 or not _LOWER_HEX_RE.fullmatch(value):
        raise _fail(ROOT_ANCHOR_STATE_CORRUPT, f"{name} must be 64 lowercase hex")
    return value


def load_root_anchor_state(state_dir: str | os.PathLike[str]) -> RootAnchorState:
    path = Path(state_dir) / _STATE_FILE
    if not path.exists():
        return RootAnchorState(roots={})
    try:
        data = json.loads(
            path.read_text(encoding="utf-8"), object_pairs_hook=_reject_duplicate_keys
        )
    except (OSError, ValueError) as exc:
        raise _fail(ROOT_ANCHOR_STATE_CORRUPT, "persisted anchor state is unreadable") from exc
    if not isinstance(data, dict) or set(data) != {"schema_version", "roots"}:
        raise _fail(ROOT_ANCHOR_STATE_CORRUPT, "anchor state has unexpected fields")
    if type(data["schema_version"]) is not int or data["schema_version"] != 1:
        raise _fail(ROOT_ANCHOR_STATE_CORRUPT, "anchor state schema_version must be 1")
    roots = data["roots"]
    if not isinstance(roots, dict):
        raise _fail(ROOT_ANCHOR_STATE_CORRUPT, "anchor state roots must be an object")
    entries: dict[str, RootAnchorEntry] = {}
    for root_id, raw_entry in roots.items():
        try:
            _require_uuid("root_id", root_id)
        except RootAuthorizationAnchorError as exc:
            raise _fail(ROOT_ANCHOR_STATE_CORRUPT, str(exc)) from exc
        if not isinstance(raw_entry, dict) or set(raw_entry) != {
            "revision",
            "digest",
            "root_authorization_commit",
            "accepted_at",
        }:
            raise _fail(ROOT_ANCHOR_STATE_CORRUPT, "anchor entry has unexpected fields")
        revision = raw_entry["revision"]
        accepted_at = raw_entry["accepted_at"]
        if type(revision) is not int or revision < 1:
            raise _fail(ROOT_ANCHOR_STATE_CORRUPT, "anchor revision must be a positive integer")
        if type(accepted_at) is not int or accepted_at < 0:
            raise _fail(ROOT_ANCHOR_STATE_CORRUPT, "accepted_at must be a u64")
        digest = _require_hex_digest("digest", raw_entry["digest"])
        commit_hex = _require_hex_digest(
            "root_authorization_commit", raw_entry["root_authorization_commit"]
        )
        commit = bytes.fromhex(commit_hex)
        if int.from_bytes(commit, "big") >= FR_MODULUS:
            raise _fail(ROOT_ANCHOR_STATE_CORRUPT, "persisted commitment is not canonical Fr")
        entries[root_id] = RootAnchorEntry(
            revision=revision,
            digest=digest,
            root_authorization_commit=commit,
            accepted_at=accepted_at,
        )
    return RootAnchorState(roots=entries)


def persist_root_anchor_state(
    state_dir: str | os.PathLike[str], state: RootAnchorState
) -> None:
    directory = Path(state_dir)
    directory.mkdir(parents=True, exist_ok=True)
    payload = {
        "schema_version": 1,
        "roots": {
            root_id: {
                "revision": entry.revision,
                "digest": entry.digest,
                "root_authorization_commit": entry.root_authorization_commit.hex(),
                "accepted_at": entry.accepted_at,
            }
            for root_id, entry in sorted(state.roots.items())
        },
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    path = directory / _STATE_FILE
    descriptor, temp_name = tempfile.mkstemp(prefix=".root_anchor_revision.", dir=directory)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(encoded)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_name, path)
    except BaseException as exc:
        try:
            os.unlink(temp_name)
        except OSError:
            pass
        raise _fail(
            ROOT_ANCHOR_STATE_WRITE_FAILED, "failed to persist root anchor state"
        ) from exc


def _check_freshness(anchor: RootAuthorizationAnchor, now: int) -> None:
    if not (anchor.not_before <= now < anchor.expires_at):
        raise _fail(ROOT_ANCHOR_STALE, "anchor is outside its not_before/expires_at window")
    if now > anchor.issued_at and now - anchor.issued_at > MAX_ANCHOR_AGE:
        raise _fail(ROOT_ANCHOR_STALE, "anchor exceeds MAX_ANCHOR_AGE seconds")


def accept_root_anchor(
    wire: bytes,
    root_authority_pins: object,
    *,
    state_dir: str | os.PathLike[str],
    now: int,
    parent_authority_pins: object = (),
) -> RootAuthorizationAnchor:
    """Verify and atomically accept a Root Anchor revision."""

    _require_u64("now", now)
    anchor = verify_root_anchor_wire(
        wire, root_authority_pins, parent_authority_pins=parent_authority_pins, now=now
    )
    _check_freshness(anchor, now)
    signed = encode_anchor_signed_bytes(anchor)
    digest = root_anchor_digest(signed)

    with _state_lock(state_dir):
        state = load_root_anchor_state(state_dir)
        previous = state.roots.get(anchor.root_id)
        if previous is None:
            if anchor.revision != 1:
                raise _fail(
                    ROOT_ANCHOR_MISMATCH,
                    "the first anchor for a root_id must have revision = 1",
                )
            entry = RootAnchorEntry(
                revision=anchor.revision,
                digest=digest,
                root_authorization_commit=anchor.root_authorization_commit,
                accepted_at=now,
            )
        else:
            if anchor.revision < previous.revision:
                raise _fail(ROOT_ANCHOR_MISMATCH, "anchor revision moved backwards")
            if anchor.revision == previous.revision:
                if digest != previous.digest:
                    raise _fail(
                        ROOT_ANCHOR_MISMATCH,
                        "same anchor revision with a different digest",
                    )
                return anchor
            if anchor.root_authorization_commit != previous.root_authorization_commit:
                raise _fail(
                    ROOT_ANCHOR_CONFLICT,
                    "a root_id may never bind a different Root Authorization Commitment",
                )
            entry = RootAnchorEntry(
                revision=anchor.revision,
                digest=digest,
                root_authorization_commit=anchor.root_authorization_commit,
                accepted_at=now,
            )
        roots = dict(state.roots)
        roots[anchor.root_id] = entry
        persist_root_anchor_state(state_dir, RootAnchorState(roots=roots))
    return anchor
