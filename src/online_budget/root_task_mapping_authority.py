"""Trusted Root Task Mapping Authority (P6-C-2-1).

This module closes the gap frozen in ``research/p6/P6_C_1_MULTI_AGENT_MODEL.md``
section 4.4: the Web Task record digest (``web_root_task_commitment``, a
SHA-256 digest) and the R_auth public input ``PI[2]`` (``root_task_commit``, a
BLS12-381 Fr) live on different layers and have no derivation chain in the
current code base.  The Authority establishes and persists that chain.

Three layers, kept separate on purpose:

1. **Canonical root-task commitment.**  A root task has an immutable
   description.  Its canonical binary preimage is domain separated, length
   prefixed and byte ordered so Python and Rust agree byte for byte.  The
   commitment is ``SHA-256(preimage)``.
2. **SHA-256 digest to Fr mapping.**  ``root_task_commit`` is derived from the
   32-byte commitment with RFC 9380 ``expand_message_xmd`` (SHA-256, L = 48)
   followed by a wide modular reduction into the BLS12-381 scalar field.  It is
   *not* a naive "interpret the digest as an integer and reduce" step: the
   expander output is 384 bits wide, so the bias of the reduction is far below
   any security-relevant threshold.  The primitive is the same one already
   frozen in :mod:`online_budget.runtime_binding_encoding` and independently
   re-implemented in ``experiments/i1_3_c_binding_vectors``.
3. **Signed, persistent, revocable mapping records.**  The Authority is the only
   component allowed to create a mapping.  Records are Ed25519 signed by a
   deployment-pinned issuer key, persisted in SQLite with per-reference
   monotonic ``state_version`` and a global monotonic ``epoch``, and verified
   fail-closed on every lookup.

The caller supplies only ``root_task_ref``.  It never supplies a commitment, a
Fr value, an issuer key or a provenance claim, and a manifest signer's
assertion is never treated as truth by itself.

Honest boundary: this module does not defend against a rollback of the whole
SQLite file (there is no external monotonic anchor).  It does defend against
row substitution, i.e. replacing a stored signed record with an older signed
record for the same reference, which is what the persisted per-reference head
table detects.

Trust boundary: Python cannot make an in-process object unforgeable, so this
module makes no such claim. There is no capability token and no object whose
identity proves anything. A trust assertion exists only as
:meth:`RootTaskMappingAuthority.verify_proof_pi2`, which re-reads and
re-verifies the pinned record on every call. `RootTaskMappingView` is plain
data and must never be used as evidence of authenticity.
"""

from __future__ import annotations

import hashlib
import re
import sqlite3
import uuid
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Callable, Final, Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .runtime_binding_encoding import FR_LENGTH, FR_MODULUS, hash_to_fr

__all__ = [
    "COMMIT_DOMAIN",
    "MAX_FIELD_BYTES",
    "MAPPING_DOMAIN",
    "MAPPING_SCHEMA_VERSION",
    "ROOT_TASK_FR_DST",
    "ROOT_TASK_MAPPING_EPOCH_ROLLBACK",
    "ROOT_TASK_MAPPING_EXISTS",
    "ROOT_TASK_MAPPING_FR_MISMATCH",
    "ROOT_TASK_MAPPING_ISSUER_MISMATCH",
    "ROOT_TASK_MAPPING_ISSUER_NOT_PINNED",
    "ROOT_TASK_MAPPING_NOT_FOUND",
    "ROOT_TASK_MAPPING_REVOKED",
    "ROOT_TASK_MAPPING_SCHEMA_UNSUPPORTED",
    "ROOT_TASK_MAPPING_SIGNATURE_INVALID",
    "ROOT_TASK_MAPPING_STATE_CORRUPT",
    "ROOT_TASK_MAPPING_VERSION_ROLLBACK",
    "ROOT_TASK_PIN_MISMATCH",
    "RootTaskDescription",
    "RootTaskMappingAuthority",
    "RootTaskMappingError",
    "RootTaskMappingRecord",
    "RootTaskMappingView",
    "root_task_commit_from_commitment",
    "root_task_preimage",
    "web_root_task_commitment",
]

MAPPING_DOMAIN: Final[bytes] = b"P6_C_2_1_ROOT_TASK_MAPPING_V1"
MAPPING_SCHEMA_VERSION: Final[int] = 1
COMMIT_DOMAIN: Final[bytes] = b"P6_C_2_1_WEB_ROOT_TASK_COMMIT_V1"
ROOT_TASK_FR_DST: Final[bytes] = b"P6_C_2_1-ROOT-TASK-FR-v1"

MAX_FIELD_BYTES: Final[int] = 256
SIGNATURE_LENGTH: Final[int] = 64
PUBLIC_KEY_LENGTH: Final[int] = 32
COMMITMENT_LENGTH: Final[int] = 32
_U64_MAX: Final[int] = (1 << 64) - 1

ROOT_TASK_MAPPING_NOT_FOUND = "ROOT_TASK_MAPPING_NOT_FOUND"
ROOT_TASK_MAPPING_CONFLICT = "ROOT_TASK_MAPPING_CONFLICT"
ROOT_TASK_MAPPING_EXISTS = ROOT_TASK_MAPPING_CONFLICT
ROOT_TASK_MAPPING_SIGNATURE_INVALID = "ROOT_TASK_MAPPING_SIGNATURE_INVALID"
ROOT_TASK_MAPPING_ISSUER_NOT_PINNED = "ROOT_TASK_MAPPING_ISSUER_NOT_PINNED"
ROOT_TASK_MAPPING_ISSUER_MISMATCH = "ROOT_TASK_MAPPING_ISSUER_MISMATCH"
ROOT_TASK_MAPPING_FR_MISMATCH = "ROOT_TASK_MAPPING_FR_MISMATCH"
ROOT_TASK_MAPPING_VERSION_ROLLBACK = "ROOT_TASK_MAPPING_VERSION_ROLLBACK"
ROOT_TASK_MAPPING_EPOCH_ROLLBACK = "ROOT_TASK_MAPPING_EPOCH_ROLLBACK"
ROOT_TASK_MAPPING_REVOKED = "ROOT_TASK_MAPPING_REVOKED"
ROOT_TASK_MAPPING_SCHEMA_UNSUPPORTED = "ROOT_TASK_MAPPING_SCHEMA_UNSUPPORTED"
ROOT_TASK_MAPPING_STATE_CORRUPT = "ROOT_TASK_MAPPING_STATE_CORRUPT"
ROOT_TASK_PIN_MISMATCH = "ROOT_TASK_PIN_MISMATCH"

_SCHEMA_SQL: Final[str] = """
CREATE TABLE IF NOT EXISTS root_task_mapping (
    root_task_ref TEXT PRIMARY KEY,
    web_root_task_commitment TEXT NOT NULL,
    root_task_commit TEXT NOT NULL,
    provenance TEXT NOT NULL,
    issuer_key_id TEXT NOT NULL,
    schema_version TEXT NOT NULL,
    state_version TEXT NOT NULL,
    epoch TEXT NOT NULL,
    revoked TEXT NOT NULL,
    revoked_reason TEXT NOT NULL,
    signature TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS root_task_mapping_head (
    root_task_ref TEXT PRIMARY KEY,
    state_version TEXT NOT NULL,
    epoch TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS root_task_mapping_epoch (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    epoch TEXT NOT NULL
);
INSERT OR IGNORE INTO root_task_mapping_epoch (singleton, epoch) VALUES (1, '0');
"""

_LOWER_HEX_32 = re.compile(r"^[0-9a-f]{64}$")
_UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
)
# Printable ASCII minus the two JSON/shell metacharacters keeps the canonical
# preimage unambiguous across languages without any escaping rules.
_FORBIDDEN_FIELD_BYTES = frozenset(b'"\\')


class RootTaskMappingError(ValueError):
    """Fail-closed error carrying a stable machine-readable ``code``."""

    def __init__(self, code: str, message: str | None = None) -> None:
        self.code = code
        self.message = message or code
        super().__init__(f"{code}: {self.message}")


def _fail(code: str, message: str | None = None) -> "RootTaskMappingError":
    return RootTaskMappingError(code, message)


def _u32be(value: int) -> bytes:
    if not 0 <= value <= 0xFFFFFFFF:
        raise _fail("INVALID_LENGTH")
    return value.to_bytes(4, "big")


def _u64be(value: int) -> bytes:
    if not 0 <= value <= _U64_MAX:
        raise _fail("INVALID_U64")
    return value.to_bytes(8, "big")


def _lp(value: bytes) -> bytes:
    """Length-prefixed field: ``u32be(len) || value``."""
    return _u32be(len(value)) + value


def _field_bytes(name: str, value: object, *, maximum: int = MAX_FIELD_BYTES) -> bytes:
    if not isinstance(value, str):
        raise _fail("INVALID_FIELD_TYPE", f"{name} must be a string")
    raw = value.encode("utf-8")
    if not raw:
        raise _fail("EMPTY_FIELD", f"{name} must not be empty")
    if len(raw) > maximum:
        raise _fail("FIELD_TOO_LONG", f"{name} exceeds {maximum} bytes")
    for byte in raw:
        if byte < 0x20 or byte > 0x7E or byte in _FORBIDDEN_FIELD_BYTES:
            raise _fail(
                "FIELD_NOT_PRINTABLE",
                f"{name} must be printable ASCII without quotes or backslashes",
            )
    return raw


def _canonical_uuid(name: str, value: object) -> str:
    if not isinstance(value, str) or not _UUID_RE.fullmatch(value):
        raise _fail("INVALID_UUID", f"{name} must be a canonical lowercase UUID")
    try:
        parsed = uuid.UUID(value)
    except (ValueError, TypeError) as exc:  # pragma: no cover - regex already guards
        raise _fail("INVALID_UUID", f"{name} is not a valid UUID") from exc
    if str(parsed) != value:
        raise _fail("INVALID_UUID", f"{name} must be a canonical lowercase UUID")
    return value


def _hex32(name: str, value: object) -> bytes:
    if not isinstance(value, str) or not _LOWER_HEX_32.fullmatch(value):
        raise _fail("INVALID_HEX", f"{name} must be 64 lowercase hex characters")
    return bytes.fromhex(value)


def _require_u64(name: str, value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise _fail("INVALID_U64", f"{name} must be an unsigned 64-bit integer")
    if not 0 <= value <= _U64_MAX:
        raise _fail("INVALID_U64", f"{name} must be an unsigned 64-bit integer")
    return value


def _parse_canonical_u64(name: str, text: object) -> int:
    if not isinstance(text, str) or not text or not text.isdigit():
        raise _fail(ROOT_TASK_MAPPING_STATE_CORRUPT, f"{name} is not canonical decimal")
    if len(text) > 1 and text[0] == "0":
        raise _fail(ROOT_TASK_MAPPING_STATE_CORRUPT, f"{name} has a leading zero")
    value = int(text)
    if value > _U64_MAX:
        raise _fail(ROOT_TASK_MAPPING_STATE_CORRUPT, f"{name} exceeds u64")
    return value


@dataclass(frozen=True)
class RootTaskDescription:
    """Immutable root-task description; the only input to the commitment."""

    root_task_ref: str
    op: str
    target: str
    resource: str
    role: str | None
    requested_cost: int
    arguments_digest: str
    created_at: str

    def __post_init__(self) -> None:
        _canonical_uuid("root_task_ref", self.root_task_ref)
        _field_bytes("op", self.op)
        _field_bytes("target", self.target)
        _field_bytes("resource", self.resource)
        if self.role is not None:
            _field_bytes("role", self.role)
        _require_u64("requested_cost", self.requested_cost)
        _hex32("arguments_digest", self.arguments_digest)
        _field_bytes("created_at", self.created_at)


def root_task_preimage(description: RootTaskDescription) -> bytes:
    """Return the canonical, domain-separated commitment preimage.

    Layout (no padding, no trailing bytes)::

        COMMIT_DOMAIN || 0x00
        || u8(schema_version)
        || u32be(len(ref))   || ref
        || u32be(len(op))    || op
        || u32be(len(tgt))   || target
        || u32be(len(res))   || resource
        || u8(role_present)  || u32be(len(role_or_empty)) || role_or_empty
        || u64be(requested_cost)
        || arguments_digest (32 raw bytes)
        || u32be(len(created_at)) || created_at
    """

    role = description.role
    return b"".join(
        (
            COMMIT_DOMAIN,
            b"\x00",
            bytes((MAPPING_SCHEMA_VERSION,)),
            _lp(description.root_task_ref.encode("utf-8")),
            _lp(description.op.encode("utf-8")),
            _lp(description.target.encode("utf-8")),
            _lp(description.resource.encode("utf-8")),
            b"\x01" if role is not None else b"\x00",
            _lp(b"" if role is None else role.encode("utf-8")),
            _u64be(description.requested_cost),
            bytes.fromhex(description.arguments_digest),
            _lp(description.created_at.encode("utf-8")),
        )
    )


def web_root_task_commitment(description: RootTaskDescription) -> str:
    """``SHA-256`` over the canonical preimage, as 64 lowercase hex chars."""

    return hashlib.sha256(root_task_preimage(description)).hexdigest()


def root_task_commit_from_commitment(commitment_hex: str) -> str:
    """Map a SHA-256 record digest to the canonical Fr wire value.

    The returned value is 64 lowercase hex characters encoding the 32-byte
    **little-endian** canonical Fr, which is the existing wire convention (see
    ``experiments/p2_5_1_web_proof_adapter/src/encoding.rs``).
    """

    digest = _hex32("web_root_task_commitment", commitment_hex)
    fr_be = hash_to_fr(digest, ROOT_TASK_FR_DST)
    if len(fr_be) != FR_LENGTH:
        raise _fail("INVALID_FR_LENGTH")
    value = int.from_bytes(fr_be, "big")
    if not 0 <= value < FR_MODULUS:  # pragma: no cover - hash_to_fr already reduces
        raise _fail("NON_CANONICAL_FR")
    return fr_be[::-1].hex()


@dataclass(frozen=True)
class RootTaskMappingRecord:
    """Signed mapping record. ``signature`` is over :meth:`signed_bytes`."""

    root_task_ref: str
    web_root_task_commitment: str
    root_task_commit: str
    provenance: str
    issuer_key_id: str
    schema_version: int
    state_version: int
    epoch: int
    revoked: bool
    revoked_reason: str
    signature: bytes = b""

    def __post_init__(self) -> None:
        _canonical_uuid("root_task_ref", self.root_task_ref)
        _hex32("web_root_task_commitment", self.web_root_task_commitment)
        _hex32("root_task_commit", self.root_task_commit)
        _field_bytes("provenance", self.provenance)
        _field_bytes("issuer_key_id", self.issuer_key_id, maximum=128)
        if self.schema_version != MAPPING_SCHEMA_VERSION:
            raise _fail(ROOT_TASK_MAPPING_SCHEMA_UNSUPPORTED)
        _require_u64("state_version", self.state_version)
        _require_u64("epoch", self.epoch)
        if not isinstance(self.revoked, bool):
            raise _fail("INVALID_REVOKED_FLAG")
        if not isinstance(self.revoked_reason, str) or len(self.revoked_reason) > 128:
            raise _fail("INVALID_REVOKED_REASON")
        if self.revoked_reason:
            _field_bytes("revoked_reason", self.revoked_reason, maximum=128)
        if not isinstance(self.signature, (bytes, bytearray)):
            raise _fail("INVALID_SIGNATURE_TYPE")
        object.__setattr__(self, "signature", bytes(self.signature))

    def signed_bytes(self) -> bytes:
        """Canonical Ed25519 message; the signature field is excluded."""

        reason = self.revoked_reason.encode("utf-8")
        return b"".join(
            (
                MAPPING_DOMAIN,
                b"\x00",
                bytes((self.schema_version,)),
                _lp(self.root_task_ref.encode("utf-8")),
                bytes.fromhex(self.web_root_task_commitment),
                bytes.fromhex(self.root_task_commit),
                _lp(self.provenance.encode("utf-8")),
                _lp(self.issuer_key_id.encode("utf-8")),
                _u64be(self.state_version),
                _u64be(self.epoch),
                b"\x01" if self.revoked else b"\x00",
                _lp(reason),
            )
        )

    def to_row(self) -> dict[str, object]:
        return {
            "root_task_ref": self.root_task_ref,
            "web_root_task_commitment": self.web_root_task_commitment,
            "root_task_commit": self.root_task_commit,
            "provenance": self.provenance,
            "issuer_key_id": self.issuer_key_id,
            "schema_version": str(self.schema_version),
            "state_version": str(self.state_version),
            "epoch": str(self.epoch),
            "revoked": "1" if self.revoked else "0",
            "revoked_reason": self.revoked_reason,
            "signature": self.signature.hex(),
        }


@dataclass(frozen=True)
class RootTaskMappingView:
    """Plain data view of one verified mapping record.

    This is **not** a capability and carries **no** authority: Python cannot
    stop another in-process module from constructing an identical object, so an
    object identity check would be security theatre. Trust is expressed only by
    calling :meth:`RootTaskMappingAuthority.verify_proof_pi2`, which re-reads
    and re-verifies the persisted record every time. This type exists so callers
    can read field values; a `RootTaskMappingView` must never be treated as
    evidence that the mapping or its `Fr` value is authentic.
    """

    root_task_ref: str
    web_root_task_commitment: str
    root_task_commit: str
    issuer_key_id: str
    state_version: int
    epoch: int


def _open(db_path: str | Path) -> sqlite3.Connection:
    connection = sqlite3.connect(str(db_path), isolation_level=None)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    connection.executescript(_SCHEMA_SQL)
    return connection


class RootTaskMappingAuthority:
    """Deployment-pinned issuer of ``web_root_task_ref -> root_task_commit``."""

    def __init__(
        self,
        db_path: str | Path,
        *,
        issuer_key_id: str,
        signing_key: Ed25519PrivateKey,
        trusted_issuer_keys: Mapping[str, Ed25519PublicKey],
        clock: Callable[[], int] | None = None,
    ) -> None:
        _field_bytes("issuer_key_id", issuer_key_id, maximum=128)
        if not isinstance(trusted_issuer_keys, Mapping) or not trusted_issuer_keys:
            raise _fail(ROOT_TASK_MAPPING_ISSUER_NOT_PINNED)
        for key_id, public_key in trusted_issuer_keys.items():
            if not isinstance(key_id, str) or not key_id:
                raise _fail(ROOT_TASK_MAPPING_ISSUER_NOT_PINNED)
            if not isinstance(public_key, Ed25519PublicKey):
                raise _fail("INVALID_ISSUER_KEY_TYPE", f"{key_id} is not an Ed25519 key")
        derived = signing_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        pinned = trusted_issuer_keys.get(issuer_key_id)
        if pinned is None:
            raise _fail(ROOT_TASK_MAPPING_ISSUER_NOT_PINNED, issuer_key_id)
        pinned_bytes = pinned.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        if pinned_bytes != derived:
            raise _fail(
                ROOT_TASK_MAPPING_ISSUER_MISMATCH,
                "signing key does not match the pinned public key for issuer_key_id",
            )
        self._db_path = Path(db_path)
        self._issuer_key_id = issuer_key_id
        self._signing_key = signing_key
        self._trusted_issuer_keys = dict(trusted_issuer_keys)
        self._clock = clock
        _open(self._db_path).close()

    # -- internal helpers -------------------------------------------------

    def _sign(self, record: RootTaskMappingRecord) -> RootTaskMappingRecord:
        signature = self._signing_key.sign(record.signed_bytes())
        return replace(record, signature=signature)

    def _verify_signature(self, record: RootTaskMappingRecord) -> None:
        public_key = self._trusted_issuer_keys.get(record.issuer_key_id)
        if public_key is None:
            raise _fail(ROOT_TASK_MAPPING_ISSUER_NOT_PINNED, record.issuer_key_id)
        if len(record.signature) != SIGNATURE_LENGTH:
            raise _fail(ROOT_TASK_MAPPING_SIGNATURE_INVALID)
        try:
            public_key.verify(record.signature, record.signed_bytes())
        except (InvalidSignature, ValueError) as exc:
            raise _fail(ROOT_TASK_MAPPING_SIGNATURE_INVALID) from exc

    @staticmethod
    def _recompute_fr(record: RootTaskMappingRecord) -> str:
        return root_task_commit_from_commitment(record.web_root_task_commitment)

    # -- public API --------------------------------------------------------

    def issue(
        self,
        description: RootTaskDescription,
        *,
        provenance: str,
    ) -> RootTaskMappingRecord:
        """Create (or idempotently return) the trusted mapping of one root task."""

        if not isinstance(description, RootTaskDescription):
            raise _fail("INVALID_DESCRIPTION_TYPE")
        _field_bytes("provenance", provenance, maximum=128)
        commitment = web_root_task_commitment(description)
        commitment_fr = root_task_commit_from_commitment(commitment)

        connection = _open(self._db_path)
        try:
            connection.execute("BEGIN IMMEDIATE")
            existing = connection.execute(
                "SELECT * FROM root_task_mapping WHERE root_task_ref = ?",
                (description.root_task_ref,),
            ).fetchone()
            if existing is not None:
                stored = _row_to_record(existing)
                if (
                    stored.web_root_task_commitment == commitment
                    and stored.root_task_commit == commitment_fr
                    and stored.provenance == provenance
                    and stored.issuer_key_id == self._issuer_key_id
                    and not stored.revoked
                ):
                    self._verify_signature(stored)
                    connection.execute("COMMIT")
                    return stored
                raise _fail(
                    ROOT_TASK_MAPPING_CONFLICT,
                    "root_task_ref is already bound to a different commitment",
                )

            epoch = _next_epoch(connection)
            record = self._sign(
                RootTaskMappingRecord(
                    root_task_ref=description.root_task_ref,
                    web_root_task_commitment=commitment,
                    root_task_commit=commitment_fr,
                    provenance=provenance,
                    issuer_key_id=self._issuer_key_id,
                    schema_version=MAPPING_SCHEMA_VERSION,
                    state_version=0,
                    epoch=epoch,
                    revoked=False,
                    revoked_reason="",
                )
            )
            _insert_record(connection, record)
            connection.execute("COMMIT")
            return record
        except BaseException:
            if connection.in_transaction:
                connection.execute("ROLLBACK")
            raise
        finally:
            connection.close()

    def revoke(self, root_task_ref: str, *, reason: str) -> RootTaskMappingRecord:
        """Move a mapping to the revoked state with a monotonically newer version."""

        _canonical_uuid("root_task_ref", root_task_ref)
        _field_bytes("reason", reason, maximum=128)
        connection = _open(self._db_path)
        try:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT * FROM root_task_mapping WHERE root_task_ref = ?",
                (root_task_ref,),
            ).fetchone()
            if row is None:
                raise _fail(ROOT_TASK_MAPPING_NOT_FOUND, root_task_ref)
            stored = _row_to_record(row)
            self._verify_signature(stored)
            if stored.revoked:
                connection.execute("COMMIT")
                return stored
            epoch = _next_epoch(connection)
            revoked = self._sign(
                replace(
                    stored,
                    state_version=stored.state_version + 1,
                    epoch=epoch,
                    revoked=True,
                    revoked_reason=reason,
                    signature=b"",
                )
            )
            _replace_record(connection, revoked)
            connection.execute("COMMIT")
            return revoked
        except BaseException:
            if connection.in_transaction:
                connection.execute("ROLLBACK")
            raise
        finally:
            connection.close()

    def lookup(self, root_task_ref: str) -> RootTaskMappingView:
        """Verify the stored record for ``root_task_ref`` and return its data.

        The returned view is plain data with no authority attached; use
        :meth:`verify_proof_pi2` for any trust decision.
        """

        _canonical_uuid("root_task_ref", root_task_ref)
        connection = _open(self._db_path)
        try:
            row = connection.execute(
                "SELECT * FROM root_task_mapping WHERE root_task_ref = ?",
                (root_task_ref,),
            ).fetchone()
            if row is None:
                raise _fail(ROOT_TASK_MAPPING_NOT_FOUND, root_task_ref)
            head = connection.execute(
                "SELECT state_version, epoch FROM root_task_mapping_head WHERE root_task_ref = ?",
                (root_task_ref,),
            ).fetchone()
            if head is None:
                raise _fail(ROOT_TASK_MAPPING_STATE_CORRUPT, "missing head row")
        finally:
            connection.close()

        record = _row_to_record(row)
        head_version = _parse_canonical_u64("head_state_version", head["state_version"])
        head_epoch = _parse_canonical_u64("head_epoch", head["epoch"])
        if record.state_version != head_version or record.epoch != head_epoch:
            raise _fail(
                ROOT_TASK_MAPPING_VERSION_ROLLBACK,
                "persisted record is older than the trusted head",
            )
        if record.schema_version != MAPPING_SCHEMA_VERSION:
            raise _fail(ROOT_TASK_MAPPING_SCHEMA_UNSUPPORTED)
        self._verify_signature(record)
        if self._recompute_fr(record) != record.root_task_commit:
            raise _fail(
                ROOT_TASK_MAPPING_FR_MISMATCH,
                "root_task_commit does not equal the Fr mapping of the commitment",
            )
        if record.revoked:
            raise _fail(ROOT_TASK_MAPPING_REVOKED, record.revoked_reason or "revoked")
        return RootTaskMappingView(
            root_task_ref=record.root_task_ref,
            web_root_task_commitment=record.web_root_task_commitment,
            root_task_commit=record.root_task_commit,
            issuer_key_id=record.issuer_key_id,
            state_version=record.state_version,
            epoch=record.epoch,
        )

    def verify_proof_pi2(
        self,
        root_task_ref: str,
        proof_root_task_commit_hex: str,
    ) -> RootTaskMappingView:
        """Trusted decision: the R_auth `PI[2]` equals the Authority record.

        This is the **only** supported way to assert that a proof's
        `root_task_commit` is bound to a trusted root task. It re-runs the full
        lookup verification against the pinned database on every call, so no
        caller-supplied object, commitment, `Fr` value or token can shorten it.
        Raises `RootTaskMappingError` on any mismatch.
        """

        if not isinstance(proof_root_task_commit_hex, str) or not _LOWER_HEX_32.fullmatch(
            proof_root_task_commit_hex
        ):
            raise _fail("INVALID_FR_HEX", "PI[2] must be 64 lowercase hex characters")
        view = self.lookup(root_task_ref)
        if proof_root_task_commit_hex != view.root_task_commit:
            raise _fail(
                ROOT_TASK_PIN_MISMATCH,
                "R_auth PI[2] does not equal the trusted root task mapping",
            )
        return view

    def current(self, root_task_ref: str) -> RootTaskMappingRecord | None:
        """Raw stored record for audit. Never a trusted capability."""

        _canonical_uuid("root_task_ref", root_task_ref)
        connection = _open(self._db_path)
        try:
            row = connection.execute(
                "SELECT * FROM root_task_mapping WHERE root_task_ref = ?",
                (root_task_ref,),
            ).fetchone()
        finally:
            connection.close()
        return None if row is None else _row_to_record(row)


def _row_to_record(row: sqlite3.Row) -> RootTaskMappingRecord:
    try:
        return RootTaskMappingRecord(
            root_task_ref=row["root_task_ref"],
            web_root_task_commitment=row["web_root_task_commitment"],
            root_task_commit=row["root_task_commit"],
            provenance=row["provenance"],
            issuer_key_id=row["issuer_key_id"],
            schema_version=_parse_canonical_u64("schema_version", row["schema_version"]),
            state_version=_parse_canonical_u64("state_version", row["state_version"]),
            epoch=_parse_canonical_u64("epoch", row["epoch"]),
            revoked=_parse_revoked(row["revoked"]),
            revoked_reason=row["revoked_reason"],
            signature=bytes.fromhex(row["signature"]),
        )
    except RootTaskMappingError:
        raise
    except (KeyError, TypeError, ValueError) as exc:
        raise _fail(ROOT_TASK_MAPPING_STATE_CORRUPT, str(exc)) from exc


def _parse_revoked(text: object) -> bool:
    if text == "1":
        return True
    if text == "0":
        return False
    raise _fail(ROOT_TASK_MAPPING_STATE_CORRUPT, "revoked flag is not 0 or 1")


def _next_epoch(connection: sqlite3.Connection) -> int:
    row = connection.execute(
        "SELECT epoch FROM root_task_mapping_epoch WHERE singleton = 1"
    ).fetchone()
    if row is None:
        raise _fail(ROOT_TASK_MAPPING_STATE_CORRUPT, "missing epoch row")
    current = _parse_canonical_u64("epoch", row["epoch"])
    epoch = current + 1
    connection.execute(
        "UPDATE root_task_mapping_epoch SET epoch = ? WHERE singleton = 1",
        (str(epoch),),
    )
    return epoch


def _insert_record(connection: sqlite3.Connection, record: RootTaskMappingRecord) -> None:
    row = record.to_row()
    placeholders = ", ".join(f":{name}" for name in row)
    columns = ", ".join(row)
    connection.execute(
        f"INSERT INTO root_task_mapping ({columns}) VALUES ({placeholders})", row
    )
    connection.execute(
        "INSERT INTO root_task_mapping_head (root_task_ref, state_version, epoch)"
        " VALUES (:ref, :version, :epoch)",
        {
            "ref": record.root_task_ref,
            "version": str(record.state_version),
            "epoch": str(record.epoch),
        },
    )


def _replace_record(connection: sqlite3.Connection, record: RootTaskMappingRecord) -> None:
    row = record.to_row()
    assignments = ", ".join(f"{name} = :{name}" for name in row if name != "root_task_ref")
    connection.execute(
        f"UPDATE root_task_mapping SET {assignments} WHERE root_task_ref = :root_task_ref",
        row,
    )
    updated = connection.execute(
        "UPDATE root_task_mapping_head SET state_version = :version, epoch = :epoch"
        " WHERE root_task_ref = :ref AND CAST(state_version AS INTEGER) < CAST(:version AS INTEGER)",
        {
            "ref": record.root_task_ref,
            "version": str(record.state_version),
            "epoch": str(record.epoch),
        },
    )
    if updated.rowcount != 1:
        raise _fail(
            ROOT_TASK_MAPPING_VERSION_ROLLBACK,
            "state_version would not advance",
        )
