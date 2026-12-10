"""CredentialEnvelopeV1, fixed Issuer pins and local credential revocation."""

from __future__ import annotations

import base64
import hashlib
import re
import sqlite3
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .canonical import canonical_json_bytes
from .p252_commitments import P252Commitments

_LOWER_HEX_32 = re.compile(r"^[0-9a-f]{32}$")
_U64_MAX = (1 << 64) - 1


class P252CredentialError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class CredentialIssuerPin:
    issuer_id: str
    issuer_key_id: str
    public_key: bytes
    enabled: bool = True

    def __post_init__(self) -> None:
        if not isinstance(self.issuer_id, str) or not self.issuer_id:
            raise P252CredentialError("INVALID_ISSUER_PIN", "issuer_id is required")
        if not isinstance(self.issuer_key_id, str) or not self.issuer_key_id:
            raise P252CredentialError("INVALID_ISSUER_PIN", "issuer_key_id is required")
        if not isinstance(self.public_key, bytes) or len(self.public_key) != 32:
            raise P252CredentialError("INVALID_ISSUER_PIN", "issuer public key must be 32 bytes")


@dataclass(frozen=True)
class CredentialEnvelopeV1:
    issuer_id: str
    issuer_key_id: str
    child_commit: int
    holder_commit: int
    attribute_fields: int
    attribute_commit: int
    policy_version: int
    valid_from: int
    valid_until: int
    credential_nonce: str
    signature: str

    def payload(self) -> dict[str, Any]:
        return {
            "credential_version": 1,
            "issuer_id": self.issuer_id,
            "issuer_key_id": self.issuer_key_id,
            "child_commit": str(self.child_commit),
            "holder_commit": str(self.holder_commit),
            "attribute_fields": self.attribute_fields,
            "attribute_commit": str(self.attribute_commit),
            "policy_version": self.policy_version,
            "valid_from": self.valid_from,
            "valid_until": self.valid_until,
            "credential_nonce": self.credential_nonce,
        }

    @staticmethod
    def from_dict(value: Mapping[str, Any]) -> "CredentialEnvelopeV1":
        if value.get("credential_version") != 1:
            raise P252CredentialError("VERSION_MISMATCH", "unsupported credential version")
        try:
            child_commit = int(value["child_commit"], 10)
            holder_commit = int(value["holder_commit"], 10)
            attribute_commit = int(value["attribute_commit"], 10)
            attribute_fields = int(value["attribute_fields"])
            policy_version = int(value["policy_version"])
            valid_from = int(value["valid_from"])
            valid_until = int(value["valid_until"])
        except (KeyError, TypeError, ValueError) as exc:
            raise P252CredentialError("INVALID_FIELD", "credential integer field is invalid") from exc
        nonce = value.get("credential_nonce")
        if not isinstance(nonce, str) or not _LOWER_HEX_32.fullmatch(nonce):
            raise P252CredentialError("INVALID_FIELD", "credential_nonce must be 32 lowercase hex")
        signature = value.get("signature")
        if not isinstance(signature, str):
            raise P252CredentialError("INVALID_FIELD", "credential signature is required")
        try:
            base64.b64decode(signature, validate=True)
        except ValueError as exc:
            raise P252CredentialError("INVALID_FIELD", "credential signature is not base64") from exc
        if not (0 <= attribute_fields <= _U64_MAX):
            raise P252CredentialError("INVALID_FIELD", "attribute_fields must be a u64")
        if attribute_fields not in (3, 4, 5):
            raise P252CredentialError("CLEARANCE_NOT_ALLOWED", "clearance is outside {3,4,5}")
        if valid_from >= valid_until:
            raise P252CredentialError("INVALID_VALIDITY", "credential validity is empty")
        return CredentialEnvelopeV1(
            issuer_id=value.get("issuer_id", ""),
            issuer_key_id=value.get("issuer_key_id", ""),
            child_commit=child_commit,
            holder_commit=holder_commit,
            attribute_fields=attribute_fields,
            attribute_commit=attribute_commit,
            policy_version=policy_version,
            valid_from=valid_from,
            valid_until=valid_until,
            credential_nonce=nonce,
            signature=signature,
        )

    def commitment(self, commitments: P252Commitments) -> int:
        return commitments.credential_commit_fields(
            self.child_commit,
            self.attribute_commit,
            self.holder_commit,
            self.policy_version,
            self.valid_from,
            self.valid_until,
            int(self.credential_nonce, 16),
        )


def verify_credential_signature(
    credential: CredentialEnvelopeV1, pins: Iterable[CredentialIssuerPin]
) -> None:
    matches = [
        pin
        for pin in pins
        if pin.issuer_id == credential.issuer_id and pin.issuer_key_id == credential.issuer_key_id
    ]
    if not matches:
        raise P252CredentialError("ISSUER_UNKNOWN", "credential issuer is not pinned")
    if len(matches) > 1:
        raise P252CredentialError("ISSUER_AMBIGUOUS", "credential issuer pin is ambiguous")
    pin = matches[0]
    if not pin.enabled:
        raise P252CredentialError("ISSUER_DISABLED", "credential issuer is disabled")
    try:
        Ed25519PublicKey.from_public_bytes(pin.public_key).verify(
            base64.b64decode(credential.signature, validate=True),
            canonical_json_bytes(credential.payload()),
        )
    except (InvalidSignature, ValueError) as exc:
        raise P252CredentialError("CREDENTIAL_SIGNATURE_INVALID", "credential signature is invalid") from exc


class CredentialRevocationStore:
    """SQLite-backed local credential revocation list.

    The store is intentionally separate from Parent Key/Serial revocations.
    Any unreadable or inconsistent database fails closed.
    """

    _SCHEMA = """
        CREATE TABLE credential_revocations (
            issuer_id TEXT NOT NULL,
            issuer_key_id TEXT NOT NULL,
            credential_nonce TEXT NOT NULL,
            revoked_at INTEGER NOT NULL,
            reason TEXT NOT NULL,
            PRIMARY KEY (issuer_id, issuer_key_id, credential_nonce)
        );
        CREATE TABLE store_meta (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            integrity_digest TEXT NOT NULL
        );
    """

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        try:
            with closing(self._connect()) as connection, connection:
                if self.path.exists() and self._has_table(connection):
                    self._validate(connection)
                else:
                    connection.executescript(self._SCHEMA)
                    self._refresh_meta(connection)
        except sqlite3.DatabaseError as exc:
            raise P252CredentialError(
                "REVOCATION_STORE_CORRUPT", "credential revocation store is unreadable"
            ) from exc

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self.path, timeout=10)

    @staticmethod
    def _has_table(connection: sqlite3.Connection) -> bool:
        row = connection.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='credential_revocations'"
        ).fetchone()
        return row is not None

    def _validate(self, connection: sqlite3.Connection) -> None:
        try:
            check = connection.execute("PRAGMA integrity_check").fetchone()
            if not check or check[0] != "ok":
                raise P252CredentialError("REVOCATION_STORE_CORRUPT", "integrity check failed")
            meta = connection.execute(
                "SELECT integrity_digest FROM store_meta WHERE id=1"
            ).fetchone()
            if meta is None or meta[0] != self._digest(connection):
                raise P252CredentialError("REVOCATION_STORE_CORRUPT", "integrity digest mismatch")
        except sqlite3.DatabaseError as exc:
            raise P252CredentialError(
                "REVOCATION_STORE_CORRUPT", "credential revocation store is unreadable"
            ) from exc

    @staticmethod
    def _digest(connection: sqlite3.Connection) -> str:
        digest = hashlib.sha256()
        for row in connection.execute(
            "SELECT issuer_id, issuer_key_id, credential_nonce, revoked_at, reason "
            "FROM credential_revocations ORDER BY issuer_id, issuer_key_id, credential_nonce"
        ):
            digest.update("|".join(str(value) for value in row).encode("utf-8"))
            digest.update(b"\n")
        return "sha256:" + digest.hexdigest()

    def _refresh_meta(self, connection: sqlite3.Connection) -> None:
        connection.execute("DELETE FROM store_meta")
        connection.execute(
            "INSERT INTO store_meta (id, integrity_digest) VALUES (1, ?)",
            (self._digest(connection),),
        )

    def is_revoked(self, issuer_id: str, issuer_key_id: str, credential_nonce: str) -> bool:
        try:
            with closing(self._connect()) as connection:
                # One read transaction covers both the integrity check and the
                # status lookup, so they observe the same snapshot.
                connection.execute("BEGIN")
                self._validate(connection)
                row = connection.execute(
                    "SELECT 1 FROM credential_revocations "
                    "WHERE issuer_id=? AND issuer_key_id=? AND credential_nonce=?",
                    (issuer_id, issuer_key_id, credential_nonce),
                ).fetchone()
                connection.commit()
                return row is not None
        except P252CredentialError:
            raise
        except sqlite3.DatabaseError as exc:
            raise P252CredentialError(
                "REVOCATION_QUERY_FAILED", "credential revocation query failed"
            ) from exc

    def revoke(
        self,
        issuer_id: str,
        issuer_key_id: str,
        credential_nonce: str,
        *,
        revoked_at: int,
        reason: str,
    ) -> bool:
        if not _LOWER_HEX_32.fullmatch(credential_nonce):
            raise P252CredentialError("INVALID_FIELD", "credential_nonce must be 32 lowercase hex")
        try:
            with closing(self._connect()) as connection, connection:
                connection.execute("BEGIN IMMEDIATE")
                cursor = connection.execute(
                    "INSERT OR IGNORE INTO credential_revocations "
                    "(issuer_id, issuer_key_id, credential_nonce, revoked_at, reason) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (issuer_id, issuer_key_id, credential_nonce, revoked_at, reason),
                )
                inserted = cursor.rowcount == 1
                self._refresh_meta(connection)
            return inserted
        except sqlite3.DatabaseError as exc:
            raise P252CredentialError(
                "REVOCATION_WRITE_FAILED", "credential revocation write failed"
            ) from exc
