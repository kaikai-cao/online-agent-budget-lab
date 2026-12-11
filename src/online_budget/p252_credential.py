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
        CREATE TABLE IF NOT EXISTS credential_revocations (
            issuer_id TEXT NOT NULL,
            issuer_key_id TEXT NOT NULL,
            credential_nonce TEXT NOT NULL,
            revoked_at INTEGER NOT NULL,
            reason TEXT NOT NULL,
            PRIMARY KEY (issuer_id, issuer_key_id, credential_nonce)
        );
        CREATE TABLE IF NOT EXISTS store_meta (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            integrity_digest TEXT NOT NULL,
            digest_version INTEGER NOT NULL
        );
    """

    _DIGEST_VERSION = 2
    _DIGEST_DOMAIN = b"p252-revocation-digest-v2\n"
    _REQUIRED_REVOCATION_COLUMNS = frozenset(
        {"issuer_id", "issuer_key_id", "credential_nonce", "revoked_at", "reason"}
    )
    _REQUIRED_META_COLUMNS = frozenset({"id", "integrity_digest", "digest_version"})

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        try:
            with closing(self._connect()) as connection, connection:
                if self._table_exists(connection, "credential_revocations"):
                    self._bootstrap_existing(connection)
                elif self._table_exists(connection, "store_meta"):
                    raise P252CredentialError(
                        "REVOCATION_STORE_CORRUPT",
                        "credential revocation table is missing",
                    )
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
    def _table_exists(connection: sqlite3.Connection, name: str) -> bool:
        row = connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)
        ).fetchone()
        return row is not None

    @staticmethod
    def _check_integrity(connection: sqlite3.Connection) -> None:
        check = connection.execute("PRAGMA integrity_check").fetchone()
        if not check or check[0] != "ok":
            raise P252CredentialError("REVOCATION_STORE_CORRUPT", "integrity check failed")

    @staticmethod
    def _has_unique_id(connection: sqlite3.Connection) -> bool:
        """True only when `id` carries the primary key or an equivalent unique index."""
        info = connection.execute("PRAGMA table_info(store_meta)").fetchall()
        primary_key = [row[1] for row in info if row[5]]
        if primary_key:
            return primary_key == ["id"]
        for index in connection.execute("PRAGMA index_list(store_meta)").fetchall():
            if not index[2] or index[4]:
                continue
            quoted = str(index[1]).replace('"', '""')
            columns = [
                row[2]
                for row in connection.execute(f'PRAGMA index_info("{quoted}")').fetchall()
            ]
            if columns == ["id"]:
                return True
        return False

    def _require_meta_table(self, connection: sqlite3.Connection) -> None:
        """Reject a missing `store_meta` table or one without a unique `id`."""
        if not self._table_exists(connection, "store_meta"):
            raise P252CredentialError("REVOCATION_STORE_CORRUPT", "store_meta table is missing")
        if not self._has_unique_id(connection):
            raise P252CredentialError(
                "REVOCATION_STORE_CORRUPT", "store_meta id is not unique"
            )

    def _read_meta_row(self, connection: sqlite3.Connection) -> tuple[str, object | None]:
        """Return the single `id=1` metadata row as `(integrity_digest, version)`.

        The pre-migration shape has no `digest_version` column, in which case the
        version is reported as `None`. Cardinality, id and non-empty digest are
        enforced here for both the runtime and the bootstrap paths, so no caller
        may accept a store that `_validate()` would later reject.
        """
        columns = {
            row[1] for row in connection.execute("PRAGMA table_info(store_meta)").fetchall()
        }
        has_version = "digest_version" in columns
        selection = (
            "id, integrity_digest, digest_version" if has_version else "id, integrity_digest"
        )
        # LIMIT 2 detects any duplicate without reading a tampered table in full.
        rows = connection.execute(f"SELECT {selection} FROM store_meta LIMIT 2").fetchall()
        if len(rows) != 1:
            raise P252CredentialError(
                "REVOCATION_STORE_CORRUPT", "store_meta record count is not one"
            )
        meta_id, meta_digest = rows[0][0], rows[0][1]
        if meta_id != 1:
            raise P252CredentialError("REVOCATION_STORE_CORRUPT", "store_meta id is not one")
        if not isinstance(meta_digest, str) or not meta_digest:
            raise P252CredentialError("REVOCATION_STORE_CORRUPT", "integrity digest is empty")
        return meta_digest, (rows[0][2] if has_version else None)

    def _bootstrap_existing(self, connection: sqlite3.Connection) -> None:
        """Validate an existing store, migrating only the digest format.

        Rows are never deleted. A legacy digest is accepted only after the old
        encoding verifies; the digest is then re-encoded under version 2.
        """
        self._check_integrity(connection)
        # The legacy structure must already carry the unique `id`; only the
        # digest encoding is migrated, never a broken table shape.
        self._require_meta_table(connection)
        columns = {
            row[1] for row in connection.execute("PRAGMA table_info(store_meta)").fetchall()
        }
        # Cardinality, `id` and non-empty digest are checked before any ALTER or
        # UPDATE, so an abnormal metadata table is never partially migrated.
        digest, version = self._read_meta_row(connection)
        if "digest_version" not in columns:
            if digest != self._legacy_digest(connection):
                raise P252CredentialError(
                    "REVOCATION_STORE_CORRUPT", "legacy integrity digest mismatch"
                )
            connection.execute(
                "ALTER TABLE store_meta ADD COLUMN digest_version INTEGER NOT NULL DEFAULT 1"
            )
            connection.execute(
                "UPDATE store_meta SET integrity_digest=?, digest_version=? WHERE id=1",
                (self._digest(connection), self._DIGEST_VERSION),
            )
            return
        if version == 1:
            if digest != self._legacy_digest(connection):
                raise P252CredentialError(
                    "REVOCATION_STORE_CORRUPT", "legacy integrity digest mismatch"
                )
            connection.execute(
                "UPDATE store_meta SET integrity_digest=?, digest_version=? WHERE id=1",
                (self._digest(connection), self._DIGEST_VERSION),
            )
        elif version != self._DIGEST_VERSION:
            raise P252CredentialError("REVOCATION_STORE_CORRUPT", "unknown digest version")
        elif digest != self._digest(connection):
            raise P252CredentialError("REVOCATION_STORE_CORRUPT", "integrity digest mismatch")

    def _require_schema(self, connection: sqlite3.Connection) -> None:
        """Fail closed unless both tables and their required columns exist."""
        if not self._table_exists(connection, "credential_revocations"):
            raise P252CredentialError(
                "REVOCATION_STORE_CORRUPT", "credential revocation table is missing"
            )
        columns = {
            row[1]
            for row in connection.execute("PRAGMA table_info(credential_revocations)").fetchall()
        }
        if not self._REQUIRED_REVOCATION_COLUMNS.issubset(columns):
            raise P252CredentialError(
                "REVOCATION_STORE_CORRUPT", "credential revocation table is malformed"
            )
        self._require_meta_table(connection)
        meta_columns = {
            row[1] for row in connection.execute("PRAGMA table_info(store_meta)").fetchall()
        }
        if not self._REQUIRED_META_COLUMNS.issubset(meta_columns):
            raise P252CredentialError(
                "REVOCATION_STORE_CORRUPT", "store_meta table is malformed"
            )

    def _validate(self, connection: sqlite3.Connection) -> None:
        try:
            self._require_schema(connection)
            self._check_integrity(connection)
            meta_digest, meta_version = self._read_meta_row(connection)
            if meta_version != self._DIGEST_VERSION:
                raise P252CredentialError(
                    "REVOCATION_STORE_CORRUPT", "unsupported digest version"
                )
            if meta_digest != self._digest(connection):
                raise P252CredentialError("REVOCATION_STORE_CORRUPT", "integrity digest mismatch")
        except sqlite3.DatabaseError as exc:
            raise P252CredentialError(
                "REVOCATION_STORE_CORRUPT", "credential revocation store is unreadable"
            ) from exc

    @staticmethod
    def _update_text(digest: "hashlib._Hash", value: object) -> None:
        if not isinstance(value, str):
            raise P252CredentialError(
                "REVOCATION_STORE_CORRUPT", "revocation text field has an unexpected type"
            )
        encoded = value.encode("utf-8")
        digest.update(b"T")
        digest.update(len(encoded).to_bytes(8, "big"))
        digest.update(encoded)

    @staticmethod
    def _update_int(digest: "hashlib._Hash", value: object) -> None:
        if isinstance(value, bool) or not isinstance(value, int):
            raise P252CredentialError(
                "REVOCATION_STORE_CORRUPT", "revocation integer field has an unexpected type"
            )
        try:
            encoded = value.to_bytes(8, "big", signed=True)
        except OverflowError as exc:
            raise P252CredentialError(
                "REVOCATION_STORE_CORRUPT", "revocation integer field is out of range"
            ) from exc
        digest.update(b"I")
        digest.update(encoded)

    @classmethod
    def _digest(cls, connection: sqlite3.Connection) -> str:
        digest = hashlib.sha256()
        digest.update(cls._DIGEST_DOMAIN)
        for row in connection.execute(
            "SELECT issuer_id, issuer_key_id, credential_nonce, revoked_at, reason "
            "FROM credential_revocations ORDER BY issuer_id, issuer_key_id, credential_nonce"
        ):
            cls._update_text(digest, row[0])
            cls._update_text(digest, row[1])
            cls._update_text(digest, row[2])
            cls._update_int(digest, row[3])
            cls._update_text(digest, row[4])
            digest.update(b"\x00")
        return "sha256:" + digest.hexdigest()

    @staticmethod
    def _legacy_digest(connection: sqlite3.Connection) -> str:
        """The pre-R2 `|`-joined encoding, used only to validate migration."""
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
            "INSERT INTO store_meta (id, integrity_digest, digest_version) VALUES (1, ?, ?)",
            (self._digest(connection), self._DIGEST_VERSION),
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
                # BEGIN IMMEDIATE takes the write lock before validation, so no
                # other connection can change the store between the integrity
                # check and the insert. Validation must precede every write:
                # a tampered store may never be re-blessed by refreshing its
                # digest.
                connection.execute("BEGIN IMMEDIATE")
                self._validate(connection)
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
