from __future__ import annotations

import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from online_budget.admission_clock import AdmissionClock
from online_budget.p252_admission import (
    U64_MAX,
    P252AdmissionError,
    _u64,
    admit_authorization,
)
from online_budget.p252_commitments import P252Commitments
from online_budget.p252_credential import (
    CredentialRevocationStore,
    P252CredentialError,
)
from online_budget.p252_verifier import RustGroth16Verifier

from p252_helpers import (
    C,
    TESTDATA,
    W,
    cli_path,
    make_credential,
    make_delegation,
    make_registry,
    make_request,
    make_scope,
    public_bytes,
)


class ExplodingVerifier:
    def __init__(self) -> None:
        self.calls = 0

    def verify(self, public_inputs, proof):  # noqa: ANN001
        self.calls += 1
        raise AssertionError("Groth16 verifier must not be called for invalid input")


class U64BoundaryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.authority = Ed25519PrivateKey.generate()
        self.parent = Ed25519PrivateKey.generate()
        self.issuer = Ed25519PrivateKey.generate()
        self.clock = AdmissionClock(self.root / "clock.db", clock=lambda: W.now)
        self.revocations = CredentialRevocationStore(self.root / "rev.db")
        self.registry, self.authority_pin = make_registry(
            self.authority, public_bytes(self.parent)
        )
        self.scope = make_scope(self.parent)
        self.delegation = make_delegation(self.parent)
        self.credential, self.issuer_pin = make_credential(self.issuer)
        self.verifier = ExplodingVerifier()

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def admit(self, request):
        return admit_authorization(
            request,
            registry_record=self.registry,
            authority_pins=[self.authority_pin],
            scope=self.scope,
            delegation=self.delegation,
            credential=self.credential,
            issuer_pins=[self.issuer_pin],
            revocations=self.revocations,
            clock=self.clock,
            verifier=self.verifier,
        )

    def test_helper_accepts_boundaries(self) -> None:
        self.assertEqual(_u64(0, "v"), 0)
        self.assertEqual(_u64(1, "v"), 1)
        self.assertEqual(_u64(U64_MAX, "v"), U64_MAX)

    def test_helper_rejects_invalid_values(self) -> None:
        for value in (-1, U64_MAX + 1, True, False, 1.0, "1", U64_MAX * 4):
            with self.subTest(value=value):
                with self.assertRaises(P252AdmissionError) as ctx:
                    _u64(value, "v")
                self.assertEqual(ctx.exception.code, "INVALID_FIELD")

    def test_invalid_invocation_arguments_rejected(self) -> None:
        for index in range(5):
            for bad in (-1, U64_MAX + 1, True, 1.0, "1"):
                with self.subTest(index=index, bad=bad):
                    args = list(W.args)
                    args[index] = bad
                    with self.assertRaises(P252AdmissionError) as ctx:
                        self.admit(make_request(args=tuple(args)))
                    self.assertEqual(ctx.exception.code, "INVALID_FIELD")
                    self.assertEqual(self.verifier.calls, 0)

    def test_invalid_request_integers_rejected(self) -> None:
        for field in ("cost", "policy_version", "proof_now", "tool_id", "schema_id"):
            for bad in (-1, U64_MAX + 1, True, False, 1.0, "1", U64_MAX * 4):
                with self.subTest(field=field, bad=bad):
                    with self.assertRaises(P252AdmissionError) as ctx:
                        self.admit(make_request(**{field: bad}))
                    self.assertEqual(ctx.exception.code, "INVALID_FIELD")
                    self.assertEqual(self.verifier.calls, 0)

    def test_field_alias_rejected_before_commitments(self) -> None:
        alias = W.args[0] + C.p
        self.assertGreater(alias, U64_MAX)
        with self.assertRaises(P252AdmissionError) as ctx:
            self.admit(make_request(args=(alias, *W.args[1:])))
        self.assertEqual(ctx.exception.code, "INVALID_FIELD")
        self.assertEqual(self.verifier.calls, 0)


class RevocationIntegrityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "rev.db"
        self.store = CredentialRevocationStore(self.path)
        self.issuer = "issuer-1"
        self.key = "issuer-key-1"
        self.nonce = "a" * 32
        self.store.revoke(self.issuer, self.key, self.nonce, revoked_at=1, reason="test")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_normal_read(self) -> None:
        self.assertTrue(self.store.is_revoked(self.issuer, self.key, self.nonce))
        self.assertFalse(self.store.is_revoked(self.issuer, self.key, "b" * 32))

    def test_deleted_row_fails_closed(self) -> None:
        with closing(sqlite3.connect(self.path)) as connection, connection:
            connection.execute(
                "DELETE FROM credential_revocations WHERE credential_nonce=?", (self.nonce,)
            )
        with self.assertRaises(P252CredentialError) as ctx:
            self.store.is_revoked(self.issuer, self.key, self.nonce)
        self.assertEqual(ctx.exception.code, "REVOCATION_STORE_CORRUPT")

    def test_modified_row_fails_closed(self) -> None:
        with closing(sqlite3.connect(self.path)) as connection, connection:
            connection.execute(
                "UPDATE credential_revocations SET reason='tampered' WHERE credential_nonce=?",
                (self.nonce,),
            )
        with self.assertRaises(P252CredentialError) as ctx:
            self.store.is_revoked(self.issuer, self.key, self.nonce)
        self.assertEqual(ctx.exception.code, "REVOCATION_STORE_CORRUPT")

    def test_missing_meta_fails_closed(self) -> None:
        with closing(sqlite3.connect(self.path)) as connection, connection:
            connection.execute("DROP TABLE store_meta")
        with self.assertRaises(P252CredentialError) as ctx:
            self.store.is_revoked(self.issuer, self.key, self.nonce)
        self.assertEqual(ctx.exception.code, "REVOCATION_STORE_CORRUPT")


class RevocationDigestEncodingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    @staticmethod
    def legacy_row(issuer: str, key: str, nonce: str, revoked_at: int, reason: str) -> bytes:
        return "|".join([issuer, key, nonce, str(revoked_at), reason]).encode("utf-8") + b"\n"

    def new_store(self, name: str) -> CredentialRevocationStore:
        return CredentialRevocationStore(self.root / name)

    def insert(self, path: Path, rows: list[tuple[str, str, str, int, str]]) -> None:
        with closing(sqlite3.connect(path)) as connection, connection:
            connection.executemany(
                "INSERT INTO credential_revocations "
                "(issuer_id, issuer_key_id, credential_nonce, revoked_at, reason) "
                "VALUES (?, ?, ?, ?, ?)",
                rows,
            )

    def test_field_boundary_collision_is_removed(self) -> None:
        a = ("issuer|attacker", "key", "a" * 32, 1, "r")
        b = ("issuer", "attacker|key", "a" * 32, 1, "r")
        self.assertEqual(self.legacy_row(*a), self.legacy_row(*b))

        store_a = self.new_store("a.db")
        store_b = self.new_store("b.db")
        self.insert(store_a.path, [a])
        self.insert(store_b.path, [b])
        with closing(sqlite3.connect(store_a.path)) as ca, closing(
            sqlite3.connect(store_b.path)
        ) as cb:
            self.assertNotEqual(store_a._digest(ca), store_b._digest(cb))

    def test_separators_and_unicode_remain_unambiguous(self) -> None:
        store = self.new_store("sep.db")
        self.insert(store.path, [("issuer", "key", "a" * 32, 1, "x|y\n中文")])
        with closing(sqlite3.connect(store.path)) as connection:
            first = store._digest(connection)
            second = store._digest(connection)
        self.assertEqual(first, second)
        with closing(sqlite3.connect(store.path)) as connection, connection:
            connection.execute(
                "UPDATE credential_revocations SET reason=? WHERE credential_nonce=?",
                ("x|y\n中文!", "a" * 32),
            )
        with closing(sqlite3.connect(store.path)) as connection:
            self.assertNotEqual(first, store._digest(connection))

    def test_separators_in_each_text_field(self) -> None:
        for index, name in ((0, "issuer_id"), (1, "issuer_key_id"), (2, "credential_nonce"), (4, "reason")):
            with self.subTest(field=name):
                store = self.new_store(f"sep-{index}.db")
                row = ["issuer", "key", "a" * 32, 1, "r"]
                row[index] = f"x|y\n中{index}"
                self.insert(store.path, [tuple(row)])
                with closing(sqlite3.connect(store.path)) as connection:
                    first = store._digest(connection)
                    second = store._digest(connection)
                self.assertEqual(first, second)

    def test_order_is_deterministic(self) -> None:
        rows = [
            ("issuer-a", "key", "a" * 32, 1, "r1"),
            ("issuer-b", "key", "b" * 32, 2, "r2"),
        ]
        forward = self.new_store("forward.db")
        reverse = self.new_store("reverse.db")
        self.insert(forward.path, rows)
        self.insert(reverse.path, list(reversed(rows)))
        with closing(sqlite3.connect(forward.path)) as cf, closing(
            sqlite3.connect(reverse.path)
        ) as cr:
            self.assertEqual(forward._digest(cf), reverse._digest(cr))

    def test_each_of_five_fields_is_covered(self) -> None:
        cases = {
            "issuer_id": ("other-issuer", "key", "a" * 32, 1, "r"),
            "issuer_key_id": ("issuer", "other-key", "a" * 32, 1, "r"),
            "credential_nonce": ("issuer", "key", "b" * 32, 1, "r"),
            "revoked_at": ("issuer", "key", "a" * 32, 2, "r"),
            "reason": ("issuer", "key", "a" * 32, 1, "other-reason"),
        }
        for field, row in cases.items():
            with self.subTest(field=field):
                store = self.new_store(f"tamper-{field}.db")
                store.revoke("issuer", "key", "a" * 32, revoked_at=1, reason="r")
                with closing(sqlite3.connect(store.path)) as connection, connection:
                    connection.execute(
                        "UPDATE credential_revocations SET "
                        "issuer_id=?, issuer_key_id=?, credential_nonce=?, "
                        "revoked_at=?, reason=?",
                        row,
                    )
                with self.assertRaises(P252CredentialError) as ctx:
                    store.is_revoked("issuer", "key", "a" * 32)
                self.assertEqual(ctx.exception.code, "REVOCATION_STORE_CORRUPT")

    def test_legacy_database_migrates_without_losing_rows(self) -> None:
        path = self.root / "legacy.db"
        rows = [("issuer", "key", "a" * 32, 1, "legacy")]
        with closing(sqlite3.connect(path)) as connection, connection:
            connection.executescript(
                "CREATE TABLE credential_revocations ("
                "issuer_id TEXT NOT NULL, issuer_key_id TEXT NOT NULL, "
                "credential_nonce TEXT NOT NULL, revoked_at INTEGER NOT NULL, "
                "reason TEXT NOT NULL, "
                "PRIMARY KEY (issuer_id, issuer_key_id, credential_nonce));"
                "CREATE TABLE store_meta (id INTEGER PRIMARY KEY CHECK (id=1), "
                "integrity_digest TEXT NOT NULL);"
            )
            connection.executemany(
                "INSERT INTO credential_revocations VALUES (?, ?, ?, ?, ?)", rows
            )
            legacy = CredentialRevocationStore._legacy_digest(connection)
            connection.execute(
                "INSERT INTO store_meta (id, integrity_digest) VALUES (1, ?)", (legacy,)
            )

        store = CredentialRevocationStore(path)
        self.assertTrue(store.is_revoked("issuer", "key", "a" * 32))
        with closing(sqlite3.connect(path)) as connection:
            digest, version = connection.execute(
                "SELECT integrity_digest, digest_version FROM store_meta WHERE id=1"
            ).fetchone()
            count = connection.execute("SELECT COUNT(*) FROM credential_revocations").fetchone()[0]
        self.assertEqual(count, 1)
        self.assertEqual(version, 2)
        self.assertNotEqual(digest, legacy)

    def test_tampered_legacy_database_is_not_migrated(self) -> None:
        path = self.root / "legacy-bad.db"
        with closing(sqlite3.connect(path)) as connection, connection:
            connection.executescript(
                "CREATE TABLE credential_revocations ("
                "issuer_id TEXT NOT NULL, issuer_key_id TEXT NOT NULL, "
                "credential_nonce TEXT NOT NULL, revoked_at INTEGER NOT NULL, "
                "reason TEXT NOT NULL, "
                "PRIMARY KEY (issuer_id, issuer_key_id, credential_nonce));"
                "CREATE TABLE store_meta (id INTEGER PRIMARY KEY CHECK (id=1), "
                "integrity_digest TEXT NOT NULL);"
            )
            connection.execute(
                "INSERT INTO credential_revocations VALUES (?, ?, ?, ?, ?)",
                ("issuer", "key", "a" * 32, 1, "legacy"),
            )
            connection.execute(
                "INSERT INTO store_meta (id, integrity_digest) VALUES (1, ?)",
                ("sha256:" + "00" * 32,),
            )
        with self.assertRaises(P252CredentialError) as ctx:
            CredentialRevocationStore(path)
        self.assertEqual(ctx.exception.code, "REVOCATION_STORE_CORRUPT")
        with closing(sqlite3.connect(path)) as connection:
            count = connection.execute("SELECT COUNT(*) FROM credential_revocations").fetchone()[0]
        self.assertEqual(count, 1)


class RevocationFailureModeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "rev.db"
        self.store = CredentialRevocationStore(self.path)
        self.store.revoke("issuer", "key", "a" * 32, revoked_at=1, reason="r")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_unreadable_database_is_not_false(self) -> None:
        with patch.object(
            self.store, "_connect", side_effect=sqlite3.OperationalError("injected failure")
        ):
            with self.assertRaises(P252CredentialError) as ctx:
                self.store.is_revoked("issuer", "key", "a" * 32)
        self.assertEqual(ctx.exception.code, "REVOCATION_QUERY_FAILED")

    def test_missing_revocation_table_fails_closed(self) -> None:
        with closing(sqlite3.connect(self.path)) as connection, connection:
            connection.execute("DROP TABLE credential_revocations")
        with self.assertRaises(P252CredentialError) as ctx:
            self.store.is_revoked("issuer", "key", "a" * 32)
        self.assertEqual(ctx.exception.code, "REVOCATION_STORE_CORRUPT")

    def test_missing_meta_record_fails_closed(self) -> None:
        with closing(sqlite3.connect(self.path)) as connection, connection:
            connection.execute("DELETE FROM store_meta")
        with self.assertRaises(P252CredentialError) as ctx:
            self.store.is_revoked("issuer", "key", "a" * 32)
        self.assertEqual(ctx.exception.code, "REVOCATION_STORE_CORRUPT")

    def test_broken_column_shape_fails_closed(self) -> None:
        with closing(sqlite3.connect(self.path)) as connection, connection:
            connection.execute("ALTER TABLE credential_revocations RENAME COLUMN reason TO reason_x")
        with self.assertRaises(P252CredentialError) as ctx:
            self.store.is_revoked("issuer", "key", "a" * 32)
        self.assertEqual(ctx.exception.code, "REVOCATION_STORE_CORRUPT")

    def test_read_transaction_order_is_preserved(self) -> None:
        source = (
            Path(__file__).resolve().parents[1] / "src" / "online_budget" / "p252_credential.py"
        ).read_text(encoding="utf-8")
        begin = source.index('connection.execute("BEGIN")')
        validate = source.index("self._validate(connection)")
        query = source.index("SELECT 1 FROM credential_revocations")
        commit = source.index("connection.commit()")
        self.assertLess(begin, validate)
        self.assertLess(validate, query)
        self.assertLess(query, commit)


class RevocationWriteIntegrityTests(unittest.TestCase):
    """A tampered store must never be re-blessed by a normal revoke() write."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "rev.db"
        self.store = CredentialRevocationStore(self.path)
        self.issuer = "issuer-1"
        self.key = "issuer-key-1"
        self.nonce = "a" * 32
        self.store.revoke(self.issuer, self.key, self.nonce, revoked_at=1, reason="seed")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def snapshot(self) -> tuple[tuple[str, int] | None, list[tuple]]:
        with closing(sqlite3.connect(self.path)) as connection:
            meta = connection.execute(
                "SELECT integrity_digest, digest_version FROM store_meta WHERE id=1"
            ).fetchone()
            rows = connection.execute(
                "SELECT issuer_id, issuer_key_id, credential_nonce, revoked_at, reason "
                "FROM credential_revocations ORDER BY issuer_id, issuer_key_id, credential_nonce"
            ).fetchall()
        return meta, rows

    def stored_digest(self) -> str:
        with closing(sqlite3.connect(self.path)) as connection:
            return self.store._digest(connection)

    def assert_write_rejected(self, before: tuple) -> None:
        with self.assertRaises(P252CredentialError) as ctx:
            self.store.revoke("issuer-2", "key-2", "c" * 32, revoked_at=2, reason="new")
        self.assertEqual(ctx.exception.code, "REVOCATION_STORE_CORRUPT")
        # Neither the digest nor the records may be rewritten by a failed write.
        self.assertEqual(self.snapshot(), before)

    def test_normal_revoke_succeeds_and_refreshes_digest(self) -> None:
        inserted = self.store.revoke(
            "issuer-2", "key-2", "c" * 32, revoked_at=2, reason="second"
        )
        self.assertTrue(inserted)
        self.assertTrue(self.store.is_revoked("issuer-2", "key-2", "c" * 32))
        meta, rows = self.snapshot()
        self.assertEqual(meta[1], 2)
        self.assertEqual(len(rows), 2)
        self.assertEqual(meta[0], self.stored_digest())

    def test_duplicate_revoke_stays_idempotent(self) -> None:
        self.store.revoke("issuer-2", "key-2", "c" * 32, revoked_at=2, reason="first")
        duplicate = self.store.revoke(
            "issuer-2", "key-2", "c" * 32, revoked_at=99, reason="ignored"
        )
        self.assertFalse(duplicate)
        meta, rows = self.snapshot()
        self.assertEqual(len(rows), 2)
        self.assertIn(("issuer-2", "key-2", "c" * 32, 2, "first"), rows)
        self.assertEqual(meta[0], self.stored_digest())
        self.assertTrue(self.store.is_revoked("issuer-2", "key-2", "c" * 32))

    def test_deleted_record_without_digest_update_blocks_write(self) -> None:
        with closing(sqlite3.connect(self.path)) as connection, connection:
            connection.execute(
                "DELETE FROM credential_revocations WHERE credential_nonce=?", (self.nonce,)
            )
        self.assert_write_rejected(self.snapshot())

    def test_modified_record_without_digest_update_blocks_write(self) -> None:
        with closing(sqlite3.connect(self.path)) as connection, connection:
            connection.execute(
                "UPDATE credential_revocations SET reason='tampered' WHERE credential_nonce=?",
                (self.nonce,),
            )
        self.assert_write_rejected(self.snapshot())

    def test_modified_digest_blocks_write(self) -> None:
        with closing(sqlite3.connect(self.path)) as connection, connection:
            connection.execute(
                "UPDATE store_meta SET integrity_digest=? WHERE id=1",
                ("sha256:" + "00" * 32,),
            )
        self.assert_write_rejected(self.snapshot())

    def test_missing_store_meta_blocks_write(self) -> None:
        before = self.snapshot()
        with closing(sqlite3.connect(self.path)) as connection, connection:
            connection.execute("DROP TABLE store_meta")
        with self.assertRaises(P252CredentialError) as ctx:
            self.store.revoke("issuer-2", "key-2", "c" * 32, revoked_at=2, reason="new")
        self.assertEqual(ctx.exception.code, "REVOCATION_STORE_CORRUPT")
        with closing(sqlite3.connect(self.path)) as connection:
            rows = connection.execute(
                "SELECT issuer_id, issuer_key_id, credential_nonce, revoked_at, reason "
                "FROM credential_revocations ORDER BY issuer_id, issuer_key_id, credential_nonce"
            ).fetchall()
            meta_exists = self.store._table_exists(connection, "store_meta")
        self.assertEqual(rows, before[1])
        self.assertFalse(meta_exists)

    def test_downgraded_digest_version_blocks_write(self) -> None:
        with closing(sqlite3.connect(self.path)) as connection, connection:
            connection.execute("UPDATE store_meta SET digest_version=1 WHERE id=1")
        self.assert_write_rejected(self.snapshot())

    def test_unreadable_database_blocks_write(self) -> None:
        with patch.object(
            self.store, "_connect", side_effect=sqlite3.OperationalError("injected failure")
        ):
            with self.assertRaises(P252CredentialError) as ctx:
                self.store.revoke("issuer-2", "key-2", "c" * 32, revoked_at=2, reason="new")
        self.assertEqual(ctx.exception.code, "REVOCATION_WRITE_FAILED")

    def test_corrupt_database_file_blocks_write(self) -> None:
        self.path.write_bytes(b"this is not a sqlite database")
        with self.assertRaises(P252CredentialError) as ctx:
            self.store.revoke("issuer-2", "key-2", "c" * 32, revoked_at=2, reason="new")
        self.assertEqual(ctx.exception.code, "REVOCATION_WRITE_FAILED")
        self.assertEqual(self.path.read_bytes(), b"this is not a sqlite database")

    def test_write_survives_restart(self) -> None:
        self.store.revoke("issuer-2", "key-2", "c" * 32, revoked_at=2, reason="second")
        meta, _ = self.snapshot()
        reopened = CredentialRevocationStore(self.path)
        self.assertTrue(reopened.is_revoked("issuer-2", "key-2", "c" * 32))
        self.assertTrue(reopened.is_revoked(self.issuer, self.key, self.nonce))
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(meta[0], reopened._digest(connection))

    def test_write_transaction_order_is_preserved(self) -> None:
        source = (
            Path(__file__).resolve().parents[1] / "src" / "online_budget" / "p252_credential.py"
        ).read_text(encoding="utf-8")
        begin = source.index('connection.execute("BEGIN IMMEDIATE")')
        validate = source.index("self._validate(connection)", begin)
        insert = source.index("INSERT OR IGNORE INTO credential_revocations", validate)
        refresh = source.index("self._refresh_meta(connection)", insert)
        self.assertLess(begin, validate)
        self.assertLess(validate, insert)
        self.assertLess(insert, refresh)


class RevocationMetaIntegrityTests(unittest.TestCase):
    """store_meta must keep one uniquely identified row and the original shape."""

    META_DDL = (
        "CREATE TABLE store_meta ("
        "id INTEGER NOT NULL, integrity_digest TEXT NOT NULL, digest_version INTEGER NOT NULL)"
    )
    META_DDL_PK = (
        "CREATE TABLE store_meta ("
        "id INTEGER PRIMARY KEY, integrity_digest TEXT NOT NULL, digest_version INTEGER NOT NULL)"
    )

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "rev.db"
        self.store = CredentialRevocationStore(self.path)
        self.store.revoke("issuer-1", "key-1", "a" * 32, revoked_at=1, reason="seed")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def connection_digest(self) -> str:
        with closing(sqlite3.connect(self.path)) as connection:
            return self.store._digest(connection)

    def meta_rows(self) -> list[tuple]:
        with closing(sqlite3.connect(self.path)) as connection:
            return sorted(
                connection.execute(
                    "SELECT id, integrity_digest, digest_version FROM store_meta"
                ).fetchall()
            )

    def revocation_rows(self) -> list[tuple]:
        with closing(sqlite3.connect(self.path)) as connection:
            return connection.execute(
                "SELECT issuer_id, issuer_key_id, credential_nonce, revoked_at, reason "
                "FROM credential_revocations ORDER BY issuer_id, issuer_key_id, credential_nonce"
            ).fetchall()

    def replace_meta(self, ddl: str, rows: list[tuple]) -> None:
        with closing(sqlite3.connect(self.path)) as connection, connection:
            connection.execute("DROP TABLE store_meta")
            connection.execute(ddl)
            connection.executemany(
                "INSERT INTO store_meta (id, integrity_digest, digest_version) VALUES (?, ?, ?)",
                rows,
            )

    def assert_both_paths_reject(self) -> None:
        before_meta = self.meta_rows()
        before_rows = self.revocation_rows()
        with self.assertRaises(P252CredentialError) as read_ctx:
            self.store.is_revoked("issuer-1", "key-1", "a" * 32)
        self.assertEqual(read_ctx.exception.code, "REVOCATION_STORE_CORRUPT")
        with self.assertRaises(P252CredentialError) as write_ctx:
            self.store.revoke("issuer-2", "key-2", "c" * 32, revoked_at=2, reason="new")
        self.assertEqual(write_ctx.exception.code, "REVOCATION_STORE_CORRUPT")
        # A rejected operation must neither delete duplicates nor refresh the digest.
        self.assertEqual(self.meta_rows(), before_meta)
        self.assertEqual(self.revocation_rows(), before_rows)

    def test_valid_v2_meta_shape_is_accepted(self) -> None:
        self.assertEqual(len(self.meta_rows()), 1)
        self.assertTrue(self.store.is_revoked("issuer-1", "key-1", "a" * 32))
        self.assertTrue(
            self.store.revoke("issuer-2", "key-2", "c" * 32, revoked_at=2, reason="second")
        )
        meta = self.meta_rows()
        self.assertEqual(len(meta), 1)
        self.assertEqual(meta[0][0], 1)
        self.assertEqual(meta[0][2], 2)
        self.assertEqual(meta[0][1], self.connection_digest())

    def test_meta_table_without_unique_id_is_rejected(self) -> None:
        self.replace_meta(self.META_DDL, [(1, self.connection_digest(), 2)])
        self.assert_both_paths_reject()

    def test_duplicate_id_one_rows_are_rejected(self) -> None:
        digest = self.connection_digest()
        self.replace_meta(self.META_DDL, [(1, digest, 2), (1, digest, 2)])
        self.assert_both_paths_reject()
        self.assertEqual(len(self.meta_rows()), 2)

    def test_extra_id_row_is_rejected(self) -> None:
        digest = self.connection_digest()
        self.replace_meta(self.META_DDL_PK, [(1, digest, 2), (2, digest, 2)])
        self.assert_both_paths_reject()
        self.assertEqual(len(self.meta_rows()), 2)

    def test_missing_meta_record_is_rejected(self) -> None:
        self.replace_meta(self.META_DDL_PK, [])
        self.assert_both_paths_reject()
        self.assertEqual(self.meta_rows(), [])

    def test_empty_integrity_digest_is_rejected(self) -> None:
        self.replace_meta(self.META_DDL_PK, [(1, "", 2)])
        self.assert_both_paths_reject()
        self.assertEqual(self.meta_rows(), [(1, "", 2)])

    def test_valid_v2_meta_survives_restart(self) -> None:
        reopened = CredentialRevocationStore(self.path)
        self.assertEqual(len(self.meta_rows()), 1)
        self.assertTrue(reopened.is_revoked("issuer-1", "key-1", "a" * 32))
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(self.meta_rows()[0][1], reopened._digest(connection))

    def test_legacy_meta_structure_without_unique_id_is_not_migrated(self) -> None:
        path = Path(self.tmp.name) / "legacy-no-pk.db"
        with closing(sqlite3.connect(path)) as connection, connection:
            connection.executescript(
                "CREATE TABLE credential_revocations ("
                "issuer_id TEXT NOT NULL, issuer_key_id TEXT NOT NULL, "
                "credential_nonce TEXT NOT NULL, revoked_at INTEGER NOT NULL, "
                "reason TEXT NOT NULL, "
                "PRIMARY KEY (issuer_id, issuer_key_id, credential_nonce));"
                "CREATE TABLE store_meta (id INTEGER NOT NULL, integrity_digest TEXT NOT NULL);"
            )
            connection.execute(
                "INSERT INTO credential_revocations VALUES (?, ?, ?, ?, ?)",
                ("issuer", "key", "a" * 32, 1, "legacy"),
            )
            legacy = CredentialRevocationStore._legacy_digest(connection)
            connection.execute(
                "INSERT INTO store_meta (id, integrity_digest) VALUES (1, ?)", (legacy,)
            )
        with self.assertRaises(P252CredentialError) as ctx:
            CredentialRevocationStore(path)
        self.assertEqual(ctx.exception.code, "REVOCATION_STORE_CORRUPT")
        with closing(sqlite3.connect(path)) as connection:
            rows = connection.execute("SELECT COUNT(*) FROM credential_revocations").fetchone()[0]
            columns = {row[1] for row in connection.execute("PRAGMA table_info(store_meta)")}
        self.assertEqual(rows, 1)
        self.assertNotIn("digest_version", columns)

    def test_legacy_database_with_unique_id_still_migrates(self) -> None:
        path = Path(self.tmp.name) / "legacy-pk.db"
        with closing(sqlite3.connect(path)) as connection, connection:
            connection.executescript(
                "CREATE TABLE credential_revocations ("
                "issuer_id TEXT NOT NULL, issuer_key_id TEXT NOT NULL, "
                "credential_nonce TEXT NOT NULL, revoked_at INTEGER NOT NULL, "
                "reason TEXT NOT NULL, "
                "PRIMARY KEY (issuer_id, issuer_key_id, credential_nonce));"
                "CREATE TABLE store_meta (id INTEGER PRIMARY KEY CHECK (id=1), "
                "integrity_digest TEXT NOT NULL);"
            )
            connection.execute(
                "INSERT INTO credential_revocations VALUES (?, ?, ?, ?, ?)",
                ("issuer", "key", "a" * 32, 1, "legacy"),
            )
            legacy = CredentialRevocationStore._legacy_digest(connection)
            connection.execute(
                "INSERT INTO store_meta (id, integrity_digest) VALUES (1, ?)", (legacy,)
            )
        store = CredentialRevocationStore(path)
        self.assertTrue(store.is_revoked("issuer", "key", "a" * 32))
        with closing(sqlite3.connect(path)) as connection:
            meta = connection.execute(
                "SELECT id, digest_version FROM store_meta"
            ).fetchall()
            count = connection.execute("SELECT COUNT(*) FROM credential_revocations").fetchone()[0]
        self.assertEqual(meta, [(1, 2)])
        self.assertEqual(count, 1)


class BootstrapMetaCardinalityTests(unittest.TestCase):
    """Bootstrap must enforce the same metadata cardinality as runtime validation."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    @staticmethod
    def create_legacy_store(path: Path, extra_ids: tuple[int, ...] = ()) -> None:
        # `id INTEGER PRIMARY KEY` keeps the unique constraint while allowing an
        # extra id row, so the test isolates the missing cardinality check.
        with closing(sqlite3.connect(path)) as connection, connection:
            connection.executescript(
                "CREATE TABLE credential_revocations ("
                "issuer_id TEXT NOT NULL, issuer_key_id TEXT NOT NULL, "
                "credential_nonce TEXT NOT NULL, revoked_at INTEGER NOT NULL, "
                "reason TEXT NOT NULL, "
                "PRIMARY KEY (issuer_id, issuer_key_id, credential_nonce));"
                "CREATE TABLE store_meta (id INTEGER PRIMARY KEY, "
                "integrity_digest TEXT NOT NULL);"
            )
            connection.execute(
                "INSERT INTO credential_revocations VALUES (?, ?, ?, ?, ?)",
                ("issuer", "key", "a" * 32, 1, "legacy"),
            )
            legacy = CredentialRevocationStore._legacy_digest(connection)
            connection.execute(
                "INSERT INTO store_meta (id, integrity_digest) VALUES (1, ?)", (legacy,)
            )
            for extra_id in extra_ids:
                connection.execute(
                    "INSERT INTO store_meta (id, integrity_digest) VALUES (?, ?)",
                    (extra_id, legacy),
                )

    @staticmethod
    def create_v2_store_with_duplicate_ids(path: Path) -> None:
        store = CredentialRevocationStore(path)
        store.revoke("issuer", "key", "a" * 32, revoked_at=1, reason="seed")
        with closing(sqlite3.connect(path)) as connection, connection:
            digest = store._digest(connection)
            connection.execute("DROP TABLE store_meta")
            connection.execute(
                "CREATE TABLE store_meta ("
                "id INTEGER PRIMARY KEY, integrity_digest TEXT NOT NULL, "
                "digest_version INTEGER NOT NULL)"
            )
            connection.executemany(
                "INSERT INTO store_meta (id, integrity_digest, digest_version) "
                "VALUES (?, ?, ?)",
                [(1, digest, 2), (2, digest, 2)],
            )

    @staticmethod
    def snapshot(path: Path) -> tuple[list[tuple], list[tuple], set[str]]:
        with closing(sqlite3.connect(path)) as connection:
            meta = connection.execute("SELECT * FROM store_meta ORDER BY id").fetchall()
            rows = connection.execute(
                "SELECT issuer_id, issuer_key_id, credential_nonce, revoked_at, reason "
                "FROM credential_revocations ORDER BY issuer_id, issuer_key_id, credential_nonce"
            ).fetchall()
            columns = {row[1] for row in connection.execute("PRAGMA table_info(store_meta)")}
        return meta, rows, columns

    def test_legacy_database_with_single_meta_row_migrates(self) -> None:
        path = self.root / "legacy-ok.db"
        self.create_legacy_store(path)
        store = CredentialRevocationStore(path)
        self.assertTrue(store.is_revoked("issuer", "key", "a" * 32))
        meta, rows, columns = self.snapshot(path)
        self.assertEqual(len(meta), 1)
        self.assertEqual(meta[0][0], 1)
        self.assertEqual(meta[0][2], 2)
        self.assertEqual(len(rows), 1)
        self.assertIn("digest_version", columns)

    def test_legacy_database_with_extra_id_row_is_rejected(self) -> None:
        path = self.root / "legacy-dup.db"
        self.create_legacy_store(path, extra_ids=(2,))
        with self.assertRaises(P252CredentialError) as ctx:
            CredentialRevocationStore(path)
        self.assertEqual(ctx.exception.code, "REVOCATION_STORE_CORRUPT")

    def test_rejected_legacy_database_is_not_migrated(self) -> None:
        path = self.root / "legacy-dup-keep.db"
        self.create_legacy_store(path, extra_ids=(2,))
        before = self.snapshot(path)
        with self.assertRaises(P252CredentialError):
            CredentialRevocationStore(path)
        after = self.snapshot(path)
        self.assertEqual(after, before)
        self.assertNotIn("digest_version", after[2])
        self.assertEqual(len(after[0]), 2)

    def test_v2_database_with_extra_id_row_is_rejected(self) -> None:
        path = self.root / "v2-dup.db"
        self.create_v2_store_with_duplicate_ids(path)
        with self.assertRaises(P252CredentialError) as ctx:
            CredentialRevocationStore(path)
        self.assertEqual(ctx.exception.code, "REVOCATION_STORE_CORRUPT")

    def test_rejected_v2_database_keeps_digest_and_rows(self) -> None:
        path = self.root / "v2-dup-keep.db"
        self.create_v2_store_with_duplicate_ids(path)
        before = self.snapshot(path)
        with self.assertRaises(P252CredentialError):
            CredentialRevocationStore(path)
        self.assertEqual(self.snapshot(path), before)
        self.assertEqual(len(before[0]), 2)
        self.assertEqual(len(before[1]), 1)

    def test_v2_database_reinitializes_successfully(self) -> None:
        path = self.root / "v2-ok.db"
        store = CredentialRevocationStore(path)
        store.revoke("issuer", "key", "a" * 32, revoked_at=1, reason="seed")
        reopened = CredentialRevocationStore(path)
        self.assertTrue(reopened.is_revoked("issuer", "key", "a" * 32))
        meta, rows, _ = self.snapshot(path)
        self.assertEqual(len(meta), 1)
        self.assertEqual(meta[0][0], 1)
        self.assertEqual(len(rows), 1)


if __name__ == "__main__":
    unittest.main()
