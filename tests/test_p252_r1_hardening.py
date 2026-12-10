from __future__ import annotations

import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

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


if __name__ == "__main__":
    unittest.main()
