from __future__ import annotations

import dataclasses
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from online_budget.admission_clock import AdmissionClock
from online_budget.p252_admission import P252AdmissionError, admit_authorization
from online_budget.p252_credential import (
    CredentialIssuerPin,
    CredentialRevocationStore,
    P252CredentialError,
)
from online_budget.p252_envelope import P252EnvelopeError
from online_budget.p252_registry import P252RegistryError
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


class P252AdmissionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.authority = Ed25519PrivateKey.generate()
        self.parent = Ed25519PrivateKey.generate()
        self.issuer = Ed25519PrivateKey.generate()
        self.clock_now = W.now
        self.clock = AdmissionClock(self.root / "clock.db", clock=lambda: self.clock_now)
        self.revocations = CredentialRevocationStore(self.root / "revocations.db")
        self.registry, self.authority_pin = make_registry(
            self.authority, public_bytes(self.parent)
        )
        self.scope = make_scope(self.parent)
        self.delegation = make_delegation(self.parent)
        self.credential, self.issuer_pin = make_credential(self.issuer)
        self.verifier = RustGroth16Verifier(cli_path(), TESTDATA / "verification_key.bin")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def admit(self, **overrides):
        kwargs = dict(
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
        kwargs.update(overrides)
        return admit_authorization(make_request(), **kwargs)

    def admit_request(self, request, **overrides):
        kwargs = dict(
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
        kwargs.update(overrides)
        return admit_authorization(request, **kwargs)

    def assert_code(self, code: str, **overrides) -> None:
        with self.assertRaises(P252AdmissionError) as ctx:
            self.admit(**overrides)
        self.assertEqual(ctx.exception.code, code)

    def test_valid_admission(self) -> None:
        result = self.admit()
        self.assertTrue(result.accepted)
        self.assertEqual(result.operation_id, f"{W.operation_tag:032x}")
        self.assertEqual(result.policy_version, 1)
        self.assertIsNotNone(result.verified_at)

    def test_registry_parent_commit_tampered(self) -> None:
        record = dataclasses.replace(self.registry, parent_commit=self.registry.parent_commit + 1)
        self.assert_code("REGISTRY_SIGNATURE_INVALID", registry_record=record)

    def test_registry_key_digest_mismatch(self) -> None:
        record = dataclasses.replace(self.registry, key_digest="sha256:" + "00" * 32)
        self.assert_code("KEY_DIGEST_MISMATCH", registry_record=record)

    def test_registry_unknown_authority(self) -> None:
        self.assert_code("AUTHORITY_KEY_UNKNOWN", authority_pins=[])

    def test_registry_not_active(self) -> None:
        record, pin = make_registry(self.authority, public_bytes(self.parent), status="REVOKED")
        self.assert_code("REGISTRY_STATUS_INVALID", registry_record=record, authority_pins=[pin])

    def test_registry_expired(self) -> None:
        record, pin = make_registry(
            self.authority, public_bytes(self.parent), valid_until=self.clock_now
        )
        self.assert_code("REGISTRY_NOT_VALID", registry_record=record, authority_pins=[pin])

    def test_scope_signature_tampered(self) -> None:
        scope = dataclasses.replace(self.scope, signature="A" * 88)
        self.assert_code("SIGNATURE_INVALID", scope=scope)

    def test_delegation_signature_tampered(self) -> None:
        delegation = dataclasses.replace(self.delegation, signature="A" * 88)
        self.assert_code("SIGNATURE_INVALID", delegation=delegation)

    def test_parent_anchor_mismatch(self) -> None:
        scope = make_scope(self.parent, parent_commit_value=C.parent_commit(W) + 1)
        self.assert_code("PARENT_ANCHOR_MISMATCH", scope=scope)

    def test_child_anchor_mismatch(self) -> None:
        delegation = make_delegation(self.parent, child_commit_value=C.identity_commit(W) + 1)
        self.assert_code("CHILD_ANCHOR_MISMATCH", delegation=delegation)

    def test_credential_unknown_issuer(self) -> None:
        other = CredentialIssuerPin("other", "other-key", public_bytes(self.issuer))
        self.assert_code("ISSUER_UNKNOWN", issuer_pins=[other])

    def test_credential_signature_tampered(self) -> None:
        credential = dataclasses.replace(self.credential, signature="A" * 88)
        self.assert_code("CREDENTIAL_SIGNATURE_INVALID", credential=credential)

    def test_credential_expired(self) -> None:
        credential, pin = make_credential(self.issuer, valid_until=self.clock_now)
        self.assert_code("CREDENTIAL_NOT_ACTIVE", credential=credential, issuer_pins=[pin])

    def test_credential_not_yet_valid(self) -> None:
        credential, pin = make_credential(self.issuer, valid_from=self.clock_now + 10)
        self.assert_code("CREDENTIAL_NOT_ACTIVE", credential=credential, issuer_pins=[pin])

    def test_scope_expired(self) -> None:
        self.scope = make_scope(self.parent, valid_until=1_890_000_000)
        self.clock_now = 1_890_000_000
        self.assert_code("SCOPE_NOT_ACTIVE")

    def test_delegation_expired(self) -> None:
        self.clock_now = 1_850_000_000
        self.assert_code("DELEGATION_NOT_ACTIVE")

    def test_stale_proof(self) -> None:
        self.clock_now = W.now + 31
        self.assert_code("PROOF_STALE")

    def test_future_proof_time(self) -> None:
        self.clock_now = W.now - 1
        self.assert_code("PROOF_STALE")

    def test_clock_rollback(self) -> None:
        self.admit()
        self.clock_now = W.now - 1
        self.assert_code("CLOCK_ROLLBACK")

    def test_credential_revoked(self) -> None:
        self.revocations.revoke(
            self.credential.issuer_id,
            self.credential.issuer_key_id,
            self.credential.credential_nonce,
            revoked_at=self.clock_now,
            reason="test",
        )
        self.assert_code("CREDENTIAL_REVOKED")

    def test_operation_id_format(self) -> None:
        with self.assertRaises(P252AdmissionError) as ctx:
            admit_authorization(
                make_request(operation_id=f"{W.operation_tag:032X}"),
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
        self.assertEqual(ctx.exception.code, "OPERATION_ID_INVALID")

    def test_public_input_count(self) -> None:
        request = make_request(public_inputs=make_request().public_inputs[:8])
        with self.assertRaises(P252AdmissionError) as ctx:
            admit_authorization(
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
        self.assertEqual(ctx.exception.code, "PUBLIC_INPUT_COUNT")

    def test_public_input_tampered(self) -> None:
        pi = list(make_request().public_inputs)
        pi[0] += 1
        request = make_request(public_inputs=tuple(pi))
        with self.assertRaises(P252AdmissionError) as ctx:
            admit_authorization(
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
        self.assertEqual(ctx.exception.code, "PUBLIC_INPUT_MISMATCH")

    def test_each_host_public_input_tampered(self) -> None:
        for index in range(8):
            with self.subTest(index=index):
                pi = list(make_request().public_inputs)
                pi[index] += 1
                with self.assertRaises(P252AdmissionError) as ctx:
                    self.admit_request(make_request(public_inputs=tuple(pi)))
                self.assertEqual(ctx.exception.code, "PUBLIC_INPUT_MISMATCH")

    def test_issuer_signed_wrong_attribute_commit_still_rejected(self) -> None:
        credential, pin = make_credential(
            self.issuer, attribute_commit_value=C.attribute_commit(W) + 1
        )
        with self.assertRaises(P252AdmissionError) as ctx:
            self.admit_request(make_request(), credential=credential, issuer_pins=[pin])
        self.assertEqual(ctx.exception.code, "PUBLIC_INPUT_MISMATCH")

    def test_issuer_signed_wrong_holder_commit_still_rejected(self) -> None:
        credential, pin = make_credential(
            self.issuer, holder_commit_value=C.holder_commit(W) + 1
        )
        with self.assertRaises(P252AdmissionError) as ctx:
            self.admit_request(make_request(), credential=credential, issuer_pins=[pin])
        self.assertEqual(ctx.exception.code, "PUBLIC_INPUT_MISMATCH")

    def test_nullifier_tampered_rejected_by_groth16(self) -> None:
        pi = list(make_request().public_inputs)
        pi[8] += 1
        request = make_request(public_inputs=tuple(pi))
        with self.assertRaises(P252AdmissionError) as ctx:
            admit_authorization(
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
        self.assertEqual(ctx.exception.code, "PROOF_REJECTED")

    def test_nullifier_out_of_field(self) -> None:
        pi = list(make_request().public_inputs)
        pi[8] = C.p
        request = make_request(public_inputs=tuple(pi))
        with self.assertRaises(P252AdmissionError) as ctx:
            admit_authorization(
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
        self.assertEqual(ctx.exception.code, "NULLIFIER_INVALID")

    def test_proof_tampered(self) -> None:
        request = make_request(proof=make_request().proof[:-1] + b"\x00")
        with self.assertRaises(P252AdmissionError) as ctx:
            admit_authorization(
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
        self.assertEqual(ctx.exception.code, "PROOF_REJECTED")

    def test_tool_mismatch(self) -> None:
        request = make_request(tool_id=8)
        with self.assertRaises(P252AdmissionError) as ctx:
            admit_authorization(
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
        self.assertEqual(ctx.exception.code, "TOOL_SCHEMA_MISMATCH")

    def test_cost_exceeds_quota(self) -> None:
        request = make_request(cost=501)
        with self.assertRaises(P252AdmissionError) as ctx:
            admit_authorization(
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
        self.assertEqual(ctx.exception.code, "COST_EXCEEDS_QUOTA")

    def test_policy_mismatch(self) -> None:
        request = make_request(policy_version=2)
        with self.assertRaises(P252AdmissionError) as ctx:
            admit_authorization(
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
        self.assertEqual(ctx.exception.code, "POLICY_MISMATCH")

    def test_verifier_missing(self) -> None:
        verifier = RustGroth16Verifier(self.root / "missing.exe", TESTDATA / "verification_key.bin")
        self.assert_code("VERIFIER_MISSING", verifier=verifier)

    def test_wrong_verifying_key(self) -> None:
        bad = self.root / "bad_vk.bin"
        bad.write_bytes(b"\x00" * 64)
        verifier = RustGroth16Verifier(cli_path(), bad)
        self.assert_code("PROOF_REJECTED", verifier=verifier)

    def test_revocation_store_corrupt(self) -> None:
        path = self.root / "revocations.db"
        path.write_bytes(b"not a sqlite database")
        with self.assertRaises(P252CredentialError) as ctx:
            CredentialRevocationStore(path).is_revoked("i", "k", "0" * 32)
        self.assertEqual(ctx.exception.code, "REVOCATION_STORE_CORRUPT")

    def test_duplicate_revocation(self) -> None:
        args = (
            self.credential.issuer_id,
            self.credential.issuer_key_id,
            self.credential.credential_nonce,
        )
        self.assertTrue(self.revocations.revoke(*args, revoked_at=1, reason="first"))
        self.assertFalse(self.revocations.revoke(*args, revoked_at=2, reason="second"))
        self.assertTrue(self.revocations.is_revoked(*args))

    def test_revocation_survives_reopen(self) -> None:
        path = self.root / "reopen.db"
        store = CredentialRevocationStore(path)
        store.revoke(
            self.credential.issuer_id,
            self.credential.issuer_key_id,
            self.credential.credential_nonce,
            revoked_at=1,
            reason="persist",
        )
        reopened = CredentialRevocationStore(path)
        self.assertTrue(
            reopened.is_revoked(
                self.credential.issuer_id,
                self.credential.issuer_key_id,
                self.credential.credential_nonce,
            )
        )


if __name__ == "__main__":
    unittest.main()
