from __future__ import annotations

import dataclasses
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from online_budget.p252_admission import P252AdmissionError
from online_budget.p252_credential import (
    CredentialIssuerPin,
    P252CredentialError,
    verify_credential_signature,
)
from online_budget.p252_envelope import P252EnvelopeError, ParentScopeEnvelopeV1

from p252_helpers import make_credential, make_scope, public_bytes


class EnvelopeCredentialTests(unittest.TestCase):
    def setUp(self) -> None:
        self.parent = Ed25519PrivateKey.generate()
        self.issuer = Ed25519PrivateKey.generate()

    def test_duplicate_slots_rejected(self) -> None:
        slots = [
            {"tool_id": 7, "schema_id": 9, "enabled": True},
            {"tool_id": 7, "schema_id": 9, "enabled": True},
            {"tool_id": 0, "schema_id": 0, "enabled": False},
            {"tool_id": 0, "schema_id": 0, "enabled": False},
        ]
        with self.assertRaises(P252EnvelopeError) as ctx:
            make_scope(self.parent, slots=slots)
        self.assertEqual(ctx.exception.code, "SLOT_ORDER")

    def test_disabled_slot_not_zero_rejected(self) -> None:
        slots = [
            {"tool_id": 7, "schema_id": 9, "enabled": True},
            {"tool_id": 8, "schema_id": 0, "enabled": False},
            {"tool_id": 0, "schema_id": 0, "enabled": False},
            {"tool_id": 0, "schema_id": 0, "enabled": False},
        ]
        with self.assertRaises(P252EnvelopeError) as ctx:
            make_scope(self.parent, slots=slots)
        self.assertEqual(ctx.exception.code, "DISABLED_SLOT_NOT_ZERO")

    def test_enabled_after_disabled_rejected(self) -> None:
        slots = [
            {"tool_id": 0, "schema_id": 0, "enabled": False},
            {"tool_id": 7, "schema_id": 9, "enabled": True},
            {"tool_id": 0, "schema_id": 0, "enabled": False},
            {"tool_id": 0, "schema_id": 0, "enabled": False},
        ]
        with self.assertRaises(P252EnvelopeError) as ctx:
            make_scope(self.parent, slots=slots)
        self.assertEqual(ctx.exception.code, "SLOT_ORDER")

    def test_clearance_outside_policy_rejected(self) -> None:
        with self.assertRaises(P252CredentialError) as ctx:
            make_credential(self.issuer, attribute_fields=2)
        self.assertEqual(ctx.exception.code, "CLEARANCE_NOT_ALLOWED")

    def test_unknown_issuer_key_id(self) -> None:
        credential, pin = make_credential(self.issuer)
        other = CredentialIssuerPin(pin.issuer_id, "other-key", pin.public_key)
        with self.assertRaises(P252CredentialError) as ctx:
            verify_credential_signature(credential, [other])
        self.assertEqual(ctx.exception.code, "ISSUER_UNKNOWN")

    def test_disabled_issuer(self) -> None:
        credential, pin = make_credential(self.issuer)
        disabled = CredentialIssuerPin(pin.issuer_id, pin.issuer_key_id, pin.public_key, False)
        with self.assertRaises(P252CredentialError) as ctx:
            verify_credential_signature(credential, [disabled])
        self.assertEqual(ctx.exception.code, "ISSUER_DISABLED")

    def test_admission_source_does_not_recompute_nullifier(self) -> None:
        source = (
            Path(__file__).resolve().parents[1] / "src" / "online_budget" / "p252_admission.py"
        ).read_text(encoding="utf-8")
        self.assertNotIn(".nullifier(", source)
        self.assertNotIn("c.nullifier", source)


if __name__ == "__main__":
    unittest.main()
