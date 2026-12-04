from __future__ import annotations

import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from online_budget.allocation_receipts import (
    ALLOCATION_RECEIPT_DOMAIN,
    AllocationReceipt,
    AllocationReceiptVerification as V,
    sign_allocation_receipt,
    verify_allocation_receipt,
)
from online_budget.receipts import sign_budget_receipt
from online_budget.canonical import b64encode, canonical_json_bytes, digest


KEY_ID = "coord-key-b143"
COORDINATOR_ID = "coordinator-b143"
PAYLOAD = {
    "receipt_version": 1,
    "coordinator_id": COORDINATOR_ID,
    "coordinator_key_id": KEY_ID,
    "operation_id": "op-b143",
    "request_digest": digest({"d": "e"}),
    "budget_receipt_digest": digest({"budget": "receipt"}),
    "config_snapshot_id": digest({"config": "snapshot"}),
    "resource_root_id": "root-1",
    "resource_owner_id": "owner-1",
    "scope_id": "scope-1",
    "amount": 3,
}


class AllocationReceiptCredentialTests(unittest.TestCase):
    """Standalone credential-layer tests: no Coordinator, HTTP or SQLite."""

    def setUp(self) -> None:
        self.key = Ed25519PrivateKey.generate()
        self.other = Ed25519PrivateKey.generate()
        self.keys = {KEY_ID: self.key.public_key()}
        self.receipt = sign_allocation_receipt(PAYLOAD, self.key)

    def verify(self, receipt, *, keys=None, expected=None):
        return verify_allocation_receipt(
            receipt, trusted_keys=self.keys if keys is None else keys, expected=expected
        )

    def test_sign_then_verify_is_valid_without_database(self):
        self.assertEqual(self.verify(self.receipt), V.VALID)
        self.assertEqual(self.verify(self.receipt.as_dict()), V.VALID)
        self.assertEqual(self.receipt.receipt_digest, self.receipt.receipt_digest)
        self.assertTrue(self.receipt.receipt_digest.startswith("sha256:"))

    def test_any_security_field_change_is_invalid(self):
        for name, value in (
            ("operation_id", "op-other"),
            ("request_digest", digest({"d": "other"})),
            ("budget_receipt_digest", digest({"budget": "other"})),
            ("config_snapshot_id", digest({"config": "other"})),
            ("resource_root_id", "root-other"),
            ("resource_owner_id", "owner-other"),
            ("scope_id", "scope-other"),
            ("amount", 4),
            ("coordinator_id", "coordinator-other"),
        ):
            with self.subTest(field=name):
                payload = dict(PAYLOAD)
                payload[name] = value
                receipt = AllocationReceipt(payload, self.receipt.signature_b64)
                self.assertEqual(self.verify(receipt), V.INVALID)

    def test_signature_and_domain_separation_are_enforced(self):
        bad_sig = AllocationReceipt(dict(PAYLOAD), b64encode(b"x" * 64))
        self.assertEqual(self.verify(bad_sig), V.INVALID)
        wrong_domain_sig = b64encode(
            self.key.sign(canonical_json_bytes({"domain": "other-v1", "payload": PAYLOAD}))
        )
        self.assertEqual(
            self.verify(AllocationReceipt(dict(PAYLOAD), wrong_domain_sig)), V.INVALID
        )
        budget_receipt = sign_budget_receipt(PAYLOAD, self.key)
        self.assertEqual(self.verify(budget_receipt.as_dict()), V.INVALID)

    def test_strict_structure_and_types_are_enforced(self):
        wrong_version = dict(PAYLOAD, receipt_version=2)
        self.assertEqual(
            self.verify(AllocationReceipt(wrong_version, self.receipt.signature_b64)), V.INVALID
        )
        unknown_field = dict(PAYLOAD, extra="x")
        self.assertEqual(
            self.verify(AllocationReceipt(unknown_field, self.receipt.signature_b64)), V.INVALID
        )
        missing = {k: v for k, v in PAYLOAD.items() if k != "amount"}
        self.assertEqual(
            self.verify(AllocationReceipt(missing, self.receipt.signature_b64)), V.INVALID
        )
        bool_amount = dict(PAYLOAD, amount=True)
        self.assertEqual(
            self.verify(AllocationReceipt(bool_amount, self.receipt.signature_b64)), V.INVALID
        )
        bad_digest = dict(PAYLOAD, request_digest="not-a-digest")
        self.assertEqual(
            self.verify(AllocationReceipt(bad_digest, self.receipt.signature_b64)), V.INVALID
        )
        with self.assertRaises(ValueError):
            sign_allocation_receipt(dict(PAYLOAD, amount=0), self.key)

    def test_key_and_input_classification(self):
        self.assertEqual(self.verify(self.receipt, keys={}), V.UNKNOWN)
        self.assertEqual(self.verify(self.receipt, keys={"other-key": self.key.public_key()}), V.UNKNOWN)
        self.assertEqual(self.verify(self.receipt, keys={KEY_ID: self.other.public_key()}), V.INVALID)
        self.assertEqual(self.verify(None), V.INCOMPLETE)
        self.assertEqual(
            self.verify(self.receipt, expected={"operation_id": "op-other"}), V.INVALID
        )
        self.assertEqual(
            self.verify(
                self.receipt,
                expected={"budget_receipt_digest": digest({"budget": "other"})},
            ),
            V.INVALID,
        )

    def test_expected_binding_fields_must_match(self):
        expected = {
            "coordinator_id": COORDINATOR_ID,
            "operation_id": PAYLOAD["operation_id"],
            "request_digest": PAYLOAD["request_digest"],
            "budget_receipt_digest": PAYLOAD["budget_receipt_digest"],
            "resource_root_id": PAYLOAD["resource_root_id"],
            "scope_id": PAYLOAD["scope_id"],
            "amount": PAYLOAD["amount"],
        }
        self.assertEqual(self.verify(self.receipt, expected=expected), V.VALID)
        for name in list(expected):
            with self.subTest(field=name):
                changed = dict(expected)
                changed[name] = "mismatch"
                self.assertEqual(self.verify(self.receipt, expected=changed), V.INVALID)

    def test_domain_constant_is_distinct_from_other_domains(self):
        self.assertNotIn("budget", ALLOCATION_RECEIPT_DOMAIN)
        self.assertTrue(ALLOCATION_RECEIPT_DOMAIN.startswith("agent-coordinator-"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
