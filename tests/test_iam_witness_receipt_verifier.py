"""Tests for B3 WitnessReceipt v2 Ed25519 signature verifier.

The authoritative R5.1.7 fixture is re-declared here as historical literals,
not produced from the implementation under test. The test private key
(0x9f repeated 32 times) appears ONLY in this test file, never in production
code. No Trust Root lookup, CCJ, or semantic decision is covered here.
"""

from __future__ import annotations

import copy
import hashlib
import unittest
from dataclasses import FrozenInstanceError, replace

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import online_budget.iam_witness_receipt_verifier as verifier_mod
from online_budget.iam_witness_receipt import (
    DIGEST_LEN,
    SIGNATURE_LEN,
    WitnessReceiptFieldError,
    WitnessReceiptV2,
    build_unsigned_bytes,
)
from online_budget.iam_witness_receipt_verifier import (
    DOMAIN_WITNESS_RECEIPT_V2,
    PUBLIC_KEY_LEN,
    WitnessReceiptPublicKeyError,
    WitnessReceiptSignatureError,
    WitnessReceiptVerificationError,
    WitnessReceiptVerificationResult,
    verify_receipt_v2,
)

# --- authoritative fixture (R5.1.7) -------------------------------------------

CANONICAL_UNSIGNED_HEX = (
    "010000000102"
    "02000000097769746e6573732d41"
    "030000000d6578742d7769746e6573732d41"
    "040000000a776b2d323032362d3031"
    "050000000f61637469766174696f6e2d30303031"
    "06000000080000000000000007"
    "0700000008000000000000002a"
    "080000000800000000000003e9"
    "0900000020000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
    "0a00000020202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"
    "0b0000000101"
)
CANONICAL_UNSIGNED = bytes.fromhex(CANONICAL_UNSIGNED_HEX)
CANONICAL_SIGNATURE = bytes.fromhex(
    "c5afd754c5703ac2bd4260b402b2941518b28180ac6b3b453c39993672f50c4ca"
    "2dcf6c3d3cdd03d0eb37aa4a545075327a27de431a899d0fcb5ecde89c70f05"
)
CANONICAL_PUBLIC_KEY_HEX = (
    "ebc198b8b8bfae7723278c3b31629f29de72829797ccc8c2ccce6d9436a4cff2"
)
CANONICAL_PUBLIC_KEY = bytes.fromhex(CANONICAL_PUBLIC_KEY_HEX)

# Test-only key material: 0x9f repeated 32 bytes. Never used in production.
TEST_PRIVATE_KEY_SEED = b"\x9f" * 32
TEST_PRIVATE_KEY = Ed25519PrivateKey.from_private_bytes(TEST_PRIVATE_KEY_SEED)
DOMAIN_V1 = b"IAM2-WITNESS-RECEIPT-v1\x00"


def _canonical_receipt():
    """Explicit field-only construction of the R5.1.7 authoritative vector."""
    return WitnessReceiptV2(
        witness_receipt_version=2,
        witness_id="witness-A",
        external_witness_id="ext-witness-A",
        witness_key_id="wk-2026-01",
        activation_id="activation-0001",
        activation_sequence=7,
        config_version=42,
        witness_counter=1001,
        commit_record_digest=bytes(range(DIGEST_LEN)),
        joint_decision_digest=bytes(range(DIGEST_LEN, 2 * DIGEST_LEN)),
        witness_decision=1,
        witness_signature=CANONICAL_SIGNATURE,
    )


def _other_public_key() -> bytes:
    """A distinct, valid 32-byte Ed25519 public key for negative tests."""
    other = Ed25519PrivateKey.from_private_bytes(b"\x11" * 32)
    return other.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )


class TestVerifierFrozenInputs(unittest.TestCase):
    def test_domain_is_exactly_frozen_v2(self):
        self.assertEqual(DOMAIN_WITNESS_RECEIPT_V2, b"IAM2-WITNESS-RECEIPT-v2\x00")
        self.assertEqual(len(DOMAIN_WITNESS_RECEIPT_V2), 24)

    def test_public_key_length_constant(self):
        self.assertEqual(PUBLIC_KEY_LEN, 32)

    def test_authoritative_vector_preconditions(self):
        self.assertEqual(len(CANONICAL_UNSIGNED), 192)
        self.assertEqual(
            hashlib.sha256(CANONICAL_UNSIGNED).hexdigest(),
            "b0807d6729c3102800dda9ae60fa7bf6a6444de3b81c477fa6b5b441a037d028",
        )
        self.assertEqual(len(CANONICAL_SIGNATURE), SIGNATURE_LEN)
        self.assertEqual(
            TEST_PRIVATE_KEY.public_key().public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw
            ),
            CANONICAL_PUBLIC_KEY,
        )


class TestVerifyReceiptV2Positive(unittest.TestCase):
    def test_authoritative_fixture_verifies(self):
        result = verify_receipt_v2(_canonical_receipt(), CANONICAL_PUBLIC_KEY)
        self.assertIsInstance(result, WitnessReceiptVerificationResult)
        self.assertEqual(result.receipt, _canonical_receipt())
        self.assertEqual(result.witness_public_key, CANONICAL_PUBLIC_KEY)

    def test_result_is_immutable(self):
        result = verify_receipt_v2(_canonical_receipt(), CANONICAL_PUBLIC_KEY)
        with self.assertRaises(FrozenInstanceError):
            result.receipt = _canonical_receipt()
        with self.assertRaises(FrozenInstanceError):
            result.witness_public_key = b"\x00" * 32

    def test_signature_recomputed_from_test_key_verifies(self):
        receipt = _canonical_receipt()
        sig = TEST_PRIVATE_KEY.sign(DOMAIN_WITNESS_RECEIPT_V2 + build_unsigned_bytes(receipt))
        self.assertEqual(sig, CANONICAL_SIGNATURE)
        rebuilt = replace(receipt, witness_signature=sig)
        result = verify_receipt_v2(rebuilt, CANONICAL_PUBLIC_KEY)
        self.assertEqual(result.receipt.witness_signature, CANONICAL_SIGNATURE)


class TestVerifyReceiptV2Negative(unittest.TestCase):
    def test_wrong_public_key_rejected(self):
        with self.assertRaises(WitnessReceiptSignatureError):
            verify_receipt_v2(_canonical_receipt(), _other_public_key())

    def test_signature_bit_flip_rejected(self):
        signature = bytearray(CANONICAL_SIGNATURE)
        signature[0] ^= 0x01
        tampered = replace(_canonical_receipt(), witness_signature=bytes(signature))
        with self.assertRaises(WitnessReceiptSignatureError):
            verify_receipt_v2(tampered, CANONICAL_PUBLIC_KEY)

    def test_signature_last_bit_flip_rejected(self):
        signature = bytearray(CANONICAL_SIGNATURE)
        signature[-1] ^= 0x80
        tampered = replace(_canonical_receipt(), witness_signature=bytes(signature))
        with self.assertRaises(WitnessReceiptSignatureError):
            verify_receipt_v2(tampered, CANONICAL_PUBLIC_KEY)

    def test_unsigned_field_modification_rejected(self):
        tampered = replace(_canonical_receipt(), witness_counter=1002)
        with self.assertRaises(WitnessReceiptSignatureError):
            verify_receipt_v2(tampered, CANONICAL_PUBLIC_KEY)

    def test_digest_field_modification_rejected(self):
        digest = bytearray(range(DIGEST_LEN))
        digest[0] ^= 0xFF
        tampered = replace(_canonical_receipt(), commit_record_digest=bytes(digest))
        with self.assertRaises(WitnessReceiptSignatureError):
            verify_receipt_v2(tampered, CANONICAL_PUBLIC_KEY)

    def test_v1_domain_signature_rejected(self):
        receipt = _canonical_receipt()
        v1_signature = TEST_PRIVATE_KEY.sign(DOMAIN_V1 + build_unsigned_bytes(receipt))
        self.assertNotEqual(v1_signature, CANONICAL_SIGNATURE)
        tampered = replace(receipt, witness_signature=v1_signature)
        with self.assertRaises(WitnessReceiptSignatureError):
            verify_receipt_v2(tampered, CANONICAL_PUBLIC_KEY)

    def test_signature_error_is_verification_error(self):
        self.assertTrue(issubclass(WitnessReceiptSignatureError, WitnessReceiptVerificationError))
        with self.assertRaises(WitnessReceiptVerificationError):
            verify_receipt_v2(_canonical_receipt(), _other_public_key())


class TestPublicKeyBoundary(unittest.TestCase):
    def test_wrong_length_public_key_rejected(self):
        for length in (0, 31, 33, 64):
            with self.subTest(length=length):
                with self.assertRaises(WitnessReceiptPublicKeyError):
                    verify_receipt_v2(_canonical_receipt(), b"\x9f" * length)

    def test_bytearray_public_key_rejected(self):
        with self.assertRaises(WitnessReceiptPublicKeyError):
            verify_receipt_v2(_canonical_receipt(), bytearray(CANONICAL_PUBLIC_KEY))

    def test_memoryview_public_key_rejected(self):
        with self.assertRaises(WitnessReceiptPublicKeyError):
            verify_receipt_v2(_canonical_receipt(), memoryview(CANONICAL_PUBLIC_KEY))

    def test_other_non_bytes_public_key_rejected(self):
        for value in (None, 123, "x" * 32, [0x9F] * 32):
            with self.subTest(value=type(value).__name__):
                with self.assertRaises(WitnessReceiptPublicKeyError):
                    verify_receipt_v2(_canonical_receipt(), value)  # type: ignore[arg-type]

    def test_public_key_error_is_verification_error(self):
        self.assertTrue(issubclass(WitnessReceiptPublicKeyError, WitnessReceiptVerificationError))
        with self.assertRaises(WitnessReceiptVerificationError):
            verify_receipt_v2(_canonical_receipt(), b"\x00" * 31)


class TestReceiptInputBoundary(unittest.TestCase):
    def test_non_receipt_input_rejected(self):
        for value in (None, b"", {}, "receipt"):
            with self.subTest(value=type(value).__name__):
                with self.assertRaises(WitnessReceiptFieldError):
                    verify_receipt_v2(value, CANONICAL_PUBLIC_KEY)  # type: ignore[arg-type]

    def test_tampered_receipt_field_rejected_by_revalidation(self):
        receipt = _canonical_receipt()
        object.__setattr__(receipt, "witness_counter", -1)
        with self.assertRaises(WitnessReceiptFieldError):
            verify_receipt_v2(receipt, CANONICAL_PUBLIC_KEY)

    def test_bad_public_key_checked_before_receipt(self):
        # Public key boundary is checked first; malformed key must not reach
        # receipt revalidation or any cryptographic operation.
        with self.assertRaises(WitnessReceiptPublicKeyError):
            verify_receipt_v2(None, bytearray(CANONICAL_PUBLIC_KEY))  # type: ignore[arg-type]


class TestNoMutationAndSigningInput(unittest.TestCase):
    def test_verification_does_not_mutate_receipt(self):
        receipt = _canonical_receipt()
        snapshot = copy.deepcopy(receipt)
        verify_receipt_v2(receipt, CANONICAL_PUBLIC_KEY)
        self.assertEqual(receipt, snapshot)

    def test_signature_not_in_signing_input(self):
        receipt = _canonical_receipt()
        unsigned = build_unsigned_bytes(receipt)
        signing_input = DOMAIN_WITNESS_RECEIPT_V2 + unsigned

        captured = {}

        class SpyPublicKey:
            def __init__(self, key):
                captured["key"] = key

            @classmethod
            def from_public_bytes(cls, key):
                return cls(key)

            def verify(self, signature, message):
                captured["signature"] = signature
                captured["message"] = message
                # Delegate to a real key built outside the patched symbol.
                real = Ed25519PrivateKey.from_private_bytes(
                    TEST_PRIVATE_KEY_SEED
                ).public_key()
                real.verify(signature, message)

        original = verifier_mod.Ed25519PublicKey
        verifier_mod.Ed25519PublicKey = SpyPublicKey  # type: ignore[assignment]
        try:
            result = verify_receipt_v2(receipt, CANONICAL_PUBLIC_KEY)
        finally:
            verifier_mod.Ed25519PublicKey = original  # type: ignore[assignment]

        self.assertIsInstance(result, WitnessReceiptVerificationResult)
        self.assertEqual(captured["key"], CANONICAL_PUBLIC_KEY)
        self.assertEqual(captured["signature"], CANONICAL_SIGNATURE)
        self.assertEqual(captured["message"], signing_input)
        self.assertEqual(captured["message"], DOMAIN_WITNESS_RECEIPT_V2 + unsigned)
        self.assertNotIn(CANONICAL_SIGNATURE, captured["message"])
        self.assertNotIn(CANONICAL_SIGNATURE, unsigned)


if __name__ == "__main__":
    unittest.main()
