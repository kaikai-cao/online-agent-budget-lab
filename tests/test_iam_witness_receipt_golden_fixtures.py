"""Golden Fixture integration tests for WitnessReceipt v2 (B4).

Fixtures are fixed binary assets committed under tests/fixtures/witness_receipt_v2.
Tests load them from disk using Path(__file__).resolve() and never regenerate
expected bytes at runtime, never import private constants from other test
modules, and never place the test private key in any test asset. The public key
is a public test parameter declared here in test code only.
"""

from __future__ import annotations

import hashlib
import json
import unittest
from pathlib import Path

from online_budget.iam_witness_receipt import (
    WitnessReceiptEncodingError,
    WitnessReceiptVersionError,
    decode_receipt_v2,
    encode_receipt_v2,
)
from online_budget.iam_witness_receipt_verifier import (
    WitnessReceiptSignatureError,
    WitnessReceiptVerificationResult,
    verify_receipt_v2,
)

FIXTURE_DIR = Path(__file__).resolve().parent / "fixtures" / "witness_receipt_v2"
MANIFEST_PATH = FIXTURE_DIR / "manifest.json"

# Public test parameter only; no private key material is stored anywhere.
AUTHORITATIVE_PUBLIC_KEY = bytes.fromhex(
    "ebc198b8b8bfae7723278c3b31629f29de72829797ccc8c2ccce6d9436a4cff2"
)
UNSIGNED_SHA256 = "b0807d6729c3102800dda9ae60fa7bf6a6444de3b81c477fa6b5b441a037d028"

EXPECTED_EXCEPTIONS = {
    "invalid_missing_tag": WitnessReceiptEncodingError,
    "invalid_truncated_length": WitnessReceiptEncodingError,
    "invalid_truncated_value": WitnessReceiptEncodingError,
    "invalid_trailing_bytes": WitnessReceiptEncodingError,
    "invalid_version_marker": WitnessReceiptVersionError,
    "invalid_signature_bitflip": WitnessReceiptSignatureError,
}


def _load_manifest() -> dict:
    with MANIFEST_PATH.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def _fixture_by_id(manifest: dict, fixture_id: str) -> dict:
    for entry in manifest["fixtures"]:
        if entry["id"] == fixture_id:
            return entry
    raise AssertionError(f"fixture id not found in manifest: {fixture_id}")


def _read_fixture(manifest: dict, fixture_id: str) -> bytes:
    entry = _fixture_by_id(manifest, fixture_id)
    path = FIXTURE_DIR / entry["file"]
    data = path.read_bytes()
    # Length and SHA-256 are verified against the manifest on every load.
    assert len(data) == entry["length"], (
        f"{entry['file']} length {len(data)} != manifest {entry['length']}"
    )
    assert hashlib.sha256(data).hexdigest() == entry["sha256"], (
        f"{entry['file']} sha256 mismatch"
    )
    return data


class TestManifestIntegrity(unittest.TestCase):
    def test_manifest_is_readable_json(self):
        manifest = _load_manifest()
        self.assertEqual(manifest["manifest_version"], 1)
        self.assertEqual(manifest["protocol_name"], "WitnessReceipt")
        self.assertEqual(manifest["receipt_version"], 2)

    def test_all_manifest_files_exist_with_length_and_sha(self):
        manifest = _load_manifest()
        self.assertTrue(manifest["fixtures"])
        for entry in manifest["fixtures"]:
            with self.subTest(fixture=entry["id"]):
                path = FIXTURE_DIR / entry["file"]
                self.assertTrue(path.is_file(), f"missing fixture file: {path}")
                data = path.read_bytes()
                self.assertEqual(len(data), entry["length"])
                self.assertEqual(hashlib.sha256(data).hexdigest(), entry["sha256"])

    def test_no_unregistered_bin_files(self):
        manifest = _load_manifest()
        registered = {entry["file"] for entry in manifest["fixtures"]}
        actual = {p.name for p in FIXTURE_DIR.glob("*.bin")}
        self.assertEqual(actual, registered, "unregistered or missing .bin files")

    def test_no_private_key_material_in_manifest(self):
        text = MANIFEST_PATH.read_text(encoding="utf-8")
        self.assertNotIn("9f9f9f9f", text)
        self.assertNotIn("private_key", text.lower())
        self.assertIn("authoritative_public_key_hex", text)


class TestValidV2Fixture(unittest.TestCase):
    def setUp(self):
        self.manifest = _load_manifest()
        self.data = _read_fixture(self.manifest, "valid_v2")

    def test_length_and_hashes(self):
        self.assertEqual(len(self.data), 256)
        self.assertEqual(
            hashlib.sha256(self.data).hexdigest(),
            "8e3183facf9b4936e961fa08475e2fecc2521c37819effab9437b21a1b75de11",
        )
        self.assertEqual(hashlib.sha256(self.data[:192]).hexdigest(), UNSIGNED_SHA256)

    def test_decode_encode_roundtrip(self):
        receipt = decode_receipt_v2(self.data)
        self.assertEqual(encode_receipt_v2(receipt), self.data)

    def test_verify_success(self):
        receipt = decode_receipt_v2(self.data)
        result = verify_receipt_v2(receipt, AUTHORITATIVE_PUBLIC_KEY)
        self.assertIsInstance(result, WitnessReceiptVerificationResult)
        self.assertEqual(result.receipt, receipt)

    def test_authoritative_fields(self):
        receipt = decode_receipt_v2(self.data)
        self.assertEqual(receipt.witness_receipt_version, 2)
        self.assertEqual(receipt.witness_id, "witness-A")
        self.assertEqual(receipt.external_witness_id, "ext-witness-A")
        self.assertEqual(receipt.witness_key_id, "wk-2026-01")
        self.assertEqual(receipt.activation_id, "activation-0001")
        self.assertEqual(receipt.activation_sequence, 7)
        self.assertEqual(receipt.config_version, 42)
        self.assertEqual(receipt.witness_counter, 1001)
        self.assertEqual(receipt.commit_record_digest, bytes(range(32)))
        self.assertEqual(receipt.joint_decision_digest, bytes(range(32, 64)))
        self.assertEqual(receipt.witness_decision, 1)
        self.assertEqual(len(receipt.witness_signature), 64)


class TestInvalidEncodingFixtures(unittest.TestCase):
    def setUp(self):
        self.manifest = _load_manifest()

    def _assert_rejected(self, fixture_id: str):
        data = _read_fixture(self.manifest, fixture_id)
        entry = _fixture_by_id(self.manifest, fixture_id)
        expected_exc = EXPECTED_EXCEPTIONS[fixture_id]
        self.assertIs(expected_exc, globals()[entry["expected_exception"]])
        with self.assertRaises(expected_exc) as context:
            decode_receipt_v2(data)

        self.assertIs(type(context.exception), expected_exc)

    def test_missing_tag(self):
        self._assert_rejected("invalid_missing_tag")

    def test_truncated_length(self):
        self._assert_rejected("invalid_truncated_length")

    def test_truncated_value(self):
        self._assert_rejected("invalid_truncated_value")

    def test_trailing_bytes(self):
        self._assert_rejected("invalid_trailing_bytes")

    def test_version_marker_rejected_not_downgraded(self):
        self._assert_rejected("invalid_version_marker")


class TestInvalidSignatureFixture(unittest.TestCase):
    def setUp(self):
        self.manifest = _load_manifest()
        self.data = _read_fixture(self.manifest, "invalid_signature_bitflip")

    def test_decode_succeeds_verify_fails(self):
        receipt = decode_receipt_v2(self.data)
        self.assertEqual(encode_receipt_v2(receipt), self.data)
        with self.assertRaises(WitnessReceiptSignatureError) as context:
            verify_receipt_v2(receipt, AUTHORITATIVE_PUBLIC_KEY)

        self.assertIs(type(context.exception), WitnessReceiptSignatureError)

    def test_failure_is_not_encoding_error(self):
        receipt = decode_receipt_v2(self.data)
        try:
            verify_receipt_v2(receipt, AUTHORITATIVE_PUBLIC_KEY)
        except WitnessReceiptSignatureError as exc:
            self.assertIs(type(exc), WitnessReceiptSignatureError)
        except WitnessReceiptEncodingError as exc:  # pragma: no cover - wrong layer
            self.fail(f"signature failure raised at encoding layer: {exc}")
        else:  # pragma: no cover - must not happen
            self.fail("tampered signature was accepted")


if __name__ == "__main__":
    unittest.main()
