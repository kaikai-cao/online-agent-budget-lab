"""Tests for B1 WitnessReceipt v2 data model and field validation.

Vectors are built by an independent helper that supplies valid field values
directly; no validation logic is mocked. Every negative case asserts a
fail-closed exception from the field validation layer. This stage does NOT
cover TLV encoding/decoding, Ed25519 verification, or CCJ integration.
"""

from __future__ import annotations

import unittest
from dataclasses import FrozenInstanceError, replace

from online_budget.iam_witness_receipt import (
    DIGEST_LEN,
    SCHEMA_VERSION,
    SIGNATURE_LEN,
    UINT64_MAX,
    UINT8_MAX,
    WitnessReceiptBytesError,
    WitnessReceiptFieldError,
    WitnessReceiptIntegerError,
    WitnessReceiptStringError,
    WitnessReceiptV2,
    WitnessReceiptVersionError,
)

# Independent vector builder: fixed, valid field values. -------------------------


def _vector(**overrides):
    """Return a valid v2 receipt kwargs dict, with optional field overrides."""
    fields = {
        "witness_receipt_version": SCHEMA_VERSION,
        "witness_id": "witness-1",
        "external_witness_id": "ext-witness-1",
        "witness_key_id": "witness-key-1",
        "activation_id": "activation-1",
        "activation_sequence": 7,
        "config_version": 3,
        "witness_counter": 1,
        "commit_record_digest": bytes(range(DIGEST_LEN)),
        "joint_decision_digest": bytes(range(DIGEST_LEN, 2 * DIGEST_LEN)),
        "witness_decision": 1,
        "witness_signature": bytes(range(SIGNATURE_LEN)),
    }
    fields.update(overrides)
    return fields


def _make(**overrides):
    return WitnessReceiptV2(**_vector(**overrides))


STRING_FIELDS = (
    "witness_id",
    "external_witness_id",
    "witness_key_id",
    "activation_id",
)
UINT64_FIELDS = ("activation_sequence", "config_version", "witness_counter")


class TestWitnessReceiptV2Valid(unittest.TestCase):
    def test_normal_creation(self):
        r = _make()
        self.assertEqual(r.witness_receipt_version, 2)
        self.assertEqual(r.witness_id, "witness-1")
        self.assertEqual(r.witness_counter, 1)
        self.assertEqual(len(r.commit_record_digest), 32)
        self.assertEqual(len(r.witness_signature), 64)
        self.assertEqual(r.witness_decision, 1)

    def test_string_boundary_128_bytes_utf8(self):
        # 128 ASCII bytes accepted.
        _make(witness_id="a" * 128)
        # Multibyte: 64 CJK chars = 192 bytes would be too long; 42 chars = 126 bytes ok.
        _make(witness_id="中" * 42)  # 126 bytes

    def test_uint64_boundaries(self):
        _make(activation_sequence=0)
        _make(config_version=UINT64_MAX)
        _make(witness_counter=UINT64_MAX)

    def test_uint8_boundaries(self):
        _make(witness_decision=0)
        _make(witness_decision=UINT8_MAX)

    def test_frozen_dataclass_immutable(self):
        r = _make()
        with self.assertRaises(FrozenInstanceError):
            r.witness_counter = 5  # type: ignore[misc]

    def test_dataclass_replace_revalidates(self):
        r = _make()
        with self.assertRaises(WitnessReceiptIntegerError):
            replace(r, witness_counter=True)


class TestWitnessReceiptV2Version(unittest.TestCase):
    def test_wrong_version_rejected(self):
        for bad in (0, 1, 3, -1):
            with self.subTest(version=bad), self.assertRaises(WitnessReceiptVersionError):
                _make(witness_receipt_version=bad)

    def test_bool_version_rejected(self):
        with self.assertRaises(WitnessReceiptVersionError):
            _make(witness_receipt_version=True)


class TestWitnessReceiptV2Strings(unittest.TestCase):
    def test_empty_strings_rejected(self):
        for name in STRING_FIELDS:
            with self.subTest(field=name), self.assertRaises(WitnessReceiptStringError):
                _make(**{name: ""})

    def test_strings_over_128_utf8_bytes_rejected(self):
        for name in STRING_FIELDS:
            with self.subTest(field=name), self.assertRaises(WitnessReceiptStringError):
                _make(**{name: "a" * 129})

    def test_multibyte_over_128_bytes_rejected(self):
        # 43 CJK chars = 129 UTF-8 bytes (though only 43 Python chars).
        with self.assertRaises(WitnessReceiptStringError):
            _make(witness_id="中" * 43)

    def test_nul_rejected(self):
        for name in STRING_FIELDS:
            with self.subTest(field=name), self.assertRaises(WitnessReceiptStringError):
                _make(**{name: "abc\x00def"})

    def test_lone_surrogate_rejected_as_invalid_utf8(self):
        # A lone surrogate is a valid Python str but cannot encode to UTF-8.
        with self.assertRaises(WitnessReceiptStringError):
            _make(witness_id="\ud800")

    def test_non_str_type_rejected(self):
        for bad in (b"bytes", 123, None):
            with self.subTest(value=bad), self.assertRaises(WitnessReceiptStringError):
                _make(witness_id=bad)


class TestWitnessReceiptV2Integers(unittest.TestCase):
    def test_uint64_negative_rejected(self):
        for name in UINT64_FIELDS:
            with self.subTest(field=name), self.assertRaises(WitnessReceiptIntegerError):
                _make(**{name: -1})

    def test_uint64_over_max_rejected(self):
        for name in UINT64_FIELDS:
            with self.subTest(field=name), self.assertRaises(WitnessReceiptIntegerError):
                _make(**{name: UINT64_MAX + 1})

    def test_bool_rejected_as_integer(self):
        # isinstance(True, int) is True in Python; exact type check must reject.
        for name in UINT64_FIELDS:
            for bad in (True, False):
                with self.subTest(field=name, value=bad), self.assertRaises(WitnessReceiptIntegerError):
                    _make(**{name: bad})

    def test_decision_bool_rejected(self):
        for bad in (True, False):
            with self.subTest(value=bad), self.assertRaises(WitnessReceiptIntegerError):
                _make(witness_decision=bad)

    def test_decision_out_of_uint8_range_rejected(self):
        for bad in (-1, 256, 1000):
            with self.subTest(value=bad), self.assertRaises(WitnessReceiptIntegerError):
                _make(witness_decision=bad)

    def test_non_int_type_rejected(self):
        with self.assertRaises(WitnessReceiptIntegerError):
            _make(witness_counter="1")


class TestWitnessReceiptV2RawBytes(unittest.TestCase):
    def test_digest_wrong_length_rejected(self):
        for name in ("commit_record_digest", "joint_decision_digest"):
            for bad in (b"", bytes(31), bytes(33)):
                with self.subTest(field=name, length=len(bad)), self.assertRaises(WitnessReceiptBytesError):
                    _make(**{name: bad})

    def test_signature_wrong_length_rejected(self):
        for bad in (b"", bytes(63), bytes(65)):
            with self.subTest(length=len(bad)), self.assertRaises(WitnessReceiptBytesError):
                _make(witness_signature=bad)

    def test_wrong_types_rejected(self):
        # bytearray/memoryview must not pass as bytes.
        for name in ("commit_record_digest", "witness_signature"):
            for bad in (bytearray(32), "a" * 32, None):
                with self.subTest(field=name, value=type(bad).__name__), self.assertRaises(WitnessReceiptBytesError):
                    _make(**{name: bad})


class TestWitnessReceiptV2ErrorTaxonomy(unittest.TestCase):
    def test_all_errors_share_base(self):
        for cls in (
            WitnessReceiptVersionError,
            WitnessReceiptStringError,
            WitnessReceiptIntegerError,
            WitnessReceiptBytesError,
        ):
            self.assertTrue(issubclass(cls, WitnessReceiptFieldError))
            self.assertTrue(issubclass(cls, ValueError))


if __name__ == "__main__":
    unittest.main()
