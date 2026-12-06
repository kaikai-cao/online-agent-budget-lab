"""Tests for WitnessReceipt v2 data model, field validation, and B2/B2.1 TLV codec.

B1 vectors are built by an independent helper that supplies valid field values
directly; no validation logic is mocked. B2 adds an independently hardcoded
canonical byte vector plus strict encoder/decoder negative cases. B2.1 adds the
R5.1.7 authoritative fixture as an additional byte-exact vector and keeps the
original B2 vector. No Ed25519 verification, Trust Root parsing, CCJ
integration, or cryptographic operation is covered by the test suite.
"""

from __future__ import annotations

import hashlib
import unittest
from dataclasses import FrozenInstanceError, replace

from online_budget.iam_witness_receipt import (
    DIGEST_LEN,
    SCHEMA_VERSION,
    SIGNATURE_LEN,
    UINT64_MAX,
    UINT8_MAX,
    WitnessReceiptBytesError,
    WitnessReceiptEncodingError,
    WitnessReceiptFieldError,
    WitnessReceiptIntegerError,
    WitnessReceiptStringError,
    WitnessReceiptV2,
    WitnessReceiptVersionError,
    build_unsigned_bytes,
    decode_receipt_v2,
    encode_receipt_v2,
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



# --- B2: independently hardcoded canonical vector ------------------------------
# This vector is NOT generated by the encoder under test. It is a literal byte
# string recomputed from the frozen field table and checked by SHA-256 here.

FIXED_UNSIGNED_HEX = (
    "010000000102"
    "02000000097769746e6573732d31"
    "030000000d6578742d7769746e6573732d31"
    "040000000d7769746e6573732d6b65792d31"
    "050000000c61637469766174696f6e2d31"
    "06000000080000000000000007"
    "07000000080000000000000003"
    "08000000080000000000000001"
    "0900000020000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
    "0a00000020202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"
    "0b0000000101"
)
FIXED_UNSIGNED = bytes.fromhex(FIXED_UNSIGNED_HEX)
FIXED_SIGNATURE = bytes(range(SIGNATURE_LEN))
FIXED_RECEIPT = FIXED_UNSIGNED + FIXED_SIGNATURE
FIXED_UNSIGNED_SHA256 = (
    "1d972f13f7e3255f78b782061fe42f287d52d7a085be005425c33017dc7690c7"
)


def _fixed_receipt():
    """Explicit field-only construction of the fixed canonical vector."""
    return WitnessReceiptV2(
        witness_receipt_version=2,
        witness_id="witness-1",
        external_witness_id="ext-witness-1",
        witness_key_id="witness-key-1",
        activation_id="activation-1",
        activation_sequence=7,
        config_version=3,
        witness_counter=1,
        commit_record_digest=bytes(range(DIGEST_LEN)),
        joint_decision_digest=bytes(range(DIGEST_LEN, 2 * DIGEST_LEN)),
        witness_decision=1,
        witness_signature=FIXED_SIGNATURE,
    )


def _tlv(tag, value):
    return bytes([tag]) + len(value).to_bytes(4, "big") + value


def _split_tlvs(unsigned):
    parts = []
    pos = 0
    while pos < len(unsigned):
        tag = unsigned[pos]
        length = int.from_bytes(unsigned[pos + 1 : pos + 5], "big")
        value = unsigned[pos + 5 : pos + 5 + length]
        parts.append((tag, length, value))
        pos += 5 + length
    return parts


def _join_tlvs(parts):
    return b"".join(_tlv(tag, value) for tag, _length, value in parts)


def _replace_tlv_value(unsigned, tag, value):
    parts = [
        (t, len(value), value) if t == tag else (t, length, old_value)
        for t, length, old_value in _split_tlvs(unsigned)
    ]
    return _join_tlvs(parts)


class TestWitnessReceiptV2FixedVector(unittest.TestCase):
    def test_independent_unsigned_bytes(self):
        self.assertEqual(len(FIXED_UNSIGNED), 192)
        self.assertEqual(build_unsigned_bytes(_fixed_receipt()), FIXED_UNSIGNED)

    def test_independent_full_receipt(self):
        self.assertEqual(len(FIXED_RECEIPT), 256)
        self.assertEqual(encode_receipt_v2(_fixed_receipt()), FIXED_RECEIPT)

    def test_independent_unsigned_sha256(self):
        self.assertEqual(hashlib.sha256(FIXED_UNSIGNED).hexdigest(), FIXED_UNSIGNED_SHA256)

    def test_fixed_vector_roundtrip(self):
        self.assertEqual(decode_receipt_v2(FIXED_RECEIPT), _fixed_receipt())


# --- B2.1: R5.1.7 authoritative canonical fixture -----------------------------
# These literals are historical protocol fixtures, not encoder output. B2.1
# aligns the implementation test suite with the frozen R5.1.7 vector while
# retaining the original B2 vector above.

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
CANONICAL_RECEIPT = CANONICAL_UNSIGNED + CANONICAL_SIGNATURE
CANONICAL_UNSIGNED_SHA256 = (
    "b0807d6729c3102800dda9ae60fa7bf6a6444de3b81c477fa6b5b441a037d028"
)
CANONICAL_RECEIPT_SHA256 = (
    "8e3183facf9b4936e961fa08475e2fecc2521c37819effab9437b21a1b75de11"
)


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


class TestWitnessReceiptV2AuthoritativeFixture(unittest.TestCase):
    def test_canonical_unsigned_bytes_literal(self):
        self.assertEqual(len(CANONICAL_UNSIGNED), 192)
        self.assertEqual(build_unsigned_bytes(_canonical_receipt()), CANONICAL_UNSIGNED)

    def test_canonical_unsigned_sha256(self):
        self.assertEqual(
            hashlib.sha256(CANONICAL_UNSIGNED).hexdigest(),
            CANONICAL_UNSIGNED_SHA256,
        )

    def test_canonical_signature_suffix_exact(self):
        receipt = _canonical_receipt()
        self.assertEqual(len(receipt.witness_signature), SIGNATURE_LEN)
        self.assertEqual(receipt.witness_signature, CANONICAL_SIGNATURE)

    def test_canonical_full_receipt_literal(self):
        self.assertEqual(len(CANONICAL_RECEIPT), 256)
        self.assertEqual(encode_receipt_v2(_canonical_receipt()), CANONICAL_RECEIPT)
        self.assertEqual(CANONICAL_RECEIPT[-SIGNATURE_LEN:], CANONICAL_SIGNATURE)

    def test_canonical_full_receipt_sha256(self):
        self.assertEqual(
            hashlib.sha256(CANONICAL_RECEIPT).hexdigest(),
            CANONICAL_RECEIPT_SHA256,
        )

    def test_canonical_decode_fields_exact(self):
        decoded = decode_receipt_v2(CANONICAL_RECEIPT)
        self.assertEqual(decoded, _canonical_receipt())
        self.assertEqual(decoded.witness_id, "witness-A")
        self.assertEqual(decoded.external_witness_id, "ext-witness-A")
        self.assertEqual(decoded.witness_key_id, "wk-2026-01")
        self.assertEqual(decoded.activation_id, "activation-0001")
        self.assertEqual(decoded.activation_sequence, 7)
        self.assertEqual(decoded.config_version, 42)
        self.assertEqual(decoded.witness_counter, 1001)
        self.assertEqual(decoded.commit_record_digest, bytes(range(DIGEST_LEN)))
        self.assertEqual(
            decoded.joint_decision_digest, bytes(range(DIGEST_LEN, 2 * DIGEST_LEN))
        )
        self.assertEqual(decoded.witness_decision, 1)
        self.assertEqual(decoded.witness_signature, CANONICAL_SIGNATURE)

    def test_canonical_decode_reencode_bytes_identical(self):
        decoded = decode_receipt_v2(CANONICAL_RECEIPT)
        self.assertEqual(encode_receipt_v2(decoded), CANONICAL_RECEIPT)


class TestWitnessReceiptV2TLVPositive(unittest.TestCase):
    def test_standard_encode(self):
        receipt = _make()
        self.assertEqual(
            encode_receipt_v2(receipt),
            build_unsigned_bytes(receipt) + receipt.witness_signature,
        )

    def test_standard_decode(self):
        self.assertEqual(decode_receipt_v2(encode_receipt_v2(_make())), _make())

    def test_encode_decode_fields_identical(self):
        receipt = _make()
        decoded = decode_receipt_v2(encode_receipt_v2(receipt))
        self.assertEqual(decoded, receipt)

    def test_decode_reencode_bytes_identical(self):
        receipt = decode_receipt_v2(FIXED_RECEIPT)
        self.assertEqual(encode_receipt_v2(receipt), FIXED_RECEIPT)

    def test_string_min_length_all_fields(self):
        overrides = {name: "x" for name in STRING_FIELDS}
        receipt = _make(**overrides)
        decoded = decode_receipt_v2(encode_receipt_v2(receipt))
        for name in STRING_FIELDS:
            self.assertEqual(getattr(decoded, name), "x")

    def test_string_max_length_all_fields(self):
        overrides = {name: "a" * 128 for name in STRING_FIELDS}
        receipt = _make(**overrides)
        decoded = decode_receipt_v2(encode_receipt_v2(receipt))
        for name in STRING_FIELDS:
            self.assertEqual(getattr(decoded, name), "a" * 128)

    def test_multibyte_utf8_strings(self):
        overrides = {name: "中" * 42 for name in STRING_FIELDS}  # 126 UTF-8 bytes
        receipt = _make(**overrides)
        decoded = decode_receipt_v2(encode_receipt_v2(receipt))
        for name in STRING_FIELDS:
            self.assertEqual(getattr(decoded, name), "中" * 42)

    def test_uint64_zero(self):
        receipt = _make(activation_sequence=0, config_version=0, witness_counter=0)
        decoded = decode_receipt_v2(encode_receipt_v2(receipt))
        for name in UINT64_FIELDS:
            self.assertEqual(getattr(decoded, name), 0)

    def test_uint64_max(self):
        receipt = _make(
            activation_sequence=UINT64_MAX,
            config_version=UINT64_MAX,
            witness_counter=UINT64_MAX,
        )
        decoded = decode_receipt_v2(encode_receipt_v2(receipt))
        for name in UINT64_FIELDS:
            self.assertEqual(getattr(decoded, name), UINT64_MAX)

    def test_digest_exact_bytes_preserved(self):
        first = b"\xa5" * DIGEST_LEN
        second = b"\x5a" * DIGEST_LEN
        receipt = _make(commit_record_digest=first, joint_decision_digest=second)
        decoded = decode_receipt_v2(encode_receipt_v2(receipt))
        self.assertEqual(decoded.commit_record_digest, first)
        self.assertEqual(decoded.joint_decision_digest, second)

    def test_signature_exact_bytes_preserved(self):
        signature = bytes(range(64, 128))
        receipt = _make(witness_signature=signature)
        decoded = decode_receipt_v2(encode_receipt_v2(receipt))
        self.assertEqual(decoded.witness_signature, signature)

    def test_unsigned_bytes_exclude_signature(self):
        receipt = _make()
        unsigned = build_unsigned_bytes(receipt)
        full = encode_receipt_v2(receipt)
        self.assertEqual(len(unsigned), len(full) - SIGNATURE_LEN)
        self.assertEqual(full, unsigned + receipt.witness_signature)

    def test_uint64_uses_big_endian(self):
        parts = _split_tlvs(build_unsigned_bytes(_make()))
        tag6 = next(part for part in parts if part[0] == 6)
        self.assertEqual(tag6[2], (7).to_bytes(8, "big"))
        self.assertNotEqual(tag6[2], (7).to_bytes(8, "little"))

    def test_tag_order_is_strict_1_to_11(self):
        parts = _split_tlvs(build_unsigned_bytes(_make()))
        self.assertEqual([tag for tag, _length, _value in parts], list(range(1, 12)))

    def test_decision_uint8_not_enum_constrained(self):
        receipt = _make(witness_decision=7)
        decoded = decode_receipt_v2(encode_receipt_v2(receipt))
        self.assertEqual(decoded.witness_decision, 7)


class TestWitnessReceiptV2TLVNegative(unittest.TestCase):
    def setUp(self):
        self.receipt = _make()
        self.unsigned = build_unsigned_bytes(self.receipt)
        self.signature = self.receipt.witness_signature

    def assert_encoding_error(self, data):
        with self.assertRaises(WitnessReceiptEncodingError):
            decode_receipt_v2(data)

    def assert_field_error(self, data):
        with self.assertRaises(WitnessReceiptFieldError):
            decode_receipt_v2(data)

    def test_B2_DEC_001_empty_input(self):
        self.assert_encoding_error(b"")

    def test_B2_DEC_002_missing_tag_1(self):
        parts = _split_tlvs(self.unsigned)[1:]
        self.assert_encoding_error(_join_tlvs(parts) + self.signature)

    def test_B2_DEC_003_missing_any_unsigned_field(self):
        original = _split_tlvs(self.unsigned)
        for tag in range(1, 12):
            with self.subTest(tag=tag):
                parts = [part for part in original if part[0] != tag]
                self.assert_encoding_error(_join_tlvs(parts) + self.signature)

    def test_B2_DEC_004_duplicate_tag(self):
        parts = _split_tlvs(self.unsigned)
        parts.insert(4, parts[4])
        self.assert_encoding_error(_join_tlvs(parts) + self.signature)

    def test_B2_DEC_005_out_of_order_tags(self):
        parts = _split_tlvs(self.unsigned)
        parts[2], parts[3] = parts[3], parts[2]
        self.assert_encoding_error(_join_tlvs(parts) + self.signature)

    def test_B2_DEC_006_unknown_tag(self):
        parts = _split_tlvs(self.unsigned)
        tag, length, value = parts[0]
        parts[0] = (99, length, value)
        self.assert_encoding_error(_join_tlvs(parts) + self.signature)

    def test_B2_DEC_007_truncated_length_prefix(self):
        self.assert_encoding_error(self.unsigned[:3])

    def test_B2_DEC_008_truncated_value(self):
        self.assert_encoding_error(self.unsigned[:-1])

    def test_B2_DEC_009_zero_length_string(self):
        unsigned = _replace_tlv_value(self.unsigned, 2, b"")
        self.assert_encoding_error(unsigned + self.signature)

    def test_B2_DEC_010_string_over_128_bytes(self):
        unsigned = _replace_tlv_value(self.unsigned, 2, b"a" * 129)
        self.assert_encoding_error(unsigned + self.signature)

    def test_B2_DEC_011_invalid_utf8(self):
        unsigned = _replace_tlv_value(self.unsigned, 2, b"\xff")
        self.assert_field_error(unsigned + self.signature)

    def test_B2_DEC_012_string_contains_nul(self):
        unsigned = _replace_tlv_value(self.unsigned, 2, b"a\x00b")
        self.assert_field_error(unsigned + self.signature)

    def test_B2_DEC_013_uint64_wrong_length(self):
        unsigned = _replace_tlv_value(self.unsigned, 6, bytes(7))
        self.assert_encoding_error(unsigned + self.signature)

    def test_B2_DEC_014_digest_wrong_length(self):
        unsigned = _replace_tlv_value(self.unsigned, 9, bytes(31))
        self.assert_encoding_error(unsigned + self.signature)

    def test_B2_DEC_015_uint8_wrong_length(self):
        unsigned = _replace_tlv_value(self.unsigned, 11, b"\x01\x02")
        self.assert_encoding_error(unsigned + self.signature)

    def test_B2_DEC_016_schema_version_not_two(self):
        unsigned = _replace_tlv_value(self.unsigned, 1, b"\x01")
        with self.assertRaises(WitnessReceiptVersionError):
            decode_receipt_v2(unsigned + self.signature)

    def test_B2_DEC_017_signature_short(self):
        self.assert_encoding_error(self.unsigned + self.signature[:63])

    def test_B2_DEC_018_extra_trailing_bytes(self):
        self.assert_encoding_error(self.unsigned + self.signature + b"\x00")

    def test_B2_DEC_019_extra_tlv_before_signature(self):
        self.assert_encoding_error(self.unsigned + _tlv(12, b"x") + self.signature)

    def test_B2_DEC_020_input_not_exact_bytes(self):
        full = self.unsigned + self.signature
        for bad in (bytearray(full), memoryview(full), full.hex()):
            with self.subTest(value_type=type(bad).__name__):
                self.assert_encoding_error(bad)

    def test_huge_declared_length_rejected_before_slicing(self):
        data = bytes([2]) + (0xFFFFFFFF).to_bytes(4, "big") + b"x"
        self.assert_encoding_error(data)

    def test_encoding_error_shares_field_error_base(self):
        self.assertTrue(issubclass(WitnessReceiptEncodingError, WitnessReceiptFieldError))


if __name__ == "__main__":
    unittest.main()
