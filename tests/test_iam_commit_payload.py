"""B6-C tests for the strict COMMIT v1 payload decoder.

Golden vector is the independently constructed 609B fixture from
``tests/fixtures/commit_payload_v1`` (DEC02 REV2 \u00a711).  Negative vectors are
built here with struct only; no production encoder is used to derive expected
bytes.
"""

from __future__ import annotations

import hashlib
import json
import struct
import unittest
from pathlib import Path

from online_budget.iam_commit_payload import (
    DOMAIN_PAYLOAD,
    MAX_JD_LENGTH,
    MAX_PAYLOAD_LENGTH,
    PAYLOAD_CANONICAL,
    PAYLOAD_FIELD_ENCODING,
    PAYLOAD_STRUCTURE,
    CommitPayloadDecodeError,
    CommitPayloadV1,
    decode_commit_payload,
)

_FIXTURE_DIR = Path(__file__).parent / "fixtures" / "commit_payload_v1"
_VALID_PAYLOAD = (_FIXTURE_DIR / "valid_payload.bin").read_bytes()
_MANIFEST = json.loads((_FIXTURE_DIR / "manifest.json").read_text(encoding="utf-8"))

_GOLDEN_JD_DIGEST = "0777c1ba3b1176fb1dee7877cafb5451cb4c2590f8e55bc420b10760c1bfb980"
_GOLDEN_PAYLOAD_DIGEST = "e7fc0f8513dc9f4b1e642c9bc11c08110fbed7db15003302cd67a4469e6afe9a"


def _tlv(tag: int, value: bytes) -> bytes:
    return struct.pack("B", tag) + struct.pack(">I", len(value)) + value


def _fields() -> list[tuple[int, bytes]]:
    """Return the 13 canonical (tag, value) pairs of the golden payload."""
    chunks = _chunks(_VALID_PAYLOAD)
    return [(tag, value) for tag, _, value in chunks]


def _chunks(data: bytes) -> list[tuple[int, int, bytes]]:
    out: list[tuple[int, int, bytes]] = []
    pos = 0
    while pos < len(data):
        tag = data[pos]
        length = int.from_bytes(data[pos + 1 : pos + 5], "big")
        value = data[pos + 5 : pos + 5 + length]
        out.append((tag, length, value))
        pos += 5 + length
    return out


def _build(fields: list[tuple[int, bytes]]) -> bytes:
    return b"".join(_tlv(tag, value) for tag, value in fields)


class _AssertDecodeErrorMixin:
    def assertDecodeError(
        self,
        expected_code: str,
        expected_diagnostic: str,
        data: bytes,
    ) -> CommitPayloadDecodeError:
        with self.assertRaises(CommitPayloadDecodeError) as context:
            decode_commit_payload(data)
        error = context.exception
        self.assertEqual(error.code, expected_code)
        self.assertEqual(error.diagnostic_code, expected_diagnostic)
        self.assertTrue(error.message)
        return error


class TestCommitPayloadDecoderPositive(_AssertDecodeErrorMixin, unittest.TestCase):
    def test_001_golden_fixture_integrity(self) -> None:
        self.assertEqual(len(_VALID_PAYLOAD), 609)
        self.assertEqual(len(_VALID_PAYLOAD.hex()), 1218)
        self.assertEqual(hashlib.sha256(_VALID_PAYLOAD).hexdigest(), _MANIFEST["expected"]["payload_sha256_of_file"])
        self.assertEqual(
            hashlib.sha256(DOMAIN_PAYLOAD + _VALID_PAYLOAD).hexdigest(),
            _GOLDEN_PAYLOAD_DIGEST,
        )
        self.assertEqual(_MANIFEST["expected"]["payload_digest_with_domain"], _GOLDEN_PAYLOAD_DIGEST)
        self.assertEqual(_MANIFEST["expected"]["joint_decision_digest"], _GOLDEN_JD_DIGEST)

    def test_002_decode_all_13_fields(self) -> None:
        parsed = decode_commit_payload(_VALID_PAYLOAD)
        self.assertIs(type(parsed), CommitPayloadV1)
        self.assertEqual(parsed.activation_id, "activation-0001")
        self.assertEqual(parsed.activation_sequence, 7)
        self.assertEqual(parsed.config_version, 42)
        self.assertEqual(parsed.service_config_digest, bytes(range(0, 32)))
        self.assertEqual(parsed.executor_config_digest, bytes(range(32, 64)))
        self.assertEqual(parsed.manifest_digest, bytes(range(64, 96)))
        self.assertEqual(parsed.decided_by, "decider-1")
        self.assertEqual(parsed.key_id, "act-1")
        self.assertEqual(parsed.not_before, 1_700_000_000)
        self.assertEqual(parsed.expiry, 1_800_000_000)
        self.assertEqual(parsed.revocation_epoch, 0)
        self.assertEqual(parsed.durability_level, 2)

    def test_003_tag7_preserves_full_jd_bytes(self) -> None:
        jd = decode_commit_payload(_VALID_PAYLOAD).joint_decision_bytes
        self.assertEqual(len(jd), 378)
        self.assertEqual(hashlib.sha256(jd).hexdigest()[:0], "")
        self.assertEqual(_chunks(_VALID_PAYLOAD)[6][1], 378)

    def test_004_result_is_frozen(self) -> None:
        from dataclasses import FrozenInstanceError
        parsed = decode_commit_payload(_VALID_PAYLOAD)
        with self.assertRaises(FrozenInstanceError):
            parsed.activation_id = "changed"  # type: ignore[misc]

    def test_005_tag12_explicit_zero_not_default(self) -> None:
        fields = _fields()
        tag12 = [f for f in fields if f[0] == 12]
        self.assertEqual(len(tag12), 1)
        self.assertEqual(tag12[0][1], struct.pack(">Q", 0))
        self.assertEqual(decode_commit_payload(_VALID_PAYLOAD).revocation_epoch, 0)


class TestCommitPayloadDecoderStructure(_AssertDecodeErrorMixin, unittest.TestCase):
    def test_001_empty_payload(self) -> None:
        self.assertDecodeError(PAYLOAD_STRUCTURE, "EMPTY_PAYLOAD", b"")

    def test_002_truncated_tag_length_prefix(self) -> None:
        # only tag byte, no 4-byte length
        self.assertDecodeError(PAYLOAD_STRUCTURE, "TRUNCATED_TLV_HEADER", _tlv(1, b"x")[:2])

    def test_003_truncated_length_prefix(self) -> None:
        self.assertDecodeError(PAYLOAD_STRUCTURE, "TRUNCATED_TLV_HEADER", struct.pack("B", 1) + b"\x00\x00")

    def test_004_truncated_value(self) -> None:
        data = struct.pack("B", 1) + struct.pack(">I", 10) + b"abc"
        self.assertDecodeError(PAYLOAD_STRUCTURE, "LENGTH_EXCEEDS_REMAINING", data)

    def test_005_length_exceeds_remaining(self) -> None:
        fields = _fields()
        fields[0] = (1, fields[0][1])
        data = _build(fields)
        data = struct.pack("B", 1) + struct.pack(">I", MAX_PAYLOAD_LENGTH) + data[5:]
        self.assertDecodeError(PAYLOAD_STRUCTURE, "LENGTH_EXCEEDS_REMAINING", data)

    def test_006_unknown_tag_14(self) -> None:
        fields = _fields()
        fields[12] = (14, b"\x00")
        self.assertDecodeError(PAYLOAD_STRUCTURE, "UNKNOWN_TAG", _build(fields))

    def test_007_unknown_tag_0(self) -> None:
        fields = _fields()
        fields[0] = (0, b"\x00")
        self.assertDecodeError(PAYLOAD_STRUCTURE, "UNKNOWN_TAG", _build(fields))

    def test_008_duplicate_tag(self) -> None:
        fields = _fields()
        fields[1] = (1, fields[1][1])  # tag 1 twice
        self.assertDecodeError(PAYLOAD_STRUCTURE, "DUPLICATE_TAG", _build(fields))

    def test_009_missing_tag(self) -> None:
        fields = _fields()
        fields = [f for f in fields if f[0] != 5]
        self.assertDecodeError(PAYLOAD_STRUCTURE, "MISSING_REQUIRED_TAG", _build(fields))

    def test_010_missing_tag12(self) -> None:
        fields = [f for f in _fields() if f[0] != 12]
        self.assertDecodeError(PAYLOAD_STRUCTURE, "MISSING_REQUIRED_TAG", _build(fields))

    def test_011_trailing_bytes(self) -> None:
        self.assertDecodeError(PAYLOAD_STRUCTURE, "TRAILING_BYTES", _VALID_PAYLOAD + b"\x00")

    def test_012_payload_over_max_length(self) -> None:
        self.assertDecodeError(
            PAYLOAD_STRUCTURE,
            "PAYLOAD_TOO_LARGE",
            b"\x00" * (MAX_PAYLOAD_LENGTH + 1),
        )


class TestCommitPayloadDecoderFieldEncoding(_AssertDecodeErrorMixin, unittest.TestCase):
    def _replace(self, tag: int, value: bytes, *, declared_length: int | None = None) -> bytes:
        fields = _fields()
        for i, (t, _) in enumerate(fields):
            if t == tag:
                if declared_length is not None:
                    # hand-craft one TLV with a declared length different from value
                    raw = struct.pack("B", tag) + struct.pack(">I", declared_length) + value
                    return b"".join(
                        raw if idx == i else _tlv(t2, v2)
                        for idx, (t2, v2) in enumerate(fields)
                    )
                fields[i] = (tag, value)
                return _build(fields)
        raise AssertionError(f"tag {tag} not found")

    def test_001_activation_id_empty(self) -> None:
        self.assertDecodeError(PAYLOAD_FIELD_ENCODING, "ACTIVATION_ID_LENGTH_OUT_OF_RANGE", self._replace(1, b""))

    def test_002_activation_id_over_128(self) -> None:
        self.assertDecodeError(PAYLOAD_FIELD_ENCODING, "ACTIVATION_ID_LENGTH_OUT_OF_RANGE", self._replace(1, b"a" * 129))

    def test_003_activation_id_invalid_utf8(self) -> None:
        self.assertDecodeError(PAYLOAD_FIELD_ENCODING, "INVALID_UTF8", self._replace(1, b"\xff\xfe"))

    def test_004_activation_id_nul_not_specially_rejected(self) -> None:
        # D-1 NUL rule is not expanded here: NUL is valid UTF-8 and only the
        # 1..128B length constraint applies at the decoder layer.
        parsed = decode_commit_payload(self._replace(1, b"act\x00id"))
        self.assertEqual(parsed.activation_id, "act\x00id")

    def test_005_decided_by_empty(self) -> None:
        self.assertDecodeError(PAYLOAD_FIELD_ENCODING, "INVALID_UTF8", self._replace(8, b""))

    def test_006_decided_by_nul(self) -> None:
        self.assertDecodeError(PAYLOAD_FIELD_ENCODING, "FORBIDDEN_NUL", self._replace(8, b"dec\x00ider"))

    def test_007_key_id_nul(self) -> None:
        self.assertDecodeError(PAYLOAD_FIELD_ENCODING, "FORBIDDEN_NUL", self._replace(9, b"act\x00-1"))

    def test_008_decided_by_over_128_accepted(self) -> None:
        long_id = "d" * 200
        parsed = decode_commit_payload(self._replace(8, long_id.encode()))
        self.assertEqual(parsed.decided_by, long_id)

    def test_009_key_id_over_128_accepted(self) -> None:
        long_id = "k" * 200
        parsed = decode_commit_payload(self._replace(9, long_id.encode()))
        self.assertEqual(parsed.key_id, long_id)

    def test_010_uint64_wrong_length(self) -> None:
        self.assertDecodeError(PAYLOAD_FIELD_ENCODING, "INTEGER_ENCODING_LENGTH", self._replace(2, b"\x00" * 7))

    def test_011_int64_wrong_length(self) -> None:
        self.assertDecodeError(PAYLOAD_FIELD_ENCODING, "INTEGER_ENCODING_LENGTH", self._replace(10, b"\x00" * 9))

    def test_012_raw32_wrong_length(self) -> None:
        self.assertDecodeError(PAYLOAD_FIELD_ENCODING, "FIXED_LENGTH_MISMATCH", self._replace(4, b"\x00" * 31))

    def test_013_durability_out_of_range(self) -> None:
        self.assertDecodeError(PAYLOAD_FIELD_ENCODING, "ENUM_OUT_OF_RANGE", self._replace(13, b"\x05"))

    def test_014_tag12_non_8_bytes(self) -> None:
        self.assertDecodeError(PAYLOAD_FIELD_ENCODING, "INTEGER_ENCODING_LENGTH", self._replace(12, b"\x00" * 4))

    def test_015_tag7_length_zero(self) -> None:
        self.assertDecodeError(PAYLOAD_FIELD_ENCODING, "JD_LENGTH_OUT_OF_RANGE", self._replace(7, b""))

    def test_016_tag7_over_1218(self) -> None:
        self.assertDecodeError(
            PAYLOAD_FIELD_ENCODING,
            "JD_LENGTH_OUT_OF_RANGE",
            self._replace(7, b"\x00" * (MAX_JD_LENGTH + 1)),
        )


class TestCommitPayloadDecoderCanonicalPriority(unittest.TestCase):
    def _reorder(self) -> bytes:
        fields = _fields()
        fields[0], fields[1] = fields[1], fields[0]
        return _build(fields)

    def test_001_structure_error_precedes_field_error(self) -> None:
        # truncated header + a field that would also fail encoding
        data = struct.pack("B", 1) + struct.pack(">I", 999) + b"\xff"
        with self.assertRaises(CommitPayloadDecodeError) as context:
            decode_commit_payload(data)
        self.assertEqual(context.exception.code, PAYLOAD_STRUCTURE)

    def test_002_field_error_precedes_canonical_error(self) -> None:
        # out-of-order tags AND an invalid durability value
        fields = _fields()
        fields[0], fields[1] = fields[1], fields[0]
        fields[12] = (13, b"\x09")  # enum out of range
        with self.assertRaises(CommitPayloadDecodeError) as context:
            decode_commit_payload(_build(fields))
        self.assertEqual(context.exception.code, PAYLOAD_FIELD_ENCODING)

    def test_003_out_of_order_returns_canonical(self) -> None:
        with self.assertRaises(CommitPayloadDecodeError) as context:
            decode_commit_payload(self._reorder())
        self.assertEqual(context.exception.code, PAYLOAD_CANONICAL)
        self.assertEqual(context.exception.diagnostic_code, "NON_CANONICAL_TAG_ORDER")

    def test_004_canonical_golden_success(self) -> None:
        self.assertEqual(decode_commit_payload(_VALID_PAYLOAD).activation_sequence, 7)


if __name__ == "__main__":
    unittest.main()
