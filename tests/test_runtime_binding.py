"""Tests for RuntimeBindingRecordV1 codec and Ed25519 signatures (I1.3-C-IMPL-001)."""

from __future__ import annotations

import dataclasses
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from online_budget.runtime_binding import (
    FR_MODULUS,
    SIGNATURE_LENGTH,
    SIG_DOMAIN,
    RuntimeBindingRecordError,
    RuntimeBindingRecordV1,
    decode_runtime_binding_record,
    encode_runtime_binding_record,
    runtime_binding_signing_message,
    sign_runtime_binding_record,
    verify_runtime_binding_record,
)

_SIGNING_KEY = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
_OTHER_KEY = Ed25519PrivateKey.from_private_bytes(bytes(range(32, 64)))
_PUBLIC_KEY = _SIGNING_KEY.public_key()

_AUTHORIZATION_REQUEST_ID = "0f0e0d0c-0b0a-4908-8706-050403020100"


def _fr(value: int) -> bytes:
    return value.to_bytes(32, "big")


def _make_record(**overrides) -> RuntimeBindingRecordV1:
    base = dict(
        operation_id="op-2026.12_001",
        call_commit=_fr(0x1234567890ABCDEF),
        authorization_request_id=_AUTHORIZATION_REQUEST_ID,
        vk_set_id="vk-2026-12-r1",
        proof_bundle_digest=bytes(range(32)),
        allocation_binding_commit=_fr(0x0FEDCBA987654321),
        issued_at=1_700_000_000,
        expires_at=1_700_000_600,
        binding_key_id="backend-binding-1",
        key_epoch=1,
    )
    base.update(overrides)
    return RuntimeBindingRecordV1(**base)


def _signed(**overrides) -> RuntimeBindingRecordV1:
    return sign_runtime_binding_record(_make_record(**overrides), _SIGNING_KEY)


def _blocks(encoded: bytes) -> dict[int, bytes]:
    blocks: dict[int, bytes] = {}
    offset = 0
    while offset < len(encoded):
        tag = encoded[offset]
        length = int.from_bytes(encoded[offset + 1 : offset + 3], "big")
        blocks[tag] = encoded[offset : offset + 3 + length]
        offset += 3 + length
    return blocks


class CodecRoundTripTests(unittest.TestCase):
    def test_encode_decode_round_trip(self) -> None:
        record = _signed()
        encoded = encode_runtime_binding_record(record)
        self.assertEqual(decode_runtime_binding_record(encoded), record)

    def test_reencode_is_byte_identical(self) -> None:
        record = _signed()
        first = encode_runtime_binding_record(record)
        second = encode_runtime_binding_record(
            decode_runtime_binding_record(first)
        )
        self.assertEqual(first, second)

    def test_encoding_is_deterministic(self) -> None:
        self.assertEqual(
            encode_runtime_binding_record(_make_record()),
            encode_runtime_binding_record(_make_record()),
        )

    def test_tag_order_and_signature_last(self) -> None:
        encoded = encode_runtime_binding_record(_signed())
        tags = []
        offset = 0
        while offset < len(encoded):
            tags.append(encoded[offset])
            offset += 3 + int.from_bytes(encoded[offset + 1 : offset + 3], "big")
        self.assertEqual(tags, list(range(0x01, 0x0D)))


class SignatureTests(unittest.TestCase):
    def test_sign_and_verify_success(self) -> None:
        record = _signed()
        self.assertEqual(len(record.signature), SIGNATURE_LENGTH)
        self.assertTrue(verify_runtime_binding_record(record, _PUBLIC_KEY))

    def test_signature_domain_bytes_and_length(self) -> None:
        self.assertEqual(SIG_DOMAIN, b"OA-RT-BINDING-RECORD-v1\x00")
        self.assertEqual(len(SIG_DOMAIN), 24)

    def test_signing_message_excludes_signature_tag(self) -> None:
        record = _signed()
        encoded = encode_runtime_binding_record(record)
        message = runtime_binding_signing_message(record)
        # signature TLV (tag + u16 length + 64 bytes) is exactly the tail.
        self.assertEqual(message, SIG_DOMAIN + encoded[: -3 - SIGNATURE_LENGTH])
        self.assertNotIn(b"\x0c\x00\x40", message)

    def test_tampered_signed_fields_fail_verification(self) -> None:
        record = _signed()
        replacements = {
            "operation_id": "op-2026.12_002",
            "call_commit": _fr(0x2222),
            "authorization_request_id": "11111111-1111-4111-8111-111111111111",
            "vk_set_id": "vk-2026-12-r2",
            "proof_bundle_digest": bytes(range(1, 33)),
            "allocation_binding_commit": _fr(0x3333),
            "issued_at": 1_700_000_001,
            "expires_at": 1_700_000_601,
            "binding_key_id": "backend-binding-2",
            "key_epoch": 2,
        }
        for field, value in replacements.items():
            with self.subTest(field=field):
                tampered = dataclasses.replace(record, **{field: value})
                self.assertFalse(
                    verify_runtime_binding_record(tampered, _PUBLIC_KEY)
                )

    def test_tampered_signature_fails_verification(self) -> None:
        record = _signed()
        broken = bytes([record.signature[0] ^ 0x01]) + record.signature[1:]
        self.assertFalse(
            verify_runtime_binding_record(
                dataclasses.replace(record, signature=broken), _PUBLIC_KEY
            )
        )

    def test_wrong_public_key_fails_verification(self) -> None:
        self.assertFalse(
            verify_runtime_binding_record(_signed(), _OTHER_KEY.public_key())
        )

    def test_cross_key_signature_is_rejected(self) -> None:
        record = sign_runtime_binding_record(_make_record(), _OTHER_KEY)
        self.assertFalse(verify_runtime_binding_record(record, _PUBLIC_KEY))

    def test_verify_rejects_non_record_and_non_key(self) -> None:
        self.assertFalse(verify_runtime_binding_record("not-a-record", _PUBLIC_KEY))  # type: ignore[arg-type]
        self.assertFalse(verify_runtime_binding_record(_signed(), "not-a-key"))  # type: ignore[arg-type]


class MalformedInputTests(unittest.TestCase):
    def _assert_code(self, data: bytes, code: str) -> None:
        with self.assertRaises(RuntimeBindingRecordError) as ctx:
            decode_runtime_binding_record(data)
        self.assertEqual(ctx.exception.code, code)

    def test_empty_input_rejected(self) -> None:
        self._assert_code(b"", "EMPTY_INPUT")

    def test_non_bytes_input_rejected(self) -> None:
        with self.assertRaises(RuntimeBindingRecordError) as ctx:
            decode_runtime_binding_record("string")  # type: ignore[arg-type]
        self.assertEqual(ctx.exception.code, "INVALID_INPUT_TYPE")

    def test_truncated_header_rejected(self) -> None:
        self._assert_code(b"\x01\x00", "TRUNCATED_TLV_HEADER")

    def test_truncated_value_rejected(self) -> None:
        encoded = encode_runtime_binding_record(_signed())
        self._assert_code(encoded[:-1], "TRUNCATED_TLV_VALUE")

    def test_missing_field_rejected(self) -> None:
        blocks = _blocks(encode_runtime_binding_record(_signed()))
        without_vk = b"".join(
            blocks[tag] for tag in range(0x01, 0x0D) if tag != 0x05
        )
        self._assert_code(without_vk, "DUPLICATE_OR_UNEXPECTED_TAG")

    def test_duplicate_tag_rejected(self) -> None:
        blocks = _blocks(encode_runtime_binding_record(_signed()))
        duplicated = b"".join(
            [blocks[0x01], blocks[0x02], blocks[0x02]]
            + [blocks[tag] for tag in range(0x03, 0x0D)]
        )
        self._assert_code(duplicated, "DUPLICATE_OR_UNEXPECTED_TAG")

    def test_unknown_tag_rejected(self) -> None:
        encoded = bytearray(encode_runtime_binding_record(_signed()))
        encoded[0] = 0x7F
        self._assert_code(bytes(encoded), "UNKNOWN_TAG")

    def test_out_of_order_tags_rejected(self) -> None:
        blocks = _blocks(encode_runtime_binding_record(_signed()))
        reordered = b"".join(
            [blocks[0x01], blocks[0x03], blocks[0x02]]
            + [blocks[tag] for tag in range(0x04, 0x0D)]
        )
        self._assert_code(reordered, "DUPLICATE_OR_UNEXPECTED_TAG")

    def test_wrong_declared_length_rejected(self) -> None:
        encoded = bytearray(encode_runtime_binding_record(_signed()))
        encoded[1:3] = (2).to_bytes(2, "big")  # schema_version claims 2 bytes
        with self.assertRaises(RuntimeBindingRecordError):
            decode_runtime_binding_record(bytes(encoded))

    def test_non_canonical_fr_rejected(self) -> None:
        with self.assertRaises(RuntimeBindingRecordError) as ctx:
            _make_record(call_commit=FR_MODULUS.to_bytes(32, "big"))
        self.assertEqual(ctx.exception.code, "NON_CANONICAL_CALL_COMMIT")

    def test_short_signature_rejected_on_construction(self) -> None:
        with self.assertRaises(RuntimeBindingRecordError) as ctx:
            _make_record(signature=b"\x00" * 63)
        self.assertEqual(ctx.exception.code, "INVALID_SIGNATURE_LENGTH")

    def test_invalid_field_values_rejected(self) -> None:
        cases = {
            "operation_id": "Op Upper",
            "authorization_request_id": "not-a-uuid",
            "vk_set_id": "bad id!",
            "issued_at": -1,
            "expires_at": 1_700_000_000,
            "key_epoch": 0,
        }
        for field, value in cases.items():
            with self.subTest(field=field):
                with self.assertRaises(RuntimeBindingRecordError):
                    _make_record(**{field: value})

    def test_unknown_utf8_field_rejected(self) -> None:
        blocks = _blocks(encode_runtime_binding_record(_signed()))
        operation_block = blocks[0x02]
        broken = b"".join(
            [blocks[0x01], b"\x02\x00\x04\xff\xff\xff\xff"]
            + [blocks[tag] for tag in range(0x03, 0x0D)]
        )
        self.assertNotEqual(operation_block, b"\x02\x00\x04\xff\xff\xff\xff")
        self._assert_code(broken, "INVALID_UTF8_FIELD")


class DeepImmutabilityTests(unittest.TestCase):
    def test_bytearray_fields_are_copied_to_bytes(self) -> None:
        record = _make_record(
            call_commit=bytearray(_fr(0x1234567890ABCDEF)),
            proof_bundle_digest=bytearray(bytes(range(32))),
            allocation_binding_commit=bytearray(_fr(0x0FEDCBA987654321)),
            signature=bytearray(SIGNATURE_LENGTH),
        )
        for field in (
            "call_commit",
            "proof_bundle_digest",
            "allocation_binding_commit",
            "signature",
        ):
            with self.subTest(field=field):
                self.assertIs(type(getattr(record, field)), bytes)

    def test_mutating_external_buffer_does_not_change_record(self) -> None:
        call_commit = bytearray(_fr(0x1234))
        digest = bytearray(bytes(range(32)))
        allocation = bytearray(_fr(0x5678))
        signature = bytearray(SIGNATURE_LENGTH)
        record = _make_record(
            call_commit=call_commit,
            proof_bundle_digest=digest,
            allocation_binding_commit=allocation,
            signature=signature,
        )
        encoded_before = encode_runtime_binding_record(record)

        call_commit[0] ^= 0xFF
        digest[0] ^= 0xFF
        allocation[0] ^= 0xFF
        signature[0] ^= 0xFF

        self.assertEqual(record.call_commit, _fr(0x1234))
        self.assertEqual(record.proof_bundle_digest, bytes(range(32)))
        self.assertEqual(record.allocation_binding_commit, _fr(0x5678))
        self.assertEqual(record.signature, bytes(SIGNATURE_LENGTH))
        self.assertEqual(encode_runtime_binding_record(record), encoded_before)

    def test_signed_record_from_bytearray_verifies(self) -> None:
        record = sign_runtime_binding_record(
            _make_record(
                call_commit=bytearray(_fr(0x1234)),
                proof_bundle_digest=bytearray(bytes(range(32))),
                allocation_binding_commit=bytearray(_fr(0x5678)),
            ),
            _SIGNING_KEY,
        )
        self.assertTrue(verify_runtime_binding_record(record, _PUBLIC_KEY))
        decoded = decode_runtime_binding_record(
            encode_runtime_binding_record(record)
        )
        self.assertTrue(verify_runtime_binding_record(decoded, _PUBLIC_KEY))

    def test_bytearray_signature_tampering_still_detected(self) -> None:
        record = sign_runtime_binding_record(_make_record(), _SIGNING_KEY)
        broken = bytearray(record.signature)
        broken[0] ^= 0x01
        self.assertFalse(
            verify_runtime_binding_record(
                dataclasses.replace(record, signature=broken), _PUBLIC_KEY
            )
        )


if __name__ == "__main__":
    unittest.main()
