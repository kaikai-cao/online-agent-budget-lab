"""I1.1-A -- strict WITNESS_ACK Envelope v1 decoder tests.

Vectors are built independently from the frozen layout in
I1.0-WITNESS-ACK-PROTOCOL-CLOSURE.md §4.2/§4.3; the embedded Receipt v2 is
produced by the production ``encode_receipt_v2`` so the envelope decoder is
exercised against a real Receipt encoding rather than a mock.
"""

from __future__ import annotations

import dataclasses
import unittest

from online_budget import iam_witness_ack_payload
from online_budget.iam_witness_ack_payload import (
    WitnessAckEnvelopeTrailingBytes,
    WitnessAckEnvelopeTruncated,
    WitnessAckEnvelopeV1,
    WitnessAckEnvelopeVersionError,
    WitnessAckFieldDuplicateTag,
    WitnessAckFieldEncodingError,
    WitnessAckFieldLengthError,
    WitnessAckFieldOrderError,
    WitnessAckFieldUnknownTag,
    WitnessAckPayloadError,
    decode_witness_ack_envelope_v1,
)
from online_budget.iam_witness_receipt import (
    WitnessReceiptV2,
    encode_receipt_v2,
)

MINIMAL_RECEIPT_BYTES = 213
MINIMAL_ENVELOPE_BYTES = 275


def make_receipt(**overrides: object) -> WitnessReceiptV2:
    values: dict[str, object] = {
        "witness_receipt_version": 2,
        "witness_id": "w",
        "external_witness_id": "x",
        "witness_key_id": "k",
        "activation_id": "a",
        "activation_sequence": 1,
        "config_version": 7,
        "witness_counter": 3,
        "commit_record_digest": bytes(range(32)),
        "joint_decision_digest": bytes(range(32, 64)),
        "witness_decision": 1,
        "witness_signature": bytes([9]) * 64,
    }
    values.update(overrides)
    return WitnessReceiptV2(**values)  # type: ignore[arg-type]


def tlv(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + len(value).to_bytes(4, "big") + value


def default_mirrors(
    *,
    external_witness_id: bytes = b"x",
    witness_counter: int = 3,
    confirmed_record_digest: bytes | None = None,
) -> bytes:
    if confirmed_record_digest is None:
        confirmed_record_digest = bytes(range(32))
    return (
        tlv(20, external_witness_id)
        + tlv(21, witness_counter.to_bytes(8, "big"))
        + tlv(22, confirmed_record_digest)
    )


def build_payload(
    *,
    version: int = 1,
    receipt_bytes: bytes | None = None,
    mirrors: bytes | None = None,
    trailing: bytes = b"",
) -> bytes:
    if receipt_bytes is None:
        receipt_bytes = encode_receipt_v2(make_receipt())
    if mirrors is None:
        mirrors = default_mirrors()
    return (
        version.to_bytes(2, "big")
        + len(receipt_bytes).to_bytes(4, "big")
        + receipt_bytes
        + mirrors
        + trailing
    )


class TestWitnessAckEnvelopeV1Positive(unittest.TestCase):
    def test_minimal_payload_is_275_bytes(self) -> None:
        receipt_bytes = encode_receipt_v2(make_receipt())
        self.assertEqual(len(receipt_bytes), MINIMAL_RECEIPT_BYTES)
        payload = build_payload(receipt_bytes=receipt_bytes)
        self.assertEqual(len(payload), MINIMAL_ENVELOPE_BYTES)

    def test_minimal_envelope_decodes(self) -> None:
        payload = build_payload()
        envelope = decode_witness_ack_envelope_v1(payload)
        self.assertIsInstance(envelope, WitnessAckEnvelopeV1)
        self.assertEqual(envelope.envelope_version, 1)
        self.assertEqual(envelope.receipt_length, MINIMAL_RECEIPT_BYTES)
        self.assertEqual(envelope.mirror_external_witness_id, "x")
        self.assertEqual(envelope.mirror_witness_counter, 3)
        self.assertEqual(envelope.mirror_confirmed_record_digest, bytes(range(32)))
        self.assertEqual(envelope.receipt.external_witness_id, "x")
        self.assertEqual(envelope.receipt.witness_counter, 3)

    def test_full_receipt_v2_is_embedded_and_decoded(self) -> None:
        receipt = make_receipt(
            witness_id="witness-01",
            external_witness_id="external-01",
            witness_key_id="key-01",
            activation_id="activation-01",
            activation_sequence=2**64 - 1,
            config_version=42,
            witness_counter=0,
            witness_decision=2,
        )
        receipt_bytes = encode_receipt_v2(receipt)
        self.assertGreater(len(receipt_bytes), MINIMAL_RECEIPT_BYTES)

        envelope = decode_witness_ack_envelope_v1(
            build_payload(
                receipt_bytes=receipt_bytes,
                mirrors=default_mirrors(
                    external_witness_id=b"external-01",
                    witness_counter=0,
                ),
            )
        )
        self.assertEqual(envelope.receipt, receipt)
        self.assertEqual(envelope.receipt_length, len(receipt_bytes))

    def test_three_mirror_fields_are_extracted_verbatim(self) -> None:
        external_witness_id = "见证者-01".encode("utf-8")
        digest = bytes(range(255, 223, -1))
        envelope = decode_witness_ack_envelope_v1(
            build_payload(
                mirrors=default_mirrors(
                    external_witness_id=external_witness_id,
                    witness_counter=0x0102030405060708,
                    confirmed_record_digest=digest,
                )
            )
        )
        self.assertEqual(
            envelope.mirror_external_witness_id, external_witness_id.decode("utf-8")
        )
        self.assertEqual(envelope.mirror_witness_counter, 0x0102030405060708)
        self.assertEqual(envelope.mirror_confirmed_record_digest, digest)
        self.assertIs(type(envelope.mirror_confirmed_record_digest), bytes)

    def test_witness_counter_boundaries(self) -> None:
        for counter in (0, 1, 2**64 - 1):
            with self.subTest(counter=counter):
                envelope = decode_witness_ack_envelope_v1(
                    build_payload(
                        mirrors=default_mirrors(witness_counter=counter)
                    )
                )
                self.assertEqual(envelope.mirror_witness_counter, counter)

    def test_external_witness_id_length_boundaries(self) -> None:
        for length, expected in ((1, "a"), (128, "b" * 128)):
            with self.subTest(length=length):
                envelope = decode_witness_ack_envelope_v1(
                    build_payload(
                        mirrors=default_mirrors(
                            external_witness_id=expected.encode("utf-8")
                        )
                    )
                )
                self.assertEqual(envelope.mirror_external_witness_id, expected)

    def test_receipt_bytes_are_preserved_exactly(self) -> None:
        receipt_bytes = encode_receipt_v2(make_receipt(witness_id="witness-keep"))
        envelope = decode_witness_ack_envelope_v1(
            build_payload(receipt_bytes=receipt_bytes)
        )
        self.assertEqual(envelope.receipt_bytes, receipt_bytes)
        self.assertIs(type(envelope.receipt_bytes), bytes)

    def test_result_is_immutable(self) -> None:
        envelope = decode_witness_ack_envelope_v1(build_payload())
        with self.assertRaises(dataclasses.FrozenInstanceError):
            envelope.envelope_version = 2  # type: ignore[misc]

    def test_decoder_is_exposed_from_module(self) -> None:
        self.assertIs(
            iam_witness_ack_payload.decode_witness_ack_envelope_v1,
            decode_witness_ack_envelope_v1,
        )


class TestWitnessAckEnvelopeV1Negative(unittest.TestCase):
    def assert_decode_fails(self, payload: bytes, error: type[BaseException]) -> None:
        with self.assertRaises(error):
            decode_witness_ack_envelope_v1(payload)

    def test_non_bytes_input_fails_closed(self) -> None:
        self.assert_decode_fails(bytearray(build_payload()), WitnessAckPayloadError)

    def test_empty_payload_is_truncated(self) -> None:
        self.assert_decode_fails(b"", WitnessAckEnvelopeTruncated)

    def test_payload_shorter_than_envelope_version_is_truncated(self) -> None:
        self.assert_decode_fails(b"\x00", WitnessAckEnvelopeTruncated)

    def test_unknown_envelope_versions_fail_closed(self) -> None:
        for version in (0, 2, 0xFFFF):
            with self.subTest(version=version):
                self.assert_decode_fails(
                    build_payload(version=version), WitnessAckEnvelopeVersionError
                )

    def test_missing_receipt_length_prefix_is_truncated(self) -> None:
        self.assert_decode_fails(b"\x00\x01\x00\x00", WitnessAckEnvelopeTruncated)

    def test_receipt_length_beyond_payload_is_truncated(self) -> None:
        payload = (1).to_bytes(2, "big") + (999).to_bytes(4, "big") + b"short"
        self.assert_decode_fails(payload, WitnessAckEnvelopeTruncated)

    def test_malformed_receipt_v2_fails_closed(self) -> None:
        receipt_bytes = b"\x00" * 10
        payload = (
            (1).to_bytes(2, "big")
            + len(receipt_bytes).to_bytes(4, "big")
            + receipt_bytes
            + default_mirrors()
        )
        self.assert_decode_fails(payload, WitnessAckFieldEncodingError)

    def test_receipt_truncated_inside_declared_length_fails_closed(self) -> None:
        receipt_bytes = encode_receipt_v2(make_receipt())[:-1]
        self.assert_decode_fails(
            build_payload(receipt_bytes=receipt_bytes), WitnessAckFieldEncodingError
        )

    def test_missing_mirror_tags_are_truncated(self) -> None:
        cases = {
            "missing_tag20": b"",
            "missing_tag21": tlv(20, b"x"),
            "missing_tag22": tlv(20, b"x") + tlv(21, (3).to_bytes(8, "big")),
        }
        for name, mirrors in cases.items():
            with self.subTest(case=name):
                self.assert_decode_fails(
                    build_payload(mirrors=mirrors), WitnessAckEnvelopeTruncated
                )

    def test_duplicate_mirror_tag_fails_closed(self) -> None:
        mirrors = (
            tlv(20, b"x")
            + tlv(20, b"x")
            + tlv(21, (3).to_bytes(8, "big"))
            + tlv(22, bytes(range(32)))
        )
        self.assert_decode_fails(build_payload(mirrors=mirrors), WitnessAckFieldDuplicateTag)

    def test_reordered_mirror_tags_fail_closed(self) -> None:
        mirrors = (
            tlv(21, (3).to_bytes(8, "big"))
            + tlv(20, b"x")
            + tlv(22, bytes(range(32)))
        )
        self.assert_decode_fails(build_payload(mirrors=mirrors), WitnessAckFieldOrderError)

    def test_unknown_mirror_tag_fails_closed(self) -> None:
        for tag in (19, 23, 255):
            with self.subTest(tag=tag):
                mirrors = (
                    tlv(tag, b"x")
                    + tlv(20, b"x")
                    + tlv(21, (3).to_bytes(8, "big"))
                    + tlv(22, bytes(range(32)))
                )
                self.assert_decode_fails(
                    build_payload(mirrors=mirrors), WitnessAckFieldUnknownTag
                )

    def test_external_witness_id_invalid_utf8_fails_closed(self) -> None:
        self.assert_decode_fails(
            build_payload(mirrors=default_mirrors(external_witness_id=b"\xff")),
            WitnessAckFieldEncodingError,
        )

    def test_external_witness_id_with_nul_fails_closed(self) -> None:
        self.assert_decode_fails(
            build_payload(mirrors=default_mirrors(external_witness_id=b"a\x00b")),
            WitnessAckFieldEncodingError,
        )

    def test_external_witness_id_length_bounds_fail_closed(self) -> None:
        for value in (b"", b"c" * 129):
            with self.subTest(length=len(value)):
                self.assert_decode_fails(
                    build_payload(mirrors=default_mirrors(external_witness_id=value)),
                    WitnessAckFieldLengthError,
                )

    def test_witness_counter_length_must_be_8(self) -> None:
        for length in (0, 4, 9):
            with self.subTest(length=length):
                mirrors = (
                    tlv(20, b"x")
                    + tlv(21, bytes(length))
                    + tlv(22, bytes(range(32)))
                )
                self.assert_decode_fails(
                    build_payload(mirrors=mirrors), WitnessAckFieldLengthError
                )

    def test_confirmed_record_digest_length_must_be_32(self) -> None:
        for length in (0, 31, 33):
            with self.subTest(length=length):
                mirrors = (
                    tlv(20, b"x")
                    + tlv(21, (3).to_bytes(8, "big"))
                    + tlv(22, bytes(length))
                )
                self.assert_decode_fails(
                    build_payload(mirrors=mirrors), WitnessAckFieldLengthError
                )

    def test_tlv_declared_length_beyond_payload_is_truncated(self) -> None:
        mirrors = bytes([20]) + (5).to_bytes(4, "big") + b"ab"
        self.assert_decode_fails(build_payload(mirrors=mirrors), WitnessAckEnvelopeTruncated)

    def test_trailing_bytes_fail_closed(self) -> None:
        self.assert_decode_fails(
            build_payload(trailing=b"\x00"), WitnessAckEnvelopeTrailingBytes
        )

    def test_truncated_tail_fails_closed(self) -> None:
        payload = build_payload()
        self.assert_decode_fails(payload[:-1], WitnessAckEnvelopeTruncated)


if __name__ == "__main__":
    unittest.main()
