"""MVP-01 -- isolated IAM CCJ parser and COMMIT candidate scan tests.

The frame helper builds bytes directly from the frozen R3.2.3/R3.2.4/R3.2.9
layout. It does not call the parser under test. Signature bytes are only
structurally sized here because MVP-01 explicitly does not verify signatures.
"""

from __future__ import annotations

import hashlib
import struct
import unittest

from online_budget.iam_ccj import (
    COMMIT_MARKER,
    DOMAIN_PAYLOAD,
    DOMAIN_PAYLOAD_WITNESS_ACK_V1,
    DOMAIN_RECORD,
    DOMAIN_SIGNATURE,
    FIRST_SEQUENCE,
    FRAME_OVERHEAD,
    FRAME_TYPE_ACTIVATION_REVOCATION,
    FRAME_TYPE_COMMIT,
    FRAME_TYPE_SERVING_ADMITTED,
    FRAME_TYPE_WITNESS_ACK,
    HEADER_SIZE,
    MAGIC,
    MAX_RECORD_LEN,
    SIGNATURE_SIZE,
    UINT32_MAX,
    VERSION,
    CcjFrame,
    CcjPrefix,
    CcjCommitMarkerInvalid,
    CcjDigestMismatch,
    CcjFrameLengthInconsistent,
    CcjFrameTooLarge,
    CcjLengthOverflow,
    CcjMidCorruption,
    CcjPrevDigestMismatch,
    CcjSequenceGap,
    CcjTailPartial,
    CcjUnknownHeaderFormat,
    CcjUnsupportedType,
    CcjUnsupportedVersion,
    CommitCandidateStatus,
    parse_ccj_bytes,
    payload_digest_domain,
    scan_commit_candidate,
)

HEADER_STRUCT = struct.Struct(">4sHBHIQ32sI")
GENESIS_PREV_DIGEST = bytes(32)


def _digest(domain: bytes, value: bytes) -> bytes:
    return hashlib.sha256(domain + value).digest()


def make_frame_bytes(
    *,
    sequence: int,
    frame_type: int = FRAME_TYPE_COMMIT,
    previous_digest: bytes = GENESIS_PREV_DIGEST,
    payload: bytes | None = None,
    version: int = VERSION,
    payload_domain: bytes | None = None,
) -> tuple[bytes, bytes]:
    """Build one frozen-layout CCJ frame; return (frame_bytes, record_digest).

    ``payload_domain`` defaults to the frame-type mapping under test
    (WITNESS_ACK uses the independent D2-AUTH-001 domain); callers may pass an
    explicit domain to build deliberately mismatched vectors.
    """
    if payload is None:
        payload = b'{"kind":"mvp01"}'
    if payload_domain is None:
        payload_domain = (
            DOMAIN_PAYLOAD_WITNESS_ACK_V1
            if frame_type == FRAME_TYPE_WITNESS_ACK
            else DOMAIN_PAYLOAD
        )
    record_length = FRAME_OVERHEAD + len(payload)
    header = HEADER_STRUCT.pack(
        MAGIC,
        version,
        frame_type,
        HEADER_SIZE,
        record_length,
        sequence,
        previous_digest,
        len(payload),
    )
    payload_digest = _digest(payload_domain, payload)
    record_core = header + payload + payload_digest + COMMIT_MARKER
    record_digest = _digest(DOMAIN_RECORD, record_core)
    signature = bytes([sequence % 256]) * SIGNATURE_SIZE
    return record_core + record_digest + signature, record_digest


def make_prefix_bytes(frame_types: tuple[int, ...]) -> bytes:
    """Build a valid linked prefix with sequences starting at FIRST_SEQUENCE."""
    result = bytearray()
    previous_digest = GENESIS_PREV_DIGEST
    for index, frame_type in enumerate(frame_types):
        sequence = FIRST_SEQUENCE + index
        frame_bytes, previous_digest = make_frame_bytes(
            sequence=sequence,
            frame_type=frame_type,
            previous_digest=previous_digest,
        )
        result.extend(frame_bytes)
    return bytes(result)


class TestIamCcjCandidateScan(unittest.TestCase):
    def test_empty_ccj_returns_empty_candidate(self) -> None:
        prefix = parse_ccj_bytes(b"")
        self.assertEqual(prefix.frames, ())
        self.assertEqual(scan_commit_candidate(prefix), CommitCandidateStatus.EMPTY_CCJ)

    def test_no_commit_no_dependency_candidate_state(self) -> None:
        # Scanner-level synthetic input: the current supported type set has no
        # non-COMMIT independent frame type, so parse_ccj_bytes cannot produce
        # this state without inventing an unsupported frame type. The scanner
        # branch is still defined by R3.2.10-R1 and tested here at its input
        # boundary with a non-dependent frame_type(0).
        frame = CcjFrame(
            offset=0,
            version=VERSION,
            frame_type=0,
            sequence=FIRST_SEQUENCE,
            previous_record_digest=GENESIS_PREV_DIGEST,
            header_bytes=b"",
            payload=b"",
            payload_digest=b"",
            commit_marker=b"",
            record_digest=b"",
            frame_signature=b"",
            frame_body_without_signature=b"",
            raw_bytes=b"",
        )
        status = scan_commit_candidate(CcjPrefix(frames=(frame,), raw_bytes=b""))
        self.assertEqual(status, CommitCandidateStatus.NO_COMMIT_NO_DEPENDENCY)

    def test_no_commit_with_dependency_candidate_state(self) -> None:
        raw = make_prefix_bytes((FRAME_TYPE_WITNESS_ACK,))
        status = scan_commit_candidate(parse_ccj_bytes(raw))
        self.assertEqual(status, CommitCandidateStatus.NO_COMMIT_WITH_DEPENDENCY)

    def test_commit_candidate_present_state(self) -> None:
        raw = make_prefix_bytes((FRAME_TYPE_COMMIT,))
        status = scan_commit_candidate(parse_ccj_bytes(raw))
        self.assertEqual(status, CommitCandidateStatus.COMMIT_CANDIDATE_PRESENT)

    def test_candidate_enum_has_no_final_valid_commit(self) -> None:
        self.assertFalse(hasattr(CommitCandidateStatus, "VALID_COMMIT_PRESENT"))
        self.assertEqual(
            {item.value for item in CommitCandidateStatus},
            {
                "EMPTY_CCJ",
                "NO_COMMIT_NO_DEPENDENCY",
                "NO_COMMIT_WITH_DEPENDENCY",
                "COMMIT_CANDIDATE_PRESENT",
            },
        )

    def test_all_dependent_types_yield_dependency_candidate(self) -> None:
        for frame_type in (
            FRAME_TYPE_WITNESS_ACK,
            FRAME_TYPE_SERVING_ADMITTED,
            FRAME_TYPE_ACTIVATION_REVOCATION,
        ):
            with self.subTest(frame_type=frame_type):
                raw = make_prefix_bytes((frame_type,))
                self.assertEqual(
                    scan_commit_candidate(parse_ccj_bytes(raw)),
                    CommitCandidateStatus.NO_COMMIT_WITH_DEPENDENCY,
                )


class TestIamCcjPhysicalParsing(unittest.TestCase):
    def test_normal_single_frame_parse(self) -> None:
        raw, expected_digest = make_frame_bytes(sequence=1)
        prefix = parse_ccj_bytes(raw)
        self.assertEqual(len(prefix.frames), 1)
        frame = prefix.frames[0]
        self.assertEqual(frame.frame_type, FRAME_TYPE_COMMIT)
        self.assertEqual(frame.sequence, 1)
        self.assertEqual(frame.record_digest, expected_digest)
        self.assertEqual(frame.raw_bytes, raw)
        self.assertTrue(frame.signature_input.startswith(DOMAIN_SIGNATURE))
        self.assertEqual(
            frame.signature_input, DOMAIN_SIGNATURE + frame.frame_body_without_signature
        )

    def test_multi_frame_sequence_continuous(self) -> None:
        raw = make_prefix_bytes((FRAME_TYPE_COMMIT, FRAME_TYPE_WITNESS_ACK))
        prefix = parse_ccj_bytes(raw)
        self.assertEqual([frame.sequence for frame in prefix.frames], [1, 2])

    def test_previous_record_digest_linked(self) -> None:
        raw = make_prefix_bytes((FRAME_TYPE_COMMIT, FRAME_TYPE_SERVING_ADMITTED))
        first, second = parse_ccj_bytes(raw).frames
        self.assertEqual(second.previous_record_digest, first.record_digest)

    def test_record_length_payload_length_mismatch(self) -> None:
        raw, _ = make_frame_bytes(sequence=1)
        bad = bytearray(raw)
        bad[9:13] = struct.pack(">I", FRAME_OVERHEAD + 2)
        with self.assertRaises(CcjFrameLengthInconsistent):
            parse_ccj_bytes(bytes(bad))

    def test_record_length_over_maximum(self) -> None:
        raw, _ = make_frame_bytes(sequence=1)
        bad = bytearray(raw)
        bad[9:13] = struct.pack(">I", MAX_RECORD_LEN + 1)
        with self.assertRaises(CcjFrameTooLarge):
            parse_ccj_bytes(bytes(bad))

    def test_length_overflow_distinct_error(self) -> None:
        raw, _ = make_frame_bytes(sequence=1)
        bad = bytearray(raw)
        bad[9:13] = struct.pack(">I", UINT32_MAX)
        bad[53:57] = struct.pack(">I", UINT32_MAX)
        with self.assertRaises(CcjLengthOverflow):
            parse_ccj_bytes(bytes(bad))

    def test_commit_marker_incomplete_is_structural_error(self) -> None:
        raw, _ = make_frame_bytes(sequence=1)
        bad = bytearray(raw)
        marker_offset = HEADER_SIZE + len(b'{"kind":"mvp01"}') + 32
        bad[marker_offset] ^= 0x01
        with self.assertRaises(CcjCommitMarkerInvalid):
            parse_ccj_bytes(bytes(bad))

    def test_tail_truncated_is_not_empty_ccj(self) -> None:
        raw, _ = make_frame_bytes(sequence=1)
        with self.assertRaises(CcjTailPartial) as ctx:
            parse_ccj_bytes(raw[:-5])
        self.assertEqual(ctx.exception.remaining_bytes, len(raw) - 5)
        self.assertEqual(ctx.exception.code, "TAIL_PARTIAL")

    def test_middle_frame_corruption_fails_closed(self) -> None:
        first, _ = make_frame_bytes(sequence=1)
        second, _ = make_frame_bytes(sequence=2)
        bad = bytearray(first + second)
        bad[len(first)] ^= 0x01
        with self.assertRaises(CcjMidCorruption):
            parse_ccj_bytes(bytes(bad))

    def test_mid_truncation_before_normal_later_frame_is_mid_corruption(self) -> None:
        first, first_digest = make_frame_bytes(sequence=1)
        second, second_digest = make_frame_bytes(
            sequence=2,
            frame_type=FRAME_TYPE_WITNESS_ACK,
            previous_digest=first_digest,
        )
        third, _ = make_frame_bytes(
            sequence=3,
            frame_type=FRAME_TYPE_SERVING_ADMITTED,
            previous_digest=second_digest,
        )
        # The middle frame carries only a structurally valid header and
        # declares a record longer than the whole buffer, so parsing reaches
        # the incomplete-frame classifier while a complete frame still follows.
        declared_payload_length = 100_000 - FRAME_OVERHEAD
        middle_header = bytearray(second[:HEADER_SIZE])
        middle_header[9:13] = struct.pack(">I", FRAME_OVERHEAD + declared_payload_length)
        middle_header[53:57] = struct.pack(">I", declared_payload_length)
        raw = first + bytes(middle_header) + third
        with self.assertRaises(CcjMidCorruption) as ctx:
            parse_ccj_bytes(raw)
        self.assertEqual(ctx.exception.offset, len(first))
        self.assertEqual(ctx.exception.later_magic_offset, len(first) + HEADER_SIZE)

    def test_mid_truncation_before_unsupported_version_frame_is_mid_corruption(
        self,
    ) -> None:
        first, first_digest = make_frame_bytes(sequence=1)
        second, second_digest = make_frame_bytes(
            sequence=2,
            frame_type=FRAME_TYPE_WITNESS_ACK,
            previous_digest=first_digest,
        )
        third, _ = make_frame_bytes(
            sequence=3,
            frame_type=FRAME_TYPE_SERVING_ADMITTED,
            previous_digest=second_digest,
            version=VERSION + 1,
        )
        declared_payload_length = 100_000 - FRAME_OVERHEAD
        middle_header = bytearray(second[:HEADER_SIZE])
        middle_header[9:13] = struct.pack(">I", FRAME_OVERHEAD + declared_payload_length)
        middle_header[53:57] = struct.pack(">I", declared_payload_length)
        raw = first + bytes(middle_header) + third
        with self.assertRaises(CcjMidCorruption) as ctx:
            parse_ccj_bytes(raw)
        self.assertEqual(ctx.exception.offset, len(first))
        self.assertEqual(ctx.exception.later_magic_offset, len(first) + HEADER_SIZE)

    def test_mid_truncation_before_unknown_type_frame_is_mid_corruption(self) -> None:
        first, first_digest = make_frame_bytes(sequence=1)
        second, second_digest = make_frame_bytes(
            sequence=2,
            frame_type=FRAME_TYPE_WITNESS_ACK,
            previous_digest=first_digest,
        )
        unknown_frame, _ = make_frame_bytes(
            sequence=3,
            frame_type=99,
            previous_digest=second_digest,
        )
        declared_payload_length = 100_000 - FRAME_OVERHEAD
        middle_header = bytearray(second[:HEADER_SIZE])
        middle_header[9:13] = struct.pack(">I", FRAME_OVERHEAD + declared_payload_length)
        middle_header[53:57] = struct.pack(">I", declared_payload_length)
        raw = first + bytes(middle_header) + unknown_frame
        with self.assertRaises(CcjMidCorruption) as ctx:
            parse_ccj_bytes(raw)
        self.assertEqual(ctx.exception.offset, len(first))
        self.assertEqual(ctx.exception.later_magic_offset, len(first) + HEADER_SIZE)

    def test_unknown_type_frame_still_fails_closed_when_parsed_directly(self) -> None:
        frame, _ = make_frame_bytes(sequence=FIRST_SEQUENCE, frame_type=99)
        with self.assertRaises(CcjUnsupportedType) as ctx:
            parse_ccj_bytes(frame)
        self.assertEqual(ctx.exception.offset, 0)

    def test_tail_truncation_after_valid_frame_is_tail_partial(self) -> None:
        first, first_digest = make_frame_bytes(sequence=1)
        second, _ = make_frame_bytes(
            sequence=2,
            frame_type=FRAME_TYPE_WITNESS_ACK,
            previous_digest=first_digest,
        )
        raw = first + second[:-5]
        with self.assertRaises(CcjTailPartial) as ctx:
            parse_ccj_bytes(raw)
        self.assertEqual(ctx.exception.offset, len(first))
        self.assertEqual(ctx.exception.remaining_bytes, len(second) - 5)

    def test_payload_magic_without_frame_header_is_not_a_later_frame(self) -> None:
        fake_header = HEADER_STRUCT.pack(
            MAGIC,
            VERSION,
            FRAME_TYPE_COMMIT,
            0,  # structurally invalid: header_length is not HEADER_SIZE
            FRAME_OVERHEAD,
            FIRST_SEQUENCE,
            bytes(32),
            0,
        )
        payload = b"x" + fake_header + b"y"
        raw, _ = make_frame_bytes(sequence=FIRST_SEQUENCE, payload=payload)
        cut = HEADER_SIZE + 1 + len(fake_header) + 1
        with self.assertRaises(CcjTailPartial):
            parse_ccj_bytes(raw[:cut])

    def test_sequence_gap_fails_closed(self) -> None:
        first, first_digest = make_frame_bytes(sequence=1)
        second, _ = make_frame_bytes(sequence=3, previous_digest=first_digest)
        with self.assertRaises(CcjSequenceGap):
            parse_ccj_bytes(first + second)

    def test_previous_digest_mismatch_fails_closed(self) -> None:
        first, _ = make_frame_bytes(sequence=1)
        second, _ = make_frame_bytes(sequence=2, previous_digest=GENESIS_PREV_DIGEST)
        with self.assertRaises(CcjPrevDigestMismatch):
            parse_ccj_bytes(first + second)

    def test_unsupported_version_fails_closed(self) -> None:
        raw, _ = make_frame_bytes(sequence=1, version=VERSION + 1)
        with self.assertRaises(CcjUnsupportedVersion):
            parse_ccj_bytes(raw)

    def test_unsupported_type_fails_closed(self) -> None:
        raw, _ = make_frame_bytes(sequence=1, frame_type=99)
        with self.assertRaises(CcjUnsupportedType):
            parse_ccj_bytes(raw)

    def test_unknown_header_format_fails_closed(self) -> None:
        raw, _ = make_frame_bytes(sequence=1)
        bad = bytearray(raw)
        bad[7:9] = struct.pack(">H", HEADER_SIZE + 1)
        with self.assertRaises(CcjUnknownHeaderFormat):
            parse_ccj_bytes(bytes(bad))

    def test_payload_digest_mismatch_fails_closed(self) -> None:
        raw, _ = make_frame_bytes(sequence=1)
        bad = bytearray(raw)
        bad[HEADER_SIZE] ^= 0x01
        with self.assertRaises(CcjDigestMismatch):
            parse_ccj_bytes(bytes(bad))

    def test_record_digest_mismatch_fails_closed(self) -> None:
        raw, _ = make_frame_bytes(sequence=1)
        bad = bytearray(raw)
        record_digest_offset = HEADER_SIZE + len(b'{"kind":"mvp01"}') + 32 + len(COMMIT_MARKER)
        bad[record_digest_offset] ^= 0x01
        with self.assertRaises(CcjDigestMismatch):
            parse_ccj_bytes(bytes(bad))


class TestWitnessAckPayloadDomainDispatch(unittest.TestCase):
    def test_dispatch_mapping_is_exact(self) -> None:
        self.assertEqual(len(DOMAIN_PAYLOAD_WITNESS_ACK_V1), 28)
        self.assertEqual(
            DOMAIN_PAYLOAD_WITNESS_ACK_V1, b"IAM2-WITNESS-ACK-PAYLOAD-v1\x00"
        )
        self.assertEqual(
            DOMAIN_PAYLOAD_WITNESS_ACK_V1.hex(),
            "49414d322d5749544e4553532d41434b2d5041594c4f41442d763100",
        )
        self.assertEqual(
            payload_digest_domain(
                version=VERSION, frame_type=FRAME_TYPE_WITNESS_ACK
            ),
            DOMAIN_PAYLOAD_WITNESS_ACK_V1,
        )
        for frame_type in (
            FRAME_TYPE_COMMIT,
            FRAME_TYPE_SERVING_ADMITTED,
            FRAME_TYPE_ACTIVATION_REVOCATION,
        ):
            with self.subTest(frame_type=frame_type):
                self.assertEqual(
                    payload_digest_domain(version=VERSION, frame_type=frame_type),
                    DOMAIN_PAYLOAD,
                )

    def test_dispatch_unknown_version_and_type_fail_closed(self) -> None:
        with self.assertRaises(CcjUnsupportedVersion):
            payload_digest_domain(
                version=VERSION + 1, frame_type=FRAME_TYPE_WITNESS_ACK
            )
        with self.assertRaises(CcjUnsupportedType):
            payload_digest_domain(version=VERSION, frame_type=99)

    def test_witness_ack_uses_independent_domain(self) -> None:
        raw, expected_digest = make_frame_bytes(
            sequence=1, frame_type=FRAME_TYPE_WITNESS_ACK
        )
        frame = parse_ccj_bytes(raw).frames[0]
        self.assertEqual(frame.frame_type, FRAME_TYPE_WITNESS_ACK)
        self.assertEqual(
            frame.payload_digest,
            _digest(DOMAIN_PAYLOAD_WITNESS_ACK_V1, frame.payload),
        )
        self.assertEqual(frame.record_digest, expected_digest)

    def test_witness_ack_with_shared_domain_digest_fails_closed(self) -> None:
        raw, _ = make_frame_bytes(
            sequence=1,
            frame_type=FRAME_TYPE_WITNESS_ACK,
            payload_domain=DOMAIN_PAYLOAD,
        )
        with self.assertRaises(CcjDigestMismatch):
            parse_ccj_bytes(raw)

    def test_commit_keeps_shared_domain(self) -> None:
        raw, _ = make_frame_bytes(sequence=1, frame_type=FRAME_TYPE_COMMIT)
        frame = parse_ccj_bytes(raw).frames[0]
        self.assertEqual(frame.payload_digest, _digest(DOMAIN_PAYLOAD, frame.payload))

        raw_wrong, _ = make_frame_bytes(
            sequence=1,
            frame_type=FRAME_TYPE_COMMIT,
            payload_domain=DOMAIN_PAYLOAD_WITNESS_ACK_V1,
        )
        with self.assertRaises(CcjDigestMismatch):
            parse_ccj_bytes(raw_wrong)

    def test_other_frame_types_keep_shared_domain(self) -> None:
        for frame_type in (
            FRAME_TYPE_SERVING_ADMITTED,
            FRAME_TYPE_ACTIVATION_REVOCATION,
        ):
            with self.subTest(frame_type=frame_type):
                raw, _ = make_frame_bytes(sequence=1, frame_type=frame_type)
                frame = parse_ccj_bytes(raw).frames[0]
                self.assertEqual(
                    frame.payload_digest, _digest(DOMAIN_PAYLOAD, frame.payload)
                )

                raw_wrong, _ = make_frame_bytes(
                    sequence=1,
                    frame_type=frame_type,
                    payload_domain=DOMAIN_PAYLOAD_WITNESS_ACK_V1,
                )
                with self.assertRaises(CcjDigestMismatch):
                    parse_ccj_bytes(raw_wrong)

    def test_payload_envelope_version_does_not_select_domain(self) -> None:
        # The payload-internal envelope version never drives domain choice: a
        # WITNESS_ACK frame whose payload starts with 0x0002 (not an approved
        # envelope version) still parses at the CCJ layer.
        for envelope_prefix in (b"\x00\x01", b"\x00\x02"):
            with self.subTest(envelope_prefix=envelope_prefix):
                raw, _ = make_frame_bytes(
                    sequence=1,
                    frame_type=FRAME_TYPE_WITNESS_ACK,
                    payload=envelope_prefix + b"opaque",
                )
                frame = parse_ccj_bytes(raw).frames[0]
                self.assertEqual(frame.payload[:2], envelope_prefix)


if __name__ == "__main__":
    unittest.main()
