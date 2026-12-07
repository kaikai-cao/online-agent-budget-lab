"""B6-C tests for COMMIT single-frame semantic validation (Stage B).

Positive vectors use the independent 609B golden payload and the B6-B.1 golden
Ed25519 keys, so the JD double-signature verification is real.  Negative
vectors mutate one field at a time and assert a deterministic INVALID code.
No Stage C-F behaviour is exercised here.
"""

from __future__ import annotations

import hashlib
import struct
import unittest
from dataclasses import FrozenInstanceError, replace
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from online_budget.iam_ccj import FRAME_TYPE_COMMIT, VERSION, CcjFrame
from online_budget.iam_commit_payload import CommitPayloadDecodeError
from online_budget.iam_commit_validation import (
    ACTIVATION_CONFIRMATION_INVALID,
    DECISION_ACTOR_BINDING_MISMATCH,
    DECIDER_BINDING_MISMATCH,
    JOINT_DECISION_SCHEMA_INVALID,
    JOINT_DECISION_SIGNATURE_INVALID,
    PAYLOAD_SEMANTIC,
    TRUST_ROOT_SNAPSHOT_MISSING,
    UNSUPPORTED_COMMIT_FRAME,
    CommitValidationFact,
    CommitValidationOutcome,
    CommitValidationStatus,
    validate_commit_frame,
)
from online_budget.iam_joint_decision import (
    DECISION_REJECT,
    DOMAIN_JOINT_DECISION,
    DOMAIN_SIGNATURE,
    verify_joint_decision_v1,
)
from online_budget.iam_witness_key_resolution import VerifiedTrustRootSnapshot

from test_iam_joint_decision import _make_vector, _snapshot

_FIXTURE = (Path(__file__).parent / "fixtures" / "commit_payload_v1" / "valid_payload.bin").read_bytes()

# B6-B.1 golden decider/actor private keys (test-owned, offline).
_GOLDEN_DECIDER_SK = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
_GOLDEN_ACTOR_SK = Ed25519PrivateKey.from_private_bytes(bytes(range(32, 64)))

_GOLDEN_JD_DIGEST = bytes.fromhex(
    "0777c1ba3b1176fb1dee7877cafb5451cb4c2590f8e55bc420b10760c1bfb980"
)


def _tlv(tag: int, value: bytes) -> bytes:
    return struct.pack("B", tag) + struct.pack(">I", len(value)) + value


def _chunks(data: bytes) -> list[tuple[int, bytes]]:
    out: list[tuple[int, bytes]] = []
    pos = 0
    while pos < len(data):
        tag = data[pos]
        length = int.from_bytes(data[pos + 1 : pos + 5], "big")
        out.append((tag, data[pos + 5 : pos + 5 + length]))
        pos += 5 + length
    return out


def _build(chunks: list[tuple[int, bytes]]) -> bytes:
    return b"".join(_tlv(tag, value) for tag, value in chunks)


def _patch_payload(tag: int, value: bytes) -> bytes:
    chunks = _chunks(_FIXTURE)
    for i, (t, _) in enumerate(chunks):
        if t == tag:
            chunks[i] = (tag, value)
            return _build(chunks)
    raise AssertionError(f"tag {tag} not found")


class _StageBBase(unittest.TestCase):
    def setUp(self) -> None:
        anchor, trust_root, _, _ = _make_vector(
            decider_sk=_GOLDEN_DECIDER_SK,
            actor_sk=_GOLDEN_ACTOR_SK,
        )
        self.snapshot = _snapshot(anchor, trust_root)

    def make_frame(self, payload: bytes = _FIXTURE, *, sequence: int = 7) -> CcjFrame:
        return CcjFrame(
            offset=0,
            version=VERSION,
            frame_type=FRAME_TYPE_COMMIT,
            sequence=sequence,
            previous_record_digest=bytes(32),
            header_bytes=b"",
            payload=payload,
            payload_digest=hashlib.sha256(payload).digest(),
            commit_marker=b"CMT\x00END!",
            record_digest=bytes(range(32)),
            frame_signature=bytes(64),
            frame_body_without_signature=b"",
            raw_bytes=b"",
        )

    def assertInvalid(self, outcome: CommitValidationOutcome, code: str) -> None:
        self.assertIs(outcome.status, CommitValidationStatus.INVALID)
        self.assertEqual(outcome.code, code)
        self.assertIsNone(outcome.fact)

    def assertSemanticInvalid(
        self, outcome: CommitValidationOutcome, diagnostic: str, frame: CcjFrame
    ) -> None:
        self.assertIs(outcome.status, CommitValidationStatus.INVALID)
        self.assertEqual(outcome.code, PAYLOAD_SEMANTIC)
        self.assertEqual(outcome.diagnostic_code, diagnostic)
        self.assertIsNone(outcome.fact)
        self.assertEqual(outcome.source_sequence, frame.sequence)

    def build_signed_reject_jd(self) -> bytes:
        """Re-sign the golden JD with decision=REJECT using test-owned keys."""
        jd_chunks = _chunks(_chunks(_FIXTURE)[6][1])
        unsigned = [(t, v) for t, v in jd_chunks if t <= 14]
        for i, (t, _) in enumerate(unsigned):
            if t == 14:
                unsigned[i] = (14, bytes([DECISION_REJECT]))
                break
        else:
            raise AssertionError("JD tag 14 not found")
        unsigned_bytes = _build(unsigned)
        decider_sig = _GOLDEN_DECIDER_SK.sign(DOMAIN_JOINT_DECISION + unsigned_bytes)
        actor_sig = _GOLDEN_ACTOR_SK.sign(
            DOMAIN_SIGNATURE + unsigned_bytes + _tlv(16, decider_sig)
        )
        return unsigned_bytes + _tlv(15, actor_sig) + _tlv(16, decider_sig)


class TestCommitValidationPositive(_StageBBase):
    def test_001_valid_returns_fact(self) -> None:
        frame = self.make_frame()
        outcome = validate_commit_frame(frame, self.snapshot)
        self.assertIs(outcome.status, CommitValidationStatus.VALID)
        self.assertIsNone(outcome.code)
        self.assertIsNone(outcome.diagnostic_code)
        self.assertEqual(outcome.source_sequence, 7)
        self.assertIs(type(outcome.fact), CommitValidationFact)

    def test_002_fact_fields(self) -> None:
        fact = validate_commit_frame(self.make_frame(), self.snapshot).fact
        assert fact is not None
        self.assertEqual(fact.record_digest, bytes(range(32)))
        self.assertEqual(fact.activation_id, "activation-0001")
        self.assertEqual(fact.activation_sequence, 7)
        self.assertEqual(fact.config_version, 42)
        self.assertEqual(
            fact.config_content_identity,
            (bytes(range(0, 32)), bytes(range(32, 64)), bytes(range(64, 96))),
        )
        self.assertEqual(fact.joint_decision_digest, _GOLDEN_JD_DIGEST)
        self.assertEqual(fact.commit_payload.activation_id, "activation-0001")
        self.assertEqual(fact.joint_decision_verification.joint_decision.decision, 1)
        self.assertIs(fact.frame.record_digest, fact.frame.record_digest)

    def test_003_fact_is_frozen(self) -> None:
        fact = validate_commit_frame(self.make_frame(), self.snapshot).fact
        assert fact is not None
        with self.assertRaises(FrozenInstanceError):
            fact.activation_id = "changed"  # type: ignore[misc]

    def test_004_outcome_is_frozen(self) -> None:
        outcome = validate_commit_frame(self.make_frame(), self.snapshot)
        with self.assertRaises(FrozenInstanceError):
            outcome.code = "changed"  # type: ignore[misc]

    def test_005_source_sequence_matches_frame(self) -> None:
        outcome = validate_commit_frame(self.make_frame(sequence=99), self.snapshot)
        self.assertEqual(outcome.source_sequence, 99)
        assert outcome.fact is not None
        self.assertEqual(outcome.fact.frame.sequence, 99)


class TestCommitValidationDispatchAndDecode(unittest.TestCase):
    def setUp(self) -> None:
        anchor, trust_root, _, _ = _make_vector(
            decider_sk=_GOLDEN_DECIDER_SK, actor_sk=_GOLDEN_ACTOR_SK
        )
        self.snapshot = _snapshot(anchor, trust_root)

    def frame(self, **overrides: object) -> CcjFrame:
        base = dict(
            offset=0, version=VERSION, frame_type=FRAME_TYPE_COMMIT, sequence=1,
            previous_record_digest=bytes(32), header_bytes=b"", payload=_FIXTURE,
            payload_digest=bytes(32), commit_marker=b"CMT\x00END!",
            record_digest=bytes(32), frame_signature=bytes(64),
            frame_body_without_signature=b"", raw_bytes=b"",
        )
        base.update(overrides)
        return CcjFrame(**base)  # type: ignore[arg-type]

    def test_001_wrong_version_rejected(self) -> None:
        outcome = validate_commit_frame(self.frame(version=3), self.snapshot)
        self.assertEqual(outcome.status, CommitValidationStatus.INVALID)
        self.assertEqual(outcome.code, UNSUPPORTED_COMMIT_FRAME)

    def test_002_wrong_type_rejected(self) -> None:
        outcome = validate_commit_frame(self.frame(frame_type=2), self.snapshot)
        self.assertEqual(outcome.code, UNSUPPORTED_COMMIT_FRAME)

    def test_003_type3_not_treated_as_commit(self) -> None:
        outcome = validate_commit_frame(self.frame(frame_type=3), self.snapshot)
        self.assertEqual(outcome.code, UNSUPPORTED_COMMIT_FRAME)

    def test_004_decode_error_propagates_structure(self) -> None:
        outcome = validate_commit_frame(self.frame(payload=b""), self.snapshot)
        self.assertEqual(outcome.code, "PAYLOAD_STRUCTURE")

    def test_005_decode_error_propagates_canonical(self) -> None:
        chunks = _chunks(_FIXTURE)
        chunks[0], chunks[1] = chunks[1], chunks[0]
        outcome = validate_commit_frame(self.frame(payload=_build(chunks)), self.snapshot)
        self.assertEqual(outcome.code, "PAYLOAD_CANONICAL")


class TestCommitValidationThreeState(unittest.TestCase):
    def setUp(self) -> None:
        anchor, trust_root, _, _ = _make_vector(
            decider_sk=_GOLDEN_DECIDER_SK, actor_sk=_GOLDEN_ACTOR_SK
        )
        self.snapshot = _snapshot(anchor, trust_root)
        self.frame = CcjFrame(
            offset=0, version=VERSION, frame_type=FRAME_TYPE_COMMIT, sequence=1,
            previous_record_digest=bytes(32), header_bytes=b"", payload=_FIXTURE,
            payload_digest=bytes(32), commit_marker=b"CMT\x00END!",
            record_digest=bytes(32), frame_signature=bytes(64),
            frame_body_without_signature=b"", raw_bytes=b"",
        )

    def test_001_missing_snapshot_is_unknown_not_invalid(self) -> None:
        outcome = validate_commit_frame(self.frame, None)  # type: ignore[arg-type]
        self.assertIs(outcome.status, CommitValidationStatus.UNKNOWN)
        self.assertEqual(outcome.code, TRUST_ROOT_SNAPSHOT_MISSING)
        self.assertIsNone(outcome.fact)

    def test_002_valid_carries_fact(self) -> None:
        outcome = validate_commit_frame(self.frame, self.snapshot)
        self.assertIs(outcome.status, CommitValidationStatus.VALID)
        self.assertIsNotNone(outcome.fact)

    def test_003_invalid_carries_source_sequence(self) -> None:
        bad = replace(self.frame, payload=_patch_payload(13, b"\x09"))
        outcome = validate_commit_frame(bad, self.snapshot)
        self.assertIs(outcome.status, CommitValidationStatus.INVALID)
        self.assertEqual(outcome.source_sequence, self.frame.sequence)

    def test_004_signature_failure_not_unknown(self) -> None:
        # corrupt the embedded JD decider signature (inside tag 7)
        jd_chunks = _chunks(_chunks(_FIXTURE)[6][1])
        bad_jd_sig = bytearray(jd_chunks[-1][1])
        bad_jd_sig[0] ^= 0x01
        jd_chunks[-1] = (16, bytes(bad_jd_sig))
        bad_jd = _build(jd_chunks)
        outcome = validate_commit_frame(
            replace(self.frame, payload=_patch_payload(7, bad_jd)), self.snapshot
        )
        self.assertIs(outcome.status, CommitValidationStatus.INVALID)
        self.assertEqual(outcome.code, JOINT_DECISION_SIGNATURE_INVALID)
        self.assertIsNot(outcome.status, CommitValidationStatus.UNKNOWN)


class TestCommitValidationBindings(_StageBBase):
    def test_001_decided_by_mismatch(self) -> None:
        bad = replace(self.make_frame(), payload=_patch_payload(8, b"other-decider"))
        self.assertInvalid(validate_commit_frame(bad, self.snapshot), DECIDER_BINDING_MISMATCH)

    def test_002_key_id_mismatch(self) -> None:
        bad = replace(self.make_frame(), payload=_patch_payload(9, b"other-key"))
        self.assertInvalid(validate_commit_frame(bad, self.snapshot), DECISION_ACTOR_BINDING_MISMATCH)

    def test_003_activation_id_mismatch_semantic(self) -> None:
        bad = replace(self.make_frame(), payload=_patch_payload(1, b"activation-0002"))
        self.assertInvalid(validate_commit_frame(bad, self.snapshot), PAYLOAD_SEMANTIC)

    def test_004_activation_sequence_mismatch(self) -> None:
        bad = replace(self.make_frame(), payload=_patch_payload(2, struct.pack(">Q", 8)))
        self.assertInvalid(validate_commit_frame(bad, self.snapshot), PAYLOAD_SEMANTIC)

    def test_005_config_version_mismatch(self) -> None:
        bad = replace(self.make_frame(), payload=_patch_payload(3, struct.pack(">Q", 43)))
        self.assertInvalid(validate_commit_frame(bad, self.snapshot), PAYLOAD_SEMANTIC)

    def test_006_service_digest_mismatch(self) -> None:
        bad = replace(self.make_frame(), payload=_patch_payload(4, b"\x00" * 32))
        self.assertInvalid(validate_commit_frame(bad, self.snapshot), PAYLOAD_SEMANTIC)

    def test_007_expiry_mismatch(self) -> None:
        bad = replace(self.make_frame(), payload=_patch_payload(11, struct.pack(">q", 1700000000)))
        self.assertInvalid(validate_commit_frame(bad, self.snapshot), PAYLOAD_SEMANTIC)

    def test_008_durability_invalid_is_decode_error(self) -> None:
        bad = replace(self.make_frame(), payload=_patch_payload(13, b"\x09"))
        outcome = validate_commit_frame(bad, self.snapshot)
        self.assertEqual(outcome.code, "PAYLOAD_FIELD_ENCODING")

    def test_009_not_before_ge_expiry(self) -> None:
        # set not_before (tag 10) after expiry (1.8e9)
        bad = replace(self.make_frame(), payload=_patch_payload(10, struct.pack(">q", 1_900_000_000)))
        self.assertInvalid(validate_commit_frame(bad, self.snapshot), PAYLOAD_SEMANTIC)

    def test_010_config_below_min_base(self) -> None:
        # Build a *validly signed* JD with config_version=0 (< min_base=1) so
        # the failure is the semantic bound, not a signature error. Signing
        # uses test-owned golden keys, never the production encoder.
        domain_jd = b"IAM2-JOINT-DECISION-v1\x00"
        domain_sig = b"IAM2-SIG-v1\x00"
        jd_chunks = _chunks(_chunks(_FIXTURE)[6][1])
        unsigned = [(t, v) for t, v in jd_chunks if t <= 14]
        for i, (t, _) in enumerate(unsigned):
            if t == 5:
                unsigned[i] = (5, struct.pack(">Q", 0))
        unsigned_bytes = _build(unsigned)
        decider_sig = _GOLDEN_DECIDER_SK.sign(domain_jd + unsigned_bytes)
        actor_sig = _GOLDEN_ACTOR_SK.sign(
            domain_sig + unsigned_bytes + _tlv(16, decider_sig)
        )
        signed_jd = unsigned_bytes + _tlv(15, actor_sig) + _tlv(16, decider_sig)
        chunks = _chunks(_FIXTURE)
        for i, (t, _) in enumerate(chunks):
            if t == 3:
                chunks[i] = (3, struct.pack(">Q", 0))
            if t == 7:
                chunks[i] = (7, signed_jd)
        bad = replace(self.make_frame(), payload=_build(chunks))
        self.assertInvalid(validate_commit_frame(bad, self.snapshot), PAYLOAD_SEMANTIC)

    def test_011_executor_config_digest_mismatch(self) -> None:
        # COMMIT tag 5 is changed only; the embedded JD and its signatures stay
        # byte-identical to the golden vector.
        jd_executor_digest = dict(_chunks(_chunks(_FIXTURE)[6][1]))[7]
        bad_digest = b"\xff" * 32
        self.assertNotEqual(bad_digest, jd_executor_digest)
        frame = replace(self.make_frame(), payload=_patch_payload(5, bad_digest))
        outcome = validate_commit_frame(frame, self.snapshot)
        self.assertSemanticInvalid(outcome, "EXECUTOR_CONFIG_DIGEST_MISMATCH", frame)

    def test_012_manifest_digest_mismatch(self) -> None:
        # COMMIT tag 6 is changed only; the embedded JD and its signatures stay
        # byte-identical to the golden vector.
        jd_manifest_digest = dict(_chunks(_chunks(_FIXTURE)[6][1]))[8]
        bad_digest = b"\xff" * 32
        self.assertNotEqual(bad_digest, jd_manifest_digest)
        frame = replace(self.make_frame(), payload=_patch_payload(6, bad_digest))
        outcome = validate_commit_frame(frame, self.snapshot)
        self.assertSemanticInvalid(outcome, "MANIFEST_DIGEST_MISMATCH", frame)

    def test_013_validly_signed_reject_decision(self) -> None:
        signed_reject_jd = self.build_signed_reject_jd()
        verified = verify_joint_decision_v1(signed_reject_jd, self.snapshot)
        self.assertEqual(verified.joint_decision.decision, DECISION_REJECT)
        frame = replace(self.make_frame(), payload=_patch_payload(7, signed_reject_jd))
        outcome = validate_commit_frame(frame, self.snapshot)
        self.assertSemanticInvalid(outcome, "DECISION_NOT_ACTIVATE", frame)


class TestCommitValidationJDSignatureStages(_StageBBase):
    """Verify the verification_stage marker flows into distinct Stage B codes."""

    def _mutate_jd_signature(self, tag: int) -> bytes:
        jd_chunks = _chunks(_chunks(_FIXTURE)[6][1])
        for i, (jt, value) in enumerate(jd_chunks):
            if jt == tag:
                bad = bytearray(value)
                bad[0] ^= 0x01
                jd_chunks[i] = (jt, bytes(bad))
                return _patch_payload(7, _build(jd_chunks))
        raise AssertionError(f"JD tag {tag} not found")

    def test_001_decider_signature_flip(self) -> None:
        bad = replace(self.make_frame(), payload=self._mutate_jd_signature(16))
        self.assertInvalid(validate_commit_frame(bad, self.snapshot), JOINT_DECISION_SIGNATURE_INVALID)

    def test_002_actor_signature_flip(self) -> None:
        bad = replace(self.make_frame(), payload=self._mutate_jd_signature(15))
        self.assertInvalid(validate_commit_frame(bad, self.snapshot), ACTIVATION_CONFIRMATION_INVALID)

    def test_003_jd_schema_corruption(self) -> None:
        # corrupt a UTF-8 byte inside the JD decision_id field (tag 2)
        jd_chunks = _chunks(_chunks(_FIXTURE)[6][1])
        for i, (jt, value) in enumerate(jd_chunks):
            if jt == 2:
                jd_chunks[i] = (jt, b"\xff\xfe")
                break
        bad = replace(self.make_frame(), payload=_patch_payload(7, _build(jd_chunks)))
        self.assertInvalid(validate_commit_frame(bad, self.snapshot), JOINT_DECISION_SCHEMA_INVALID)


class TestCommitValidationBoundaries(_StageBBase):
    def test_001_no_cross_frame_state(self) -> None:
        # Two independent validations of the same frame yield identical results;
        # no index or counter is mutated.
        a = validate_commit_frame(self.make_frame(), self.snapshot)
        b = validate_commit_frame(self.make_frame(), self.snapshot)
        self.assertEqual(a.status, b.status)
        self.assertEqual(a.fact.joint_decision_digest, b.fact.joint_decision_digest)  # type: ignore[union-attr]

    def test_002_no_witness_ack_or_receipt_read(self) -> None:
        # Module exposes no selector / index / receipt APIs.
        import online_budget.iam_commit_validation as mod
        from pathlib import Path as _Path
        code = _Path(mod.__file__).read_text(encoding="utf-8")  # type: ignore[arg-type]
        for forbidden in ("AnchorSelection", "commit_prefix", "witness_ack", "serving_admitted"):
            self.assertNotIn(forbidden, code)
        self.assertNotIn('VALID_COMMIT_PRESENT =', code)
        self.assertNotIn('COMMIT_PRECHECK =', code)


if __name__ == "__main__":
    unittest.main()
