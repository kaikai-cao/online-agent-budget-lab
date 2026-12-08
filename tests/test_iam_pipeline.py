"""I0.2 combination tests for the fail-closed IAM verification pipeline.

All cryptographic vectors are REAL: the 609B COMMIT payload golden fixture,
the B6-B.1 golden decider/actor keys, real Trust Root signatures, real CCJ
Writer signatures and real Witness Receipt Ed25519 signatures.  No new
protocol vector is generated; the only synthetic input is a test-owned
Witness key used to derive a Receipt bound to the golden COMMIT facts.

Scope deliberately tested: orchestration order, status preservation, protocol
blocks and the absence of a false final VALID.  No WITNESS_ACK physical
encoding is invented.
"""

from __future__ import annotations

import hashlib
import shutil
import sqlite3
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from online_budget.canonical import b64encode, canonical_json_bytes, public_key_bytes
from online_budget import iam_commit_index
from online_budget import iam_commit_prefix
from online_budget import iam_commit_validation
from online_budget import iam_commit_anchor
from online_budget import iam_pipeline
from online_budget import iam_witness_receipt_semantics
from online_budget.iam_witness_ack_acceptance import (
    WitnessAckAcceptanceStatus,
    WitnessAckAcceptanceStore,
)
from online_budget.iam_witness_ack_service import verify_and_accept_witness_ack
from online_budget.iam_ccj import (
    COMMIT_MARKER,
    DOMAIN_PAYLOAD,
    DOMAIN_PAYLOAD_WITNESS_ACK_V1,
    DOMAIN_RECORD,
    DOMAIN_SIGNATURE,
    FIRST_SEQUENCE,
    FRAME_OVERHEAD,
    FRAME_TYPE_COMMIT,
    FRAME_TYPE_WITNESS_ACK,
    HEADER_SIZE,
    MAGIC,
    VERSION,
)
from online_budget.iam_commit_payload import decode_commit_payload
from online_budget.iam_commit_prefix import PrefixStatus
from online_budget.iam_joint_decision import verify_joint_decision_v1
from online_budget.iam_trust_root import ALGORITHM_SUITE, BOOTSTRAP_VERSION, DOMAIN_TRUST_ROOT, SCHEMA
from online_budget.iam_commit_anchor import AnchorSelection, AnchorSelectionStatus
from online_budget.iam_witness_receipt import (
    WitnessReceiptFieldError,
    WitnessReceiptV2,
    build_unsigned_bytes,
    encode_receipt_v2,
)
from online_budget.iam_witness_key_resolution import (
    VerifiedTrustRootRequiredError,
    WitnessIdentityMismatchError,
    WitnessIdentityNotFoundError,
    WitnessKeyBindingError,
    WitnessKeyEncodingError,
    WitnessKeyNotFoundError,
    WitnessKeyPurposeError,
)
from online_budget.iam_witness_receipt_verifier import (
    WitnessReceiptPublicKeyError,
    WitnessReceiptSignatureError,
)
from online_budget.iam_pipeline import (
    ACK_STAGE_COUNTER_MIRROR,
    ACK_STAGE_DECODE,
    ACK_STAGE_DIGEST_MIRROR,
    ACK_STAGE_WITNESS_ID_MIRROR,
    ACK_STAGE_WITNESS_KEY_RESOLUTION,
    BLOCK_REASON_WITNESS_ACK_ENCODING_UNFROZEN,
    PipelineStatus,
    STAGE_ANCHOR_SELECTION,
    STAGE_CCJ_PARSE,
    STAGE_COMMIT_INDEX,
    STAGE_COMMIT_PREFIX,
    STAGE_COMMIT_VALIDATION,
    STAGE_RECEIPT_BINDING,
    STAGE_RECEIPT_DECODE,
    STAGE_RECEIPT_VERIFICATION,
    STAGE_TRUST_ROOT_SNAPSHOT,
    STAGE_WITNESS_ACK_EXTRACTION,
    STAGE_WRITER_SIGNATURES,
    VerifiedWitnessAckCandidate,
    WitnessAckValidationStatus,
    verify_iam_pipeline,
    verify_witness_ack_candidate,
)

_HEADER = struct.Struct(">4sHBHIQ32sI")
_FIXTURE_DIR = Path(__file__).parent / "fixtures"
_COMMIT_PAYLOAD = (_FIXTURE_DIR / "commit_payload_v1" / "valid_payload.bin").read_bytes()
_RECEIPT_GOLDEN = (_FIXTURE_DIR / "witness_receipt_v2" / "valid_v2.bin").read_bytes()
_RECEIPT_AUTHORITATIVE_PK = bytes.fromhex(
    "ebc198b8b8bfae7723278c3b31629f29de72829797ccc8c2ccce6d9436a4cff2"
)

NOW = 1_700_000_000
EPOCH = 10
NB = NOW - 1000
EXP = NOW + 1000
FAR = 2**64 - 1

_DECIDER_SK = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
_ACTOR_SK = Ed25519PrivateKey.from_private_bytes(bytes(range(32, 64)))

BLOCKED = PipelineStatus.BLOCKED_PENDING_PROTOCOL_AUTHORIZATION


def _digest(domain: bytes, value: bytes) -> bytes:
    return hashlib.sha256(domain + value).digest()


def _identity(witness_key: str) -> dict:
    return {
        "witness_id": witness_key,
        "display_name": "label",
        "not_before": NB,
        "expiry": EXP,
        "revoked": False,
        "revocation_epoch": FAR,
    }


def _key_record(purpose: str, public_key: str, identity_field: str | None = None) -> dict:
    record = {
        "public_key": public_key,
        "key_purpose": purpose,
        "not_before": NB,
        "expiry": EXP,
        "revoked": False,
        "revocation_epoch": FAR,
    }
    if identity_field is not None:
        record[identity_field] = {
            "decider_id": "decider-1",
            "actor_id": "actor-1",
            "writer_id": "wrt-1",
        }[identity_field]
    return record


def _pk_b64(sk: Ed25519PrivateKey) -> str:
    return b64encode(public_key_bytes(sk.public_key()))


def _make_trust_root(
    *,
    witness_sk: Ed25519PrivateKey | None = None,
    witness_public_key: bytes | None = None,
    tamper_root_signature: bool = False,
    witness_id: str = "wid-1",
    external_witness_id: str = "ext-1",
    witness_key_id: str = "wit-1",
    witness_keys_key_id: str | None = None,
    broken_external_entry: bool = False,
    witness_key_purpose: str = "witness_receipt",
    decider_public_key_b64: str | None = None,
):
    """Build (anchor, trust_root) with real root signature and all tables."""
    root_sk = Ed25519PrivateKey.generate()
    root_raw = public_key_bytes(root_sk.public_key())
    key_digest = _digest(DOMAIN_TRUST_ROOT, root_raw)
    writer_sk = Ed25519PrivateKey.generate()
    w_sk = witness_sk or Ed25519PrivateKey.generate()
    w_pk = witness_public_key if witness_public_key is not None else public_key_bytes(w_sk.public_key())

    unsigned = {
        "schema": SCHEMA,
        "deployment_id": "dep-pipeline",
        "root_key_digest": "sha256:" + key_digest.hex(),
        "root_cert_digest": "",
        "min_base": 1,
        "algorithm_suite": ALGORITHM_SUITE,
        "witness_identity": {witness_id: _identity(witness_id)},
        "decider_keys": {
            "dec-1": _key_record(
                "decision",
                decider_public_key_b64 or _pk_b64(_DECIDER_SK),
                "decider_id",
            )
        },
        "actor_keys": {
            "act-1": _key_record("activation_confirmation", _pk_b64(_ACTOR_SK), "actor_id")
        },
        "writer_key_id": "wrt-1",
        "writer_keys": {
            "wrt-1": _key_record("writer_frame", _pk_b64(writer_sk), "writer_id")
        },
        "witness_keys": {
            witness_id: {
                (witness_keys_key_id or witness_key_id): _key_record(
                    witness_key_purpose, b64encode(w_pk)
                )
            }
        },
        "external_witness_map": {
            external_witness_id: (
                {"display_name": "structurally broken"}
                if broken_external_entry
                else {"witness_id": witness_id}
            )
        },
        "trust_root_version": 3,
    }
    assert len(unsigned) == 14
    signing_input = DOMAIN_TRUST_ROOT + canonical_json_bytes(unsigned)
    signature = bytes(64) if tamper_root_signature else root_sk.sign(signing_input)
    trust_root = dict(unsigned)
    trust_root["trust_root_signature"] = b64encode(signature)
    root_digest = _digest(DOMAIN_TRUST_ROOT, canonical_json_bytes(unsigned))
    anchor = {
        "bootstrap_version": BOOTSTRAP_VERSION,
        "deployment_id_expected": "dep-pipeline",
        "root_public_key": root_raw,
        "root_key_digest_expected": key_digest,
        "bootstrap_root_digest": root_digest,
        "current_trust_root_digest": root_digest,
        "algorithm_suite_expected": ALGORITHM_SUITE,
        "bootstrap_epoch": 1,
    }
    return anchor, trust_root, writer_sk, w_sk


def _assemble_frame(
    *,
    sequence: int,
    frame_type: int,
    previous_digest: bytes,
    payload: bytes,
    writer_sk: Ed25519PrivateKey,
    tamper_signature: bool = False,
):
    header = _HEADER.pack(
        MAGIC,
        VERSION,
        frame_type,
        HEADER_SIZE,
        FRAME_OVERHEAD + len(payload),
        sequence,
        previous_digest,
        len(payload),
    )
    payload_domain = (
        DOMAIN_PAYLOAD_WITNESS_ACK_V1
        if frame_type == FRAME_TYPE_WITNESS_ACK
        else DOMAIN_PAYLOAD
    )
    payload_digest = _digest(payload_domain, payload)
    core = header + payload + payload_digest + COMMIT_MARKER
    record_digest = _digest(DOMAIN_RECORD, core)
    body = core + record_digest
    sig = bytes(64) if tamper_signature else writer_sk.sign(DOMAIN_SIGNATURE + body)
    return body + sig, record_digest


def _make_ccj(writer_sk: Ed25519PrivateKey, *, tamper_writer: bool = False):
    frame1, digest1 = _assemble_frame(
        sequence=FIRST_SEQUENCE,
        frame_type=FRAME_TYPE_COMMIT,
        previous_digest=bytes(32),
        payload=_COMMIT_PAYLOAD,
        writer_sk=writer_sk,
        tamper_signature=tamper_writer,
    )
    frame2, _ = _assemble_frame(
        sequence=FIRST_SEQUENCE + 1,
        frame_type=FRAME_TYPE_WITNESS_ACK,
        previous_digest=digest1,
        payload=b'{"opaque":"witness_ack_payload_not_a_receipt"}',
        writer_sk=writer_sk,
        tamper_signature=tamper_writer,
    )
    return frame1 + frame2, digest1


def _make_receipt(
    witness_sk: Ed25519PrivateKey,
    *,
    record_digest: bytes,
    jd_digest: bytes,
    activation_id: str,
    activation_sequence: int,
    config_version: int,
) -> bytes:
    fields = {
        "witness_receipt_version": 2,
        "witness_id": "wid-1",
        "external_witness_id": "ext-1",
        "witness_key_id": "wit-1",
        "activation_id": activation_id,
        "activation_sequence": activation_sequence,
        "config_version": config_version,
        "witness_counter": 1001,
        "commit_record_digest": record_digest,
        "joint_decision_digest": jd_digest,
        "witness_decision": 1,
    }
    probe = WitnessReceiptV2(**fields, witness_signature=bytes(64))
    fields["witness_signature"] = witness_sk.sign(
        b"IAM2-WITNESS-RECEIPT-v2\x00" + build_unsigned_bytes(probe)
    )
    return encode_receipt_v2(WitnessReceiptV2(**fields))


# --- I1.1-B: real WITNESS_ACK Envelope v1 vectors ------------------------------
#
# The envelope is built from the frozen §4.2 layout; the Receipt v2 inside it
# is signed by a real Ed25519 witness key and bound to the real COMMIT frame
# produced by the fixture payload.  No mock is used on the success path.


def _tlv(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + len(value).to_bytes(4, "big") + value


def _ack_envelope_payload(
    receipt_bytes: bytes,
    *,
    record_digest: bytes,
    version: int = 1,
    external_witness_id: bytes = b"ext-1",
    witness_counter: int = 1001,
    trailing: bytes = b"",
) -> bytes:
    mirrors = (
        _tlv(20, external_witness_id)
        + _tlv(21, witness_counter.to_bytes(8, "big"))
        + _tlv(22, record_digest)
    )
    return (
        version.to_bytes(2, "big")
        + len(receipt_bytes).to_bytes(4, "big")
        + receipt_bytes
        + mirrors
        + trailing
    )


def _build_valid_ack_chain(
    anchor,
    trust_root,
    writer_sk: Ed25519PrivateKey,
    witness_sk: Ed25519PrivateKey,
    *,
    receipt_signing_sk: Ed25519PrivateKey | None = None,
    jd_trust_root=None,
):
    """Build (ccj, commit_digest, receipt_bytes, ack_payload, f1, f2, ack_digest).

    ``jd_trust_root`` lets a caller derive the JointDecision digest under a
    different (correct-signer) Trust Root while the CCJ frames are signed by
    ``writer_sk`` of ``trust_root`` -- used only for the "prior COMMIT
    INVALID" vector.
    """
    from online_budget.iam_witness_key_resolution import (
        create_verified_trust_root_snapshot,
    )

    payload = decode_commit_payload(_COMMIT_PAYLOAD)
    snapshot = create_verified_trust_root_snapshot(
        anchor, trust_root, current_time=NOW, current_epoch=EPOCH
    )
    jd_snapshot = snapshot
    if jd_trust_root is not None:
        jd_anchor, jd_root_value = jd_trust_root
        jd_snapshot = create_verified_trust_root_snapshot(
            jd_anchor, jd_root_value, current_time=NOW, current_epoch=EPOCH
        )
    jd = verify_joint_decision_v1(payload.joint_decision_bytes, jd_snapshot)

    commit_frame, commit_digest = _assemble_frame(
        sequence=FIRST_SEQUENCE,
        frame_type=FRAME_TYPE_COMMIT,
        previous_digest=bytes(32),
        payload=_COMMIT_PAYLOAD,
        writer_sk=writer_sk,
    )
    receipt_bytes = _make_receipt(
        receipt_signing_sk or witness_sk,
        record_digest=commit_digest,
        jd_digest=jd.joint_decision_digest,
        activation_id=payload.activation_id,
        activation_sequence=payload.activation_sequence,
        config_version=payload.config_version,
    )
    ack_payload = _ack_envelope_payload(receipt_bytes, record_digest=commit_digest)
    ack_frame, ack_digest = _assemble_frame(
        sequence=FIRST_SEQUENCE + 1,
        frame_type=FRAME_TYPE_WITNESS_ACK,
        previous_digest=commit_digest,
        payload=ack_payload,
        writer_sk=writer_sk,
    )
    return (
        commit_frame + ack_frame,
        commit_digest,
        receipt_bytes,
        ack_payload,
        commit_frame,
        ack_frame,
        ack_digest,
    )


class _WitnessAckBase(unittest.TestCase):
    def setUp(self) -> None:
        self._configure()

    def _configure(self, **trust_root_kwargs) -> None:
        (
            self.anchor,
            self.trust_root,
            self.writer_sk,
            self.witness_sk,
        ) = _make_trust_root(**trust_root_kwargs)
        (
            self.ccj_bytes,
            self.commit_record_digest,
            self.receipt_bytes,
            self.ack_payload,
            self.commit_frame,
            self.ack_frame,
            self.ack_record_digest,
        ) = _build_valid_ack_chain(
            self.anchor, self.trust_root, self.writer_sk, self.witness_sk
        )

    def verify(self, **overrides) -> iam_pipeline.WitnessAckValidationResult:
        params = {
            "ccj_bytes": self.ccj_bytes,
            "target_ack_sequence": FIRST_SEQUENCE + 1,
            "anchor": self.anchor,
            "trust_root": self.trust_root,
            "current_time": NOW,
            "current_epoch": EPOCH,
        }
        params.update(overrides)
        return verify_witness_ack_candidate(**params)

    def rebuild_ccj(self, ack_payload: bytes) -> bytes:
        frame, _ = _assemble_frame(
            sequence=FIRST_SEQUENCE + 1,
            frame_type=FRAME_TYPE_WITNESS_ACK,
            previous_digest=self.commit_record_digest,
            payload=ack_payload,
            writer_sk=self.writer_sk,
        )
        return self.commit_frame + frame

    @staticmethod
    def stage(result: iam_pipeline.WitnessAckValidationResult, name: str):
        for item in result.stages:
            if item.stage == name:
                return item
        raise AssertionError("missing stage: %s" % name)

    def assert_no_candidate(self, result: iam_pipeline.WitnessAckValidationResult) -> None:
        self.assertIsNone(result.candidate)
        self.assertIsNot(result.status, WitnessAckValidationStatus.VALID)


class TestWitnessAckCandidateHappyPath(_WitnessAckBase):
    def test_real_chain_returns_candidate(self) -> None:
        result = self.verify()
        self.assertIs(result.status, WitnessAckValidationStatus.VALID)
        candidate = result.candidate
        self.assertIsInstance(candidate, VerifiedWitnessAckCandidate)
        assert candidate is not None
        self.assertEqual(candidate.target_ack_sequence, FIRST_SEQUENCE + 1)
        self.assertEqual(candidate.envelope.receipt_bytes, self.receipt_bytes)
        self.assertEqual(
            candidate.envelope.mirror_confirmed_record_digest,
            self.commit_record_digest,
        )
        self.assertEqual(
            candidate.receipt_evidence.verification.receipt.witness_id, "wid-1"
        )
        self.assertEqual(
            candidate.anchor_selection.dependency_sequence, FIRST_SEQUENCE + 1
        )
        self.assertEqual(candidate.anchor_selection.selection_state, "SELECTED")
        self.assertEqual(candidate.anchor_selection.anchor.commit_sequence, 1)
        self.assertEqual(
            candidate.receipt_binding.commit_record_digest, self.commit_record_digest
        )

    def test_all_nine_steps_are_valid(self) -> None:
        result = self.verify()
        for name in (
            STAGE_CCJ_PARSE,
            STAGE_WRITER_SIGNATURES,
            ACK_STAGE_DECODE,
            STAGE_TRUST_ROOT_SNAPSHOT,
            ACK_STAGE_WITNESS_KEY_RESOLUTION,
            STAGE_RECEIPT_VERIFICATION,
            STAGE_COMMIT_VALIDATION,
            STAGE_COMMIT_PREFIX,
            STAGE_COMMIT_INDEX,
            STAGE_ANCHOR_SELECTION,
            STAGE_RECEIPT_BINDING,
            ACK_STAGE_DIGEST_MIRROR,
            ACK_STAGE_WITNESS_ID_MIRROR,
            ACK_STAGE_COUNTER_MIRROR,
        ):
            with self.subTest(stage=name):
                self.assertIs(self.stage(result, name).status, PipelineStatus.VALID)

    def test_candidate_requires_no_counter_or_authorization_fact(self) -> None:
        result = self.verify()
        assert result.candidate is not None
        self.assertFalse(hasattr(result.candidate, "counter_advanced"))
        self.assertFalse(hasattr(result.candidate, "authorized"))


class TestWitnessAckCcjAndWriter(_WitnessAckBase):
    def test_payload_digest_error_is_invalid(self) -> None:
        bad = bytearray(self.ccj_bytes)
        bad[HEADER_SIZE] ^= 0x01
        result = self.verify(ccj_bytes=bytes(bad))
        self.assertIs(result.status, WitnessAckValidationStatus.INVALID)
        self.assertIs(self.stage(result, STAGE_CCJ_PARSE).status, PipelineStatus.INVALID)
        self.assert_no_candidate(result)

    def test_previous_digest_error_is_invalid(self) -> None:
        frame, _ = _assemble_frame(
            sequence=FIRST_SEQUENCE + 1,
            frame_type=FRAME_TYPE_WITNESS_ACK,
            previous_digest=bytes(32),
            payload=self.ack_payload,
            writer_sk=self.writer_sk,
        )
        result = self.verify(ccj_bytes=self.commit_frame + frame)
        self.assertIs(result.status, WitnessAckValidationStatus.INVALID)
        self.assertIs(self.stage(result, STAGE_CCJ_PARSE).status, PipelineStatus.INVALID)
        self.assert_no_candidate(result)

    def test_sequence_gap_is_invalid(self) -> None:
        frame, _ = _assemble_frame(
            sequence=FIRST_SEQUENCE + 2,
            frame_type=FRAME_TYPE_WITNESS_ACK,
            previous_digest=self.commit_record_digest,
            payload=self.ack_payload,
            writer_sk=self.writer_sk,
        )
        result = self.verify(ccj_bytes=self.commit_frame + frame)
        self.assertIs(result.status, WitnessAckValidationStatus.INVALID)
        self.assert_no_candidate(result)

    def test_writer_signature_invalid(self) -> None:
        frame, _ = _assemble_frame(
            sequence=FIRST_SEQUENCE + 1,
            frame_type=FRAME_TYPE_WITNESS_ACK,
            previous_digest=self.commit_record_digest,
            payload=self.ack_payload,
            writer_sk=self.writer_sk,
            tamper_signature=True,
        )
        result = self.verify(ccj_bytes=self.commit_frame + frame)
        self.assertIs(result.status, WitnessAckValidationStatus.INVALID)
        self.assertIs(
            self.stage(result, STAGE_WRITER_SIGNATURES).status, PipelineStatus.INVALID
        )
        self.assert_no_candidate(result)


class TestWitnessAckEnvelopeFailures(_WitnessAckBase):
    def test_unknown_envelope_version_is_invalid(self) -> None:
        payload = _ack_envelope_payload(
            self.receipt_bytes,
            record_digest=self.commit_record_digest,
            version=2,
        )
        result = self.verify(ccj_bytes=self.rebuild_ccj(payload))
        self.assertIs(result.status, WitnessAckValidationStatus.INVALID)
        self.assertIs(self.stage(result, ACK_STAGE_DECODE).status, PipelineStatus.INVALID)
        self.assert_no_candidate(result)

    def test_truncated_envelope_is_invalid(self) -> None:
        result = self.verify(ccj_bytes=self.rebuild_ccj(self.ack_payload[:-1]))
        self.assertIs(result.status, WitnessAckValidationStatus.INVALID)
        self.assertIs(self.stage(result, ACK_STAGE_DECODE).status, PipelineStatus.INVALID)
        self.assert_no_candidate(result)

    def test_unknown_mirror_tag_is_invalid(self) -> None:
        mirrors = (
            _tlv(23, b"ext-1")
            + _tlv(21, (1001).to_bytes(8, "big"))
            + _tlv(22, self.commit_record_digest)
        )
        payload = (
            (1).to_bytes(2, "big")
            + len(self.receipt_bytes).to_bytes(4, "big")
            + self.receipt_bytes
            + mirrors
        )
        result = self.verify(ccj_bytes=self.rebuild_ccj(payload))
        self.assertIs(result.status, WitnessAckValidationStatus.INVALID)
        self.assertIs(self.stage(result, ACK_STAGE_DECODE).status, PipelineStatus.INVALID)
        self.assert_no_candidate(result)


class TestWitnessAckTrustAndSignature(_WitnessAckBase):
    def test_identity_not_found_maps_to_unknown(self) -> None:
        self._configure(external_witness_id="ext-other")
        result = self.verify()
        self.assertIs(result.status, WitnessAckValidationStatus.UNKNOWN)
        self.assertIs(
            self.stage(result, ACK_STAGE_WITNESS_KEY_RESOLUTION).status,
            PipelineStatus.UNKNOWN,
        )
        self.assert_no_candidate(result)

    def test_key_not_found_maps_to_unknown(self) -> None:
        self._configure(witness_keys_key_id="wk-other")
        result = self.verify()
        self.assertIs(result.status, WitnessAckValidationStatus.UNKNOWN)
        self.assert_no_candidate(result)

    def test_key_purpose_error_maps_to_invalid(self) -> None:
        # Real-path unreachable: Trust Root validation only admits
        # key_purpose == "witness_receipt", so the resolver-level purpose
        # error is exercised through the frozen taxonomy (same convention as
        # the existing pipeline taxonomy-only tests).  It must never authorize.
        from online_budget.iam_witness_key_resolution import WitnessKeyPurposeError

        exc = WitnessKeyPurposeError("bad purpose")
        self.assertIs(
            iam_pipeline._receipt_verification_status(exc), PipelineStatus.INVALID
        )
        self.assertEqual(
            iam_pipeline._ack_receipt_stage(exc), ACK_STAGE_WITNESS_KEY_RESOLUTION
        )

    def test_receipt_signature_invalid(self) -> None:
        other_sk = Ed25519PrivateKey.generate()
        ccj, _, _, _, _, _, _ = _build_valid_ack_chain(
            self.anchor,
            self.trust_root,
            self.writer_sk,
            self.witness_sk,
            receipt_signing_sk=other_sk,
        )
        result = self.verify(ccj_bytes=ccj)
        self.assertIs(result.status, WitnessAckValidationStatus.INVALID)
        self.assertIs(
            self.stage(result, STAGE_RECEIPT_VERIFICATION).status,
            PipelineStatus.INVALID,
        )
        self.assert_no_candidate(result)


class TestWitnessAckAnchorFailures(_WitnessAckBase):
    def test_missing_prior_commit_maps_to_unknown(self) -> None:
        ack_only, _ = _assemble_frame(
            sequence=FIRST_SEQUENCE,
            frame_type=FRAME_TYPE_WITNESS_ACK,
            previous_digest=bytes(32),
            payload=self.ack_payload,
            writer_sk=self.writer_sk,
        )
        result = self.verify(ccj_bytes=ack_only, target_ack_sequence=FIRST_SEQUENCE)
        self.assertIs(result.status, WitnessAckValidationStatus.UNKNOWN)
        anchor_stage = self.stage(result, STAGE_ANCHOR_SELECTION)
        self.assertEqual(anchor_stage.raw_status, "MISSING")
        self.assert_no_candidate(result)

    def test_future_commit_cannot_be_anchor(self) -> None:
        # ACK at sequence 1, COMMIT only at sequence 2 -> FUTURE, BLOCKED.
        ack_frame, ack_digest = _assemble_frame(
            sequence=FIRST_SEQUENCE,
            frame_type=FRAME_TYPE_WITNESS_ACK,
            previous_digest=bytes(32),
            payload=self.ack_payload,
            writer_sk=self.writer_sk,
        )
        future_commit, _ = _assemble_frame(
            sequence=FIRST_SEQUENCE + 1,
            frame_type=FRAME_TYPE_COMMIT,
            previous_digest=ack_digest,
            payload=_COMMIT_PAYLOAD,
            writer_sk=self.writer_sk,
        )
        result = self.verify(
            ccj_bytes=ack_frame + future_commit,
            target_ack_sequence=FIRST_SEQUENCE,
        )
        self.assertIs(result.status, WitnessAckValidationStatus.BLOCKED)
        anchor_stage = self.stage(result, STAGE_ANCHOR_SELECTION)
        self.assertEqual(anchor_stage.raw_status, "FUTURE")
        self.assert_no_candidate(result)

    def test_invalid_prior_commit_is_invalid(self) -> None:
        # A properly signed Trust Root whose decider key does not match the
        # JointDecision makes the prior COMMIT deterministically INVALID.
        # Frames are signed by the variant root's own writer key; only the
        # JointDecision digest is derived under the original root.
        wrong_decider = Ed25519PrivateKey.generate()
        anchor, trust_root, writer_sk, witness_sk = _make_trust_root(
            decider_public_key_b64=_pk_b64(wrong_decider)
        )
        ccj, _, _, _, _, _, _ = _build_valid_ack_chain(
            anchor,
            trust_root,
            writer_sk,
            witness_sk,
            jd_trust_root=(self.anchor, self.trust_root),
        )
        result = self.verify(
            ccj_bytes=ccj, anchor=anchor, trust_root=trust_root
        )
        self.assertIs(result.status, WitnessAckValidationStatus.INVALID)
        self.assertIs(
            self.stage(result, STAGE_COMMIT_VALIDATION).status,
            PipelineStatus.INVALID,
        )
        # The prior prefix fails first; the anchor stage is never reached.
        self.assertIsNone(self.stage(result, STAGE_ANCHOR_SELECTION).status)
        self.assert_no_candidate(result)

    def test_ambiguous_anchor_is_blocked(self) -> None:
        selection = AnchorSelection(
            invariant_violation=False,
            prefix_status=PrefixStatus.PREFIX_VALID,
            prefix_error_sources=(),
            unknown=False,
            unknown_code=None,
            status=AnchorSelectionStatus.AMBIGUOUS,
            anchor=None,
            dependency_sequence=FIRST_SEQUENCE + 2,
            candidate_sequences=(1, 2),
            candidate_count=2,
        )
        with patch.object(
            iam_commit_anchor, "select_validated_commit_anchor", return_value=selection
        ):
            result = self.verify()
        self.assertIs(result.status, WitnessAckValidationStatus.BLOCKED)
        self.assertEqual(
            self.stage(result, STAGE_ANCHOR_SELECTION).raw_status, "AMBIGUOUS"
        )
        self.assert_no_candidate(result)

    def test_internal_invariant_violation_is_blocked(self) -> None:
        selection = AnchorSelection(
            invariant_violation=True,
            prefix_status=PrefixStatus.PREFIX_VALID,
            prefix_error_sources=(),
            unknown=False,
            unknown_code=None,
            status=AnchorSelectionStatus.MISSING,
            anchor=None,
            dependency_sequence=FIRST_SEQUENCE + 1,
            candidate_sequences=(),
            candidate_count=0,
        )
        with patch.object(
            iam_commit_anchor, "select_validated_commit_anchor", return_value=selection
        ):
            result = self.verify()
        self.assertIs(result.status, WitnessAckValidationStatus.BLOCKED)
        self.assertEqual(
            self.stage(result, STAGE_ANCHOR_SELECTION).raw_status,
            "INVARIANT_VIOLATION",
        )
        self.assert_no_candidate(result)


class TestWitnessAckMirrorFailures(_WitnessAckBase):
    def test_digest_mirror_mismatch_is_invalid(self) -> None:
        tampered = bytearray(self.commit_record_digest)
        tampered[0] ^= 0x01
        payload = _ack_envelope_payload(
            self.receipt_bytes, record_digest=bytes(tampered)
        )
        result = self.verify(ccj_bytes=self.rebuild_ccj(payload))
        self.assertIs(result.status, WitnessAckValidationStatus.INVALID)
        self.assertIs(
            self.stage(result, ACK_STAGE_DIGEST_MIRROR).status, PipelineStatus.INVALID
        )
        self.assert_no_candidate(result)

    def test_witness_id_mirror_mismatch_is_invalid(self) -> None:
        payload = _ack_envelope_payload(
            self.receipt_bytes,
            record_digest=self.commit_record_digest,
            external_witness_id=b"ext-2",
        )
        result = self.verify(ccj_bytes=self.rebuild_ccj(payload))
        self.assertIs(result.status, WitnessAckValidationStatus.INVALID)
        self.assertIs(
            self.stage(result, ACK_STAGE_WITNESS_ID_MIRROR).status,
            PipelineStatus.INVALID,
        )
        self.assert_no_candidate(result)

    def test_counter_mirror_mismatch_is_invalid(self) -> None:
        payload = _ack_envelope_payload(
            self.receipt_bytes,
            record_digest=self.commit_record_digest,
            witness_counter=1002,
        )
        result = self.verify(ccj_bytes=self.rebuild_ccj(payload))
        self.assertIs(result.status, WitnessAckValidationStatus.INVALID)
        self.assertIs(
            self.stage(result, ACK_STAGE_COUNTER_MIRROR).status, PipelineStatus.INVALID
        )
        self.assert_no_candidate(result)


class TestWitnessAckCommitPrefixScope(_WitnessAckBase):
    """I1.1-B-R1: prior/future COMMIT isolation and final-status consistency."""

    def _append_future_commit(self, *, payload: bytes) -> bytes:
        frame, _ = _assemble_frame(
            sequence=FIRST_SEQUENCE + 2,
            frame_type=FRAME_TYPE_COMMIT,
            previous_digest=self.ack_record_digest,
            payload=payload,
            writer_sk=self.writer_sk,
        )
        return self.ccj_bytes + frame

    def test_invalid_future_commit_does_not_degrade_valid_ack(self) -> None:  # T1
        # Real CCJ + real Writer signature + real Receipt; the future COMMIT is
        # genuinely writer-signed but carries an undecodable COMMIT payload, so
        # its own commit validation is deterministically INVALID.
        result = self.verify(ccj_bytes=self._append_future_commit(payload=b""))

        self.assertIs(result.status, WitnessAckValidationStatus.VALID)
        self.assertIsNotNone(result.candidate)
        self.assertIs(
            self.stage(result, STAGE_COMMIT_VALIDATION).status, PipelineStatus.VALID
        )
        self.assertEqual(len(result.future_commit_outcomes), 1)
        self.assertIs(
            result.future_commit_outcomes[0].status,
            iam_commit_validation.CommitValidationStatus.INVALID,
        )
        self.assertEqual(
            [outcome.source_sequence for outcome in result.commit_outcomes],
            [FIRST_SEQUENCE],
        )
        self.assertEqual(
            result.anchor_selection.anchor.commit_sequence, FIRST_SEQUENCE
        )

    def test_valid_future_commit_is_diagnostic_only(self) -> None:  # T2
        result = self.verify(
            ccj_bytes=self._append_future_commit(payload=_COMMIT_PAYLOAD)
        )
        self.assertIs(result.status, WitnessAckValidationStatus.VALID)
        self.assertIsNotNone(result.candidate)
        self.assertEqual(len(result.future_commit_outcomes), 1)
        self.assertIs(
            result.future_commit_outcomes[0].status,
            iam_commit_validation.CommitValidationStatus.VALID,
        )
        self.assertEqual(
            [outcome.source_sequence for outcome in result.commit_outcomes],
            [FIRST_SEQUENCE],
        )
        # The future COMMIT never becomes the anchor.
        self.assertEqual(
            result.anchor_selection.anchor.commit_sequence, FIRST_SEQUENCE
        )

    def test_prior_unknown_blocks_candidate(self) -> None:  # T5
        fake = iam_commit_validation.CommitValidationOutcome(
            status=iam_commit_validation.CommitValidationStatus.UNKNOWN,
            source_sequence=FIRST_SEQUENCE,
            fact=None,
            code="TRUST_ROOT_SNAPSHOT_MISSING",
            diagnostic_code=None,
        )
        with patch.object(
            iam_commit_validation, "validate_commit_frame", return_value=fake
        ):
            result = self.verify()
        self.assertIs(result.status, WitnessAckValidationStatus.UNKNOWN)
        self.assertIs(
            self.stage(result, STAGE_COMMIT_VALIDATION).status, PipelineStatus.UNKNOWN
        )
        self.assert_no_candidate(result)

    def test_invalid_prior_not_masked_by_valid_future_commit(self) -> None:  # T4
        ccj = self._append_future_commit(payload=_COMMIT_PAYLOAD)
        real_validate = iam_commit_validation.validate_commit_frame
        invalid_prior = iam_commit_validation.CommitValidationOutcome(
            status=iam_commit_validation.CommitValidationStatus.INVALID,
            source_sequence=FIRST_SEQUENCE,
            fact=None,
            code="PAYLOAD_SEMANTIC",
            diagnostic_code=None,
        )

        def side_effect(frame, snapshot):
            if frame.sequence == FIRST_SEQUENCE:
                return invalid_prior
            return real_validate(frame, snapshot)

        with patch.object(
            iam_commit_validation, "validate_commit_frame", side_effect=side_effect
        ):
            result = self.verify(ccj_bytes=ccj)
        self.assertIs(result.status, WitnessAckValidationStatus.INVALID)
        self.assertEqual(
            self.stage(result, STAGE_COMMIT_VALIDATION).raw_status, "INVALID"
        )
        self.assertEqual(len(result.commit_outcomes), 1)
        self.assert_no_candidate(result)

    def test_required_stage_failure_never_returns_valid(self) -> None:  # T7
        tampered = bytearray(self.ccj_bytes)
        tampered[HEADER_SIZE] ^= 0x01
        vectors = (
            self.verify(ccj_bytes=bytes(tampered)),
            self.verify(ccj_bytes=self.rebuild_ccj(self.ack_payload[:-1])),
            self.verify(target_ack_sequence=99),
            self.verify(target_ack_sequence=FIRST_SEQUENCE),
        )
        for result in vectors:
            with self.subTest(status=result.status):
                self.assertIsNot(result.status, WitnessAckValidationStatus.VALID)
                self.assertIsNone(result.candidate)

    def test_valid_result_requires_all_required_stages_valid(self) -> None:  # T8
        result = self.verify()
        self.assertIs(result.status, WitnessAckValidationStatus.VALID)
        self.assertIsNotNone(result.candidate)
        executed = [stage for stage in result.stages if stage.status is not None]
        self.assertTrue(executed)
        for stage in executed:
            self.assertIs(stage.status, PipelineStatus.VALID, msg=stage.stage)

    def test_non_valid_result_never_carries_candidate(self) -> None:  # T9
        results = (
            self.verify(ccj_bytes=self.rebuild_ccj(self.ack_payload[:-1])),
            self.verify(target_ack_sequence=99),
            self.verify(target_ack_sequence=FIRST_SEQUENCE),
        )
        for result in results:
            self.assertIsNone(result.candidate)
            self.assertIsNot(result.status, WitnessAckValidationStatus.VALID)


class TestWitnessAckFutureCommitExceptionIsolation(_WitnessAckBase):
    """I1.1-B-R1.1: future COMMIT validation exceptions stay non-fatal."""

    def _append_future_commit(self, *, payload: bytes) -> bytes:
        frame, _ = _assemble_frame(
            sequence=FIRST_SEQUENCE + 2,
            frame_type=FRAME_TYPE_COMMIT,
            previous_digest=self.ack_record_digest,
            payload=payload,
            writer_sk=self.writer_sk,
        )
        return self.ccj_bytes + frame

    def _future_only_ccj(self) -> bytes:
        ack_frame, ack_digest = _assemble_frame(
            sequence=FIRST_SEQUENCE,
            frame_type=FRAME_TYPE_WITNESS_ACK,
            previous_digest=bytes(32),
            payload=self.ack_payload,
            writer_sk=self.writer_sk,
        )
        commit_frame, _ = _assemble_frame(
            sequence=FIRST_SEQUENCE + 1,
            frame_type=FRAME_TYPE_COMMIT,
            previous_digest=ack_digest,
            payload=_COMMIT_PAYLOAD,
            writer_sk=self.writer_sk,
        )
        return ack_frame + commit_frame

    @staticmethod
    def _make_outcome(status, sequence, code):
        return iam_commit_validation.CommitValidationOutcome(
            status=status,
            source_sequence=sequence,
            fact=None,
            code=code,
            diagnostic_code=None,
        )

    def _patch_validator(self, *, raising=(), outcomes=None):
        real = iam_commit_validation.validate_commit_frame
        overrides = dict(outcomes or {})

        def side_effect(frame, snapshot):
            if frame.sequence in raising:
                raise RuntimeError("injected commit validation failure")
            if frame.sequence in overrides:
                return overrides[frame.sequence]
            return real(frame, snapshot)

        return patch.object(
            iam_commit_validation, "validate_commit_frame", side_effect=side_effect
        )

    def test_future_exception_does_not_degrade_valid_ack(self) -> None:  # T1
        ccj = self._append_future_commit(payload=_COMMIT_PAYLOAD)
        with self._patch_validator(raising={FIRST_SEQUENCE + 2}):
            result = self.verify(ccj_bytes=ccj)

        self.assertIs(result.status, WitnessAckValidationStatus.VALID)
        self.assertIsNotNone(result.candidate)
        self.assertIs(
            self.stage(result, STAGE_COMMIT_VALIDATION).status, PipelineStatus.VALID
        )
        self.assertEqual(len(result.future_commit_diagnostics), 1)
        diagnostic = result.future_commit_diagnostics[0]
        self.assertEqual(diagnostic.sequence, FIRST_SEQUENCE + 2)
        self.assertEqual(diagnostic.exception_type, "RuntimeError")
        self.assertEqual(result.future_commit_outcomes, ())
        self.assertEqual(
            result.anchor_selection.anchor.commit_sequence, FIRST_SEQUENCE
        )

    def test_future_exception_without_prior_anchor_is_blocked(self) -> None:  # T2
        ccj = self._future_only_ccj()
        with self._patch_validator(raising={FIRST_SEQUENCE + 1}):
            result = self.verify(ccj_bytes=ccj, target_ack_sequence=FIRST_SEQUENCE)

        self.assertIs(result.status, WitnessAckValidationStatus.BLOCKED)
        self.assertIsNone(result.candidate)
        self.assertIs(
            self.stage(result, STAGE_COMMIT_VALIDATION).status, PipelineStatus.VALID
        )
        anchor_stage = self.stage(result, STAGE_ANCHOR_SELECTION)
        self.assertIs(anchor_stage.status, BLOCKED)
        self.assertEqual(anchor_stage.raw_status, "FUTURE_UNVERIFIED")
        self.assertEqual(
            [item.sequence for item in result.future_commit_diagnostics],
            [FIRST_SEQUENCE + 1],
        )

    def test_prior_exception_fails_closed(self) -> None:  # T3
        with self._patch_validator(raising={FIRST_SEQUENCE}):
            result = self.verify()
        self.assertIs(result.status, WitnessAckValidationStatus.INVALID)
        self.assertIs(
            self.stage(result, STAGE_COMMIT_VALIDATION).status, PipelineStatus.INVALID
        )
        self.assertIsNone(self.stage(result, STAGE_ANCHOR_SELECTION).status)
        self.assert_no_candidate(result)

    def test_prior_exception_not_masked_by_valid_future(self) -> None:  # T4
        ccj = self._append_future_commit(payload=_COMMIT_PAYLOAD)
        with self._patch_validator(raising={FIRST_SEQUENCE}):
            result = self.verify(ccj_bytes=ccj)
        self.assertIs(result.status, WitnessAckValidationStatus.INVALID)
        self.assertIsNone(self.stage(result, STAGE_ANCHOR_SELECTION).status)
        self.assert_no_candidate(result)

    def test_invalid_prior_not_masked_by_future_exception(self) -> None:  # T5
        invalid_prior = self._make_outcome(
            iam_commit_validation.CommitValidationStatus.INVALID,
            FIRST_SEQUENCE,
            "PAYLOAD_SEMANTIC",
        )
        ccj = self._append_future_commit(payload=_COMMIT_PAYLOAD)
        with self._patch_validator(
            raising={FIRST_SEQUENCE + 2}, outcomes={FIRST_SEQUENCE: invalid_prior}
        ):
            result = self.verify(ccj_bytes=ccj)
        self.assertIs(result.status, WitnessAckValidationStatus.INVALID)
        self.assertIs(
            self.stage(result, STAGE_COMMIT_VALIDATION).status, PipelineStatus.INVALID
        )
        self.assert_no_candidate(result)

    def test_unknown_prior_not_masked_by_future_exception(self) -> None:  # T6
        unknown_prior = self._make_outcome(
            iam_commit_validation.CommitValidationStatus.UNKNOWN,
            FIRST_SEQUENCE,
            "TRUST_ROOT_SNAPSHOT_MISSING",
        )
        ccj = self._append_future_commit(payload=_COMMIT_PAYLOAD)
        with self._patch_validator(
            raising={FIRST_SEQUENCE + 2}, outcomes={FIRST_SEQUENCE: unknown_prior}
        ):
            result = self.verify(ccj_bytes=ccj)
        self.assertIs(result.status, WitnessAckValidationStatus.UNKNOWN)
        self.assertIs(
            self.stage(result, STAGE_COMMIT_VALIDATION).status, PipelineStatus.UNKNOWN
        )
        self.assert_no_candidate(result)

    def test_future_invalid_outcome_is_non_fatal(self) -> None:  # T7
        result = self.verify(ccj_bytes=self._append_future_commit(payload=b""))
        self.assertIs(result.status, WitnessAckValidationStatus.VALID)
        self.assertIsNotNone(result.candidate)
        self.assertEqual(result.future_commit_diagnostics, ())
        self.assertIs(
            result.future_commit_outcomes[0].status,
            iam_commit_validation.CommitValidationStatus.INVALID,
        )
        self.assertEqual(
            result.anchor_selection.anchor.commit_sequence, FIRST_SEQUENCE
        )

    def test_future_unknown_outcome_is_non_fatal(self) -> None:  # T8
        unknown_future = self._make_outcome(
            iam_commit_validation.CommitValidationStatus.UNKNOWN,
            FIRST_SEQUENCE + 2,
            "TRUST_ROOT_SNAPSHOT_MISSING",
        )
        ccj = self._append_future_commit(payload=_COMMIT_PAYLOAD)
        with self._patch_validator(outcomes={FIRST_SEQUENCE + 2: unknown_future}):
            result = self.verify(ccj_bytes=ccj)
        self.assertIs(result.status, WitnessAckValidationStatus.VALID)
        self.assertIsNotNone(result.candidate)
        self.assertEqual(result.future_commit_diagnostics, ())
        self.assertIs(
            result.future_commit_outcomes[0].status,
            iam_commit_validation.CommitValidationStatus.UNKNOWN,
        )
        self.assertEqual(
            result.anchor_selection.anchor.commit_sequence, FIRST_SEQUENCE
        )

    def test_valid_requires_all_executed_stages_valid(self) -> None:  # T9
        result = self.verify()
        self.assertIs(result.status, WitnessAckValidationStatus.VALID)
        self.assertIsNotNone(result.candidate)
        executed = [stage for stage in result.stages if stage.status is not None]
        self.assertTrue(executed)
        for stage in executed:
            self.assertIs(stage.status, PipelineStatus.VALID, msg=stage.stage)

    def test_non_valid_never_carries_candidate(self) -> None:  # T10
        invalid_prior = self._make_outcome(
            iam_commit_validation.CommitValidationStatus.INVALID,
            FIRST_SEQUENCE,
            "PAYLOAD_SEMANTIC",
        )
        ccj_future_exception = self._future_only_ccj()
        with self._patch_validator(raising={FIRST_SEQUENCE + 1}):
            blocked = self.verify(
                ccj_bytes=ccj_future_exception, target_ack_sequence=FIRST_SEQUENCE
            )
        with self._patch_validator(raising={FIRST_SEQUENCE}):
            prior_exception = self.verify()
        with self._patch_validator(outcomes={FIRST_SEQUENCE: invalid_prior}):
            prior_invalid = self.verify()
        for result in (blocked, prior_exception, prior_invalid):
            self.assertIsNone(result.candidate)
            self.assertIsNot(result.status, WitnessAckValidationStatus.VALID)


class TestWitnessAckDiagnosticPropagation(_WitnessAckBase):
    """I1.1-B-R1.1-R1: captured future diagnostics survive later failures."""

    def _append_future_commit(self, *, payload: bytes) -> bytes:
        frame, _ = _assemble_frame(
            sequence=FIRST_SEQUENCE + 2,
            frame_type=FRAME_TYPE_COMMIT,
            previous_digest=self.ack_record_digest,
            payload=payload,
            writer_sk=self.writer_sk,
        )
        return self.ccj_bytes + frame

    def _ccj_with_tampered_ack(self, ack_payload: bytes) -> bytes:
        ack_frame, ack_digest = _assemble_frame(
            sequence=FIRST_SEQUENCE + 1,
            frame_type=FRAME_TYPE_WITNESS_ACK,
            previous_digest=self.commit_record_digest,
            payload=ack_payload,
            writer_sk=self.writer_sk,
        )
        future_frame, _ = _assemble_frame(
            sequence=FIRST_SEQUENCE + 2,
            frame_type=FRAME_TYPE_COMMIT,
            previous_digest=ack_digest,
            payload=_COMMIT_PAYLOAD,
            writer_sk=self.writer_sk,
        )
        return self.commit_frame + ack_frame + future_frame

    def _patch_validator(self, *, raising=()):
        real = iam_commit_validation.validate_commit_frame

        def side_effect(frame, snapshot):
            if frame.sequence in raising:
                raise RuntimeError("injected commit validation failure")
            return real(frame, snapshot)

        return patch.object(
            iam_commit_validation, "validate_commit_frame", side_effect=side_effect
        )

    def _assert_diagnostic_retained(self, result, *, stage_name: str) -> None:
        self.assertIsNotNone(result)
        self.assertIs(result.status, WitnessAckValidationStatus.INVALID)
        self.assertIsNone(result.candidate)
        self.assertIs(
            self.stage(result, stage_name).status, PipelineStatus.INVALID
        )
        self.assertEqual(len(result.future_commit_diagnostics), 1)
        diagnostic = result.future_commit_diagnostics[0]
        self.assertEqual(diagnostic.sequence, FIRST_SEQUENCE + 2)
        self.assertEqual(diagnostic.exception_type, "RuntimeError")
        self.assertEqual(result.future_commit_outcomes, ())

    def test_prefix_exception_retains_future_diagnostic(self) -> None:  # T1
        ccj = self._append_future_commit(payload=_COMMIT_PAYLOAD)
        with self._patch_validator(raising={FIRST_SEQUENCE + 2}):
            with patch.object(
                iam_commit_prefix,
                "validate_commit_prefixes",
                side_effect=RuntimeError("prefix boom"),
            ):
                result = self.verify(ccj_bytes=ccj)
        self._assert_diagnostic_retained(result, stage_name=STAGE_COMMIT_PREFIX)
        self.assertIsNone(self.stage(result, STAGE_ANCHOR_SELECTION).status)

    def test_index_exception_retains_future_diagnostic(self) -> None:  # T2
        ccj = self._append_future_commit(payload=_COMMIT_PAYLOAD)
        with self._patch_validator(raising={FIRST_SEQUENCE + 2}):
            with patch.object(
                iam_commit_index,
                "build_prefix_aware_commit_index",
                side_effect=RuntimeError("index boom"),
            ):
                result = self.verify(ccj_bytes=ccj)
        self._assert_diagnostic_retained(result, stage_name=STAGE_COMMIT_INDEX)

    def test_binding_exception_retains_future_diagnostic(self) -> None:  # T3
        ccj = self._append_future_commit(payload=_COMMIT_PAYLOAD)
        with self._patch_validator(raising={FIRST_SEQUENCE + 2}):
            with patch.object(
                iam_witness_receipt_semantics,
                "validate_witness_receipt_semantic_binding",
                side_effect=RuntimeError("binding boom"),
            ):
                result = self.verify(ccj_bytes=ccj)
        self._assert_diagnostic_retained(result, stage_name=STAGE_RECEIPT_BINDING)

    def test_digest_mirror_mismatch_retains_future_diagnostic(self) -> None:  # T4
        tampered = bytearray(self.commit_record_digest)
        tampered[0] ^= 0x01
        ack_payload = _ack_envelope_payload(
            self.receipt_bytes, record_digest=bytes(tampered)
        )
        with self._patch_validator(raising={FIRST_SEQUENCE + 2}):
            result = self.verify(ccj_bytes=self._ccj_with_tampered_ack(ack_payload))
        self._assert_diagnostic_retained(
            result, stage_name=ACK_STAGE_DIGEST_MIRROR
        )

    def test_witness_id_mirror_mismatch_retains_future_diagnostic(self) -> None:  # T5
        ack_payload = _ack_envelope_payload(
            self.receipt_bytes,
            record_digest=self.commit_record_digest,
            external_witness_id=b"ext-2",
        )
        with self._patch_validator(raising={FIRST_SEQUENCE + 2}):
            result = self.verify(ccj_bytes=self._ccj_with_tampered_ack(ack_payload))
        self._assert_diagnostic_retained(
            result, stage_name=ACK_STAGE_WITNESS_ID_MIRROR
        )

    def test_counter_mirror_mismatch_retains_future_diagnostic(self) -> None:  # T6
        ack_payload = _ack_envelope_payload(
            self.receipt_bytes,
            record_digest=self.commit_record_digest,
            witness_counter=1002,
        )
        with self._patch_validator(raising={FIRST_SEQUENCE + 2}):
            result = self.verify(ccj_bytes=self._ccj_with_tampered_ack(ack_payload))
        self._assert_diagnostic_retained(
            result, stage_name=ACK_STAGE_COUNTER_MIRROR
        )


class TestWitnessAckInputBoundary(_WitnessAckBase):
    def test_receipt_bytes_cannot_be_injected(self) -> None:
        with self.assertRaises(TypeError):
            verify_witness_ack_candidate(
                self.ccj_bytes,
                target_ack_sequence=FIRST_SEQUENCE + 1,
                anchor=self.anchor,
                trust_root=self.trust_root,
                current_time=NOW,
                current_epoch=EPOCH,
                receipt_bytes=self.receipt_bytes,
            )

    def test_target_sequence_must_be_non_negative_int(self) -> None:
        for value in ("2", -1, True):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    self.verify(target_ack_sequence=value)

    def test_target_sequence_not_found_is_invalid(self) -> None:
        result = self.verify(target_ack_sequence=99)
        self.assertIs(result.status, WitnessAckValidationStatus.INVALID)
        self.assertIs(self.stage(result, ACK_STAGE_DECODE).status, PipelineStatus.INVALID)
        self.assert_no_candidate(result)

    def test_target_frame_not_witness_ack_is_invalid(self) -> None:
        result = self.verify(target_ack_sequence=FIRST_SEQUENCE)
        self.assertIs(result.status, WitnessAckValidationStatus.INVALID)
        self.assertIs(self.stage(result, ACK_STAGE_DECODE).status, PipelineStatus.INVALID)
        self.assert_no_candidate(result)

    def test_legacy_pipeline_entry_stays_blocked(self) -> None:
        legacy = verify_iam_pipeline(
            self.ccj_bytes,
            anchor=self.anchor,
            trust_root=self.trust_root,
            current_time=NOW,
            current_epoch=EPOCH,
            dependency_sequence=FIRST_SEQUENCE + 1,
        )
        self.assertIsNot(legacy.status, PipelineStatus.VALID)
        self.assertIs(
            self.stage_legacy(legacy, STAGE_WITNESS_ACK_EXTRACTION).status, BLOCKED
        )

    @staticmethod
    def stage_legacy(result, name):
        for item in result.stages:
            if item.stage == name:
                return item
        raise AssertionError("missing stage: %s" % name)


class _PipelineBase(unittest.TestCase):
    def setUp(self) -> None:
        self.anchor, self.trust_root, self.writer_sk, self.witness_sk = _make_trust_root()
        self.ccj_bytes, self.commit_record_digest = _make_ccj(self.writer_sk)
        payload = decode_commit_payload(_COMMIT_PAYLOAD)
        # snapshot for deriving the golden JD digest from real signatures
        from online_budget.iam_witness_key_resolution import create_verified_trust_root_snapshot

        snapshot = create_verified_trust_root_snapshot(
            self.anchor, self.trust_root, current_time=NOW, current_epoch=EPOCH
        )
        jd = verify_joint_decision_v1(payload.joint_decision_bytes, snapshot)
        self.jd_digest = jd.joint_decision_digest
        self.activation_id = payload.activation_id
        self.activation_sequence = payload.activation_sequence
        self.config_version = payload.config_version

    def run_pipeline(self, **overrides) -> iam_pipeline.PipelineResult:
        params = {
            "ccj_bytes": self.ccj_bytes,
            "anchor": self.anchor,
            "trust_root": self.trust_root,
            "current_time": NOW,
            "current_epoch": EPOCH,
            "dependency_sequence": 2,
        }
        params.update(overrides)
        return verify_iam_pipeline(**params)

    @staticmethod
    def stage(result: iam_pipeline.PipelineResult, name: str):
        for item in result.stages:
            if item.stage == name:
                return item
        raise AssertionError("missing stage: %s" % name)

    def assert_never_final_valid(self, result: iam_pipeline.PipelineResult) -> None:
        self.assertIsNot(result.status, PipelineStatus.VALID)


class TestOrchestrationHappyPath(_PipelineBase):
    def test_ccj_parse_and_writer_signatures_executed(self) -> None:
        result = self.run_pipeline()
        self.assertIs(self.stage(result, STAGE_CCJ_PARSE).status, PipelineStatus.VALID)
        self.assertIs(self.stage(result, STAGE_TRUST_ROOT_SNAPSHOT).status, PipelineStatus.VALID)
        self.assertIs(self.stage(result, STAGE_WRITER_SIGNATURES).status, PipelineStatus.VALID)
        self.assertIs(result.writer_verification.trust_root is not None, True)
        self.assertEqual(len(result.writer_verification.verified_frames), 2)
        self.assert_never_final_valid(result)

    def test_prefix_and_index_status_propagation(self) -> None:
        result = self.run_pipeline()
        self.assertEqual(self.stage(result, STAGE_COMMIT_VALIDATION).raw_status, "VALID")
        self.assertEqual(len(result.prefix_facts), 1)
        self.assertEqual(len(result.commit_index), 1)
        self.assertEqual(self.stage(result, STAGE_COMMIT_INDEX).raw_status, "BUILT")
        self.assertIs(self.stage(result, STAGE_ANCHOR_SELECTION).status, PipelineStatus.VALID)
        self.assertEqual(result.anchor_selection.selection_state, "SELECTED")
        self.assertTrue(self.stage(result, STAGE_ANCHOR_SELECTION).detail.endswith("candidate_only"))

    def test_witness_ack_extraction_blocked_without_receipt(self) -> None:
        result = self.run_pipeline()
        stage = self.stage(result, STAGE_WITNESS_ACK_EXTRACTION)
        self.assertIs(stage.status, BLOCKED)
        self.assertIn(BLOCK_REASON_WITNESS_ACK_ENCODING_UNFROZEN, result.blocking_reasons)
        for name in (STAGE_RECEIPT_DECODE, STAGE_RECEIPT_VERIFICATION, STAGE_RECEIPT_BINDING):
            self.assertIsNone(self.stage(result, name).status)
            self.assertEqual(self.stage(result, name).raw_status, "NOT_RUN")
        self.assert_never_final_valid(result)


class TestHardFailures(_PipelineBase):
    def test_trust_root_snapshot_failure_stops_before_commit(self) -> None:
        _, bad_trust_root, _, _ = _make_trust_root(tamper_root_signature=True)
        result = self.run_pipeline(trust_root=bad_trust_root)
        self.assertIs(self.stage(result, STAGE_TRUST_ROOT_SNAPSHOT).status, PipelineStatus.INVALID)
        self.assertIsNone(self.stage(result, STAGE_COMMIT_VALIDATION).status)
        self.assertIsNone(result.commit_index)
        self.assert_never_final_valid(result)

    def test_writer_failure_blocks_commit_adjudication(self) -> None:
        bad_ccj, _ = _make_ccj(self.writer_sk, tamper_writer=True)
        result = self.run_pipeline(ccj_bytes=bad_ccj)
        self.assertIs(self.stage(result, STAGE_WRITER_SIGNATURES).status, PipelineStatus.INVALID)
        self.assertIsNone(self.stage(result, STAGE_COMMIT_VALIDATION).status)
        self.assertIsNone(result.commit_index)
        self.assert_never_final_valid(result)

    def test_ccj_parse_failure_preserves_exception_code(self) -> None:
        result = self.run_pipeline(ccj_bytes=b"IAM2garbage")
        stage = self.stage(result, STAGE_CCJ_PARSE)
        self.assertIs(stage.status, PipelineStatus.INVALID)
        self.assertTrue(stage.code)
        self.assertIsNone(self.stage(result, STAGE_TRUST_ROOT_SNAPSHOT).status)
        self.assert_never_final_valid(result)


class TestCommitAndSelectorStates(_PipelineBase):
    def _fake_outcome(self, status, code):
        return iam_commit_validation.CommitValidationOutcome(
            status=status,
            source_sequence=1,
            fact=None,
            code=code,
            diagnostic_code=None,
        )

    def test_commit_invalid_propagates_to_prefix_and_anchor(self) -> None:
        fake = self._fake_outcome(iam_commit_validation.CommitValidationStatus.INVALID, "DECODE_FAIL")
        with patch.object(iam_commit_validation, "validate_commit_frame", return_value=fake):
            result = self.run_pipeline()
        self.assertIs(self.stage(result, STAGE_COMMIT_VALIDATION).status, PipelineStatus.INVALID)
        self.assertEqual(result.prefix_facts[0].prefix_global_status, PrefixStatus.PREFIX_INVALID)
        self.assertIs(self.stage(result, STAGE_ANCHOR_SELECTION).status, PipelineStatus.INVALID)
        self.assertEqual(self.stage(result, STAGE_ANCHOR_SELECTION).raw_status, "PREFIX_INVALID")
        self.assert_never_final_valid(result)

    def test_commit_unknown_not_downgraded_to_missing(self) -> None:
        fake = self._fake_outcome(
            iam_commit_validation.CommitValidationStatus.UNKNOWN, "TRUST_ROOT_SNAPSHOT_MISSING"
        )
        with patch.object(iam_commit_validation, "validate_commit_frame", return_value=fake):
            result = self.run_pipeline()
        self.assertIs(self.stage(result, STAGE_COMMIT_VALIDATION).status, PipelineStatus.UNKNOWN)
        self.assertEqual(result.prefix_facts[0].prefix_global_status, PrefixStatus.PREFIX_UNKNOWN)
        anchor_stage = self.stage(result, STAGE_ANCHOR_SELECTION)
        self.assertIs(anchor_stage.status, PipelineStatus.UNKNOWN)
        self.assertEqual(anchor_stage.raw_status, "PREFIX_UNKNOWN")
        self.assertNotEqual(anchor_stage.raw_status, "MISSING")
        self.assert_never_final_valid(result)

    def test_future_anchor_blocked(self) -> None:
        result = self.run_pipeline(dependency_sequence=1)
        anchor_stage = self.stage(result, STAGE_ANCHOR_SELECTION)
        self.assertIs(anchor_stage.status, BLOCKED)
        self.assertEqual(anchor_stage.raw_status, "FUTURE")
        self.assert_never_final_valid(result)

    def test_missing_anchor_maps_to_unknown(self) -> None:
        selection = AnchorSelection(
            invariant_violation=False,
            prefix_status=PrefixStatus.PREFIX_VALID,
            prefix_error_sources=(),
            unknown=False,
            unknown_code=None,
            status=AnchorSelectionStatus.MISSING,
            anchor=None,
            dependency_sequence=2,
            candidate_sequences=(),
            candidate_count=0,
        )
        with patch.object(
            iam_commit_anchor, "select_validated_commit_anchor", return_value=selection
        ):
            result = self.run_pipeline()
        stage = self.stage(result, STAGE_ANCHOR_SELECTION)
        self.assertIs(stage.status, PipelineStatus.UNKNOWN)
        self.assertEqual(stage.raw_status, "MISSING")
        self.assert_never_final_valid(result)

    @staticmethod
    def _ambiguous_selection(dependency_sequence: int = 3) -> AnchorSelection:
        return AnchorSelection(
            invariant_violation=False,
            prefix_status=PrefixStatus.PREFIX_VALID,
            prefix_error_sources=(),
            unknown=False,
            unknown_code=None,
            status=AnchorSelectionStatus.AMBIGUOUS,
            anchor=None,
            dependency_sequence=dependency_sequence,
            candidate_sequences=(1, 2),
            candidate_count=2,
        )

    def test_ambiguous_anchor_blocked(self) -> None:
        with patch.object(
            iam_commit_anchor,
            "select_validated_commit_anchor",
            return_value=self._ambiguous_selection(),
        ):
            result = self.run_pipeline()
        self.assertIs(self.stage(result, STAGE_ANCHOR_SELECTION).status, BLOCKED)
        self.assertEqual(self.stage(result, STAGE_ANCHOR_SELECTION).raw_status, "AMBIGUOUS")
        self.assert_never_final_valid(result)

    def test_invariant_violation_blocked(self) -> None:
        selection = AnchorSelection(
            invariant_violation=True,
            prefix_status=PrefixStatus.PREFIX_VALID,
            prefix_error_sources=(),
            unknown=False,
            unknown_code=None,
            status=AnchorSelectionStatus.MISSING,
            anchor=None,
            dependency_sequence=2,
            candidate_sequences=(),
            candidate_count=0,
        )
        with patch.object(
            iam_commit_anchor, "select_validated_commit_anchor", return_value=selection
        ):
            result = self.run_pipeline()
        self.assertIs(self.stage(result, STAGE_ANCHOR_SELECTION).status, BLOCKED)
        self.assertEqual(self.stage(result, STAGE_ANCHOR_SELECTION).raw_status, "INVARIANT_VIOLATION")
        self.assert_never_final_valid(result)


class TestReceiptSeparation(_PipelineBase):
    def _valid_receipt_bytes(self) -> bytes:
        return _make_receipt(
            self.witness_sk,
            record_digest=self.commit_record_digest,
            jd_digest=self.jd_digest,
            activation_id=self.activation_id,
            activation_sequence=self.activation_sequence,
            config_version=self.config_version,
        )

    def test_receipt_decode_verify_and_binding_are_separate_stages(self) -> None:
        result = self.run_pipeline(receipt_bytes=self._valid_receipt_bytes())
        self.assertIs(self.stage(result, STAGE_RECEIPT_DECODE).status, PipelineStatus.VALID)
        self.assertIs(self.stage(result, STAGE_RECEIPT_VERIFICATION).status, PipelineStatus.VALID)
        self.assertIs(self.stage(result, STAGE_RECEIPT_BINDING).status, PipelineStatus.VALID)
        self.assertIsNotNone(result.receipt_binding)
        # A verified and bound receipt still cannot authorize a WITNESS_ACK.
        self.assertIs(self.stage(result, STAGE_WITNESS_ACK_EXTRACTION).status, BLOCKED)
        self.assert_never_final_valid(result)

    def test_receipt_signature_failure_does_not_enter_binding(self) -> None:
        other_sk = Ed25519PrivateKey.generate()
        receipt = _make_receipt(
            other_sk,
            record_digest=self.commit_record_digest,
            jd_digest=self.jd_digest,
            activation_id=self.activation_id,
            activation_sequence=self.activation_sequence,
            config_version=self.config_version,
        )
        result = self.run_pipeline(receipt_bytes=receipt)
        self.assertIs(self.stage(result, STAGE_RECEIPT_DECODE).status, PipelineStatus.VALID)
        self.assertIs(self.stage(result, STAGE_RECEIPT_VERIFICATION).status, PipelineStatus.INVALID)
        self.assertIsNone(self.stage(result, STAGE_RECEIPT_BINDING).status)
        self.assertIsNone(result.receipt_binding)
        self.assert_never_final_valid(result)

    def test_receipt_decode_failure_stops_verification(self) -> None:
        result = self.run_pipeline(receipt_bytes=_RECEIPT_GOLDEN[:-3])
        self.assertIs(self.stage(result, STAGE_RECEIPT_DECODE).status, PipelineStatus.INVALID)
        self.assertIsNone(self.stage(result, STAGE_RECEIPT_VERIFICATION).status)
        self.assertIsNone(self.stage(result, STAGE_RECEIPT_BINDING).status)
        self.assert_never_final_valid(result)

    def test_golden_receipt_decodes_and_verifies_with_authoritative_key(self) -> None:
        anchor, trust_root, golden_writer_sk, _ = _make_trust_root(
            witness_public_key=_RECEIPT_AUTHORITATIVE_PK,
            witness_id="witness-A",
            external_witness_id="ext-witness-A",
            witness_key_id="wk-2026-01",
        )
        ccj, _ = _make_ccj(golden_writer_sk)
        result = verify_iam_pipeline(
            ccj,
            anchor=anchor,
            trust_root=trust_root,
            current_time=NOW,
            current_epoch=EPOCH,
            dependency_sequence=2,
            receipt_bytes=_RECEIPT_GOLDEN,
        )
        self.assertIs(self.stage(result, STAGE_RECEIPT_DECODE).status, PipelineStatus.VALID)
        self.assertIs(self.stage(result, STAGE_RECEIPT_VERIFICATION).status, PipelineStatus.VALID)
        self.assert_never_final_valid(result)

    def test_no_false_valid_across_all_inputs(self) -> None:
        cases = [
            self.run_pipeline(),
            self.run_pipeline(receipt_bytes=self._valid_receipt_bytes()),
            self.run_pipeline(dependency_sequence=1),
            self.run_pipeline(ccj_bytes=b"IAM2garbage"),
        ]
        for result in cases:
            self.assert_never_final_valid(result)
            self.assertIs(self.stage(result, STAGE_WITNESS_ACK_EXTRACTION).status, BLOCKED)


class TestReceiptVerificationExceptionMapping(_PipelineBase):
    """Frozen resolver/verifier exception meaning is preserved in the pipeline."""

    def _receipt_bytes(self) -> bytes:
        return _make_receipt(
            self.witness_sk,
            record_digest=self.commit_record_digest,
            jd_digest=self.jd_digest,
            activation_id=self.activation_id,
            activation_sequence=self.activation_sequence,
            config_version=self.config_version,
        )

    def _run_with(self, anchor, trust_root, writer_sk, receipt_bytes: bytes):
        ccj, _ = _make_ccj(writer_sk)
        return verify_iam_pipeline(
            ccj,
            anchor=anchor,
            trust_root=trust_root,
            current_time=NOW,
            current_epoch=EPOCH,
            dependency_sequence=2,
            receipt_bytes=receipt_bytes,
        )

    def test_identity_not_found_maps_to_unknown(self) -> None:
        # Signed Trust Root whose external map has a different key: the real
        # resolver raises WitnessIdentityNotFoundError before signature check.
        anchor, trust_root, writer_sk, _ = _make_trust_root(
            external_witness_id="other-ext"
        )
        result = self._run_with(anchor, trust_root, writer_sk, self._receipt_bytes())
        outcome = self.stage(result, STAGE_RECEIPT_VERIFICATION)
        self.assertIs(outcome.status, PipelineStatus.UNKNOWN)
        self.assertEqual(outcome.diagnostic_code, "WitnessIdentityNotFoundError")
        self.assertIsNone(self.stage(result, STAGE_RECEIPT_BINDING).status)
        self.assert_never_final_valid(result)

    def test_key_not_found_maps_to_unknown(self) -> None:
        # Signed Trust Root with a different witness_key_id: identity resolves,
        # key lookup fails with the real WitnessKeyNotFoundError.
        anchor, trust_root, writer_sk, _ = _make_trust_root(
            witness_keys_key_id="other-key"
        )
        result = self._run_with(anchor, trust_root, writer_sk, self._receipt_bytes())
        outcome = self.stage(result, STAGE_RECEIPT_VERIFICATION)
        self.assertIs(outcome.status, PipelineStatus.UNKNOWN)
        self.assertEqual(outcome.diagnostic_code, "WitnessKeyNotFoundError")
        self.assertIsNone(self.stage(result, STAGE_RECEIPT_BINDING).status)
        self.assert_never_final_valid(result)

    def test_signature_error_maps_to_invalid(self) -> None:
        other_sk = Ed25519PrivateKey.generate()
        receipt = _make_receipt(
            other_sk,
            record_digest=self.commit_record_digest,
            jd_digest=self.jd_digest,
            activation_id=self.activation_id,
            activation_sequence=self.activation_sequence,
            config_version=self.config_version,
        )
        result = self.run_pipeline(receipt_bytes=receipt)
        outcome = self.stage(result, STAGE_RECEIPT_VERIFICATION)
        self.assertIs(outcome.status, PipelineStatus.INVALID)
        self.assertEqual(outcome.diagnostic_code, "WitnessReceiptSignatureError")
        self.assertEqual(outcome.raw_status, "EXCEPTION")
        self.assertIsNone(self.stage(result, STAGE_RECEIPT_BINDING).status)
        self.assert_never_final_valid(result)

    def test_key_binding_error_real_path_is_blocked_before_resolver(self) -> None:
        """REAL STRUCTURAL PATH (unreachability evidence).

        A validly signed Trust Root whose external witness entry lacks
        "witness_id" is rejected by verify_trust_root_configuration ->
        validate_trust_root_key_records (iam_trust_root_keys.py:392-402)
        BEFORE the resolver runs.  The same holds for the other two
        WitnessKeyBindingError sites (iam_witness_key_resolution.py:386,393):
        WITNESS_KEY_RECORD_FIELDS requires "key_purpose" and "public_key".
        Therefore WitnessKeyBindingError is a defensive resolver class that
        cannot be raised from a verified snapshot; its INVALID classification
        is locked taxonomy-only in test_full_frozen_exception_taxonomy.
        """
        anchor, trust_root, writer_sk, _ = _make_trust_root(
            broken_external_entry=True
        )
        result = self._run_with(anchor, trust_root, writer_sk, self._receipt_bytes())
        snapshot_stage = self.stage(result, STAGE_TRUST_ROOT_SNAPSHOT)
        self.assertIs(snapshot_stage.status, PipelineStatus.INVALID)
        self.assertEqual(snapshot_stage.diagnostic_code, "KeyRecordStructureError")
        self.assertIsNone(self.stage(result, STAGE_RECEIPT_VERIFICATION).status)
        self.assertIsNone(self.stage(result, STAGE_RECEIPT_BINDING).status)
        self.assert_never_final_valid(result)

    def test_taxonomy_only_receipt_public_key_error_is_invalid(self) -> None:
        """TAXONOMY-ONLY: B3 public-key error is defensive, not reachable via
        verify_receipt_v2_with_trust_root (the resolver already returns a
        validated raw32 key).  A patch locks the mapping only; it does not
        claim a real production path.
        """
        with patch(
            "online_budget.iam_witness_key_resolution.verify_receipt_v2_with_trust_root",
            side_effect=WitnessReceiptPublicKeyError("defensive"),
        ):
            result = self.run_pipeline(receipt_bytes=self._receipt_bytes())
        outcome = self.stage(result, STAGE_RECEIPT_VERIFICATION)
        self.assertIs(outcome.status, PipelineStatus.INVALID)
        self.assertEqual(outcome.diagnostic_code, "WitnessReceiptPublicKeyError")
        self.assertIsNone(self.stage(result, STAGE_RECEIPT_BINDING).status)
        self.assert_never_final_valid(result)

    def test_taxonomy_only_receipt_field_error_is_invalid(self) -> None:
        """TAXONOMY-ONLY: B3 field revalidation error is defensive, not
        reachable via verify_receipt_v2_with_trust_root (the receipt is already
        decoded and validated by the frozen codec).  A patch locks the mapping
        only; it does not claim a real production path.
        """
        with patch(
            "online_budget.iam_witness_key_resolution.verify_receipt_v2_with_trust_root",
            side_effect=WitnessReceiptFieldError("defensive"),
        ):
            result = self.run_pipeline(receipt_bytes=self._receipt_bytes())
        outcome = self.stage(result, STAGE_RECEIPT_VERIFICATION)
        self.assertIs(outcome.status, PipelineStatus.INVALID)
        self.assertEqual(outcome.diagnostic_code, "WitnessReceiptFieldError")
        self.assertIsNone(self.stage(result, STAGE_RECEIPT_BINDING).status)
        self.assert_never_final_valid(result)

    def test_full_frozen_exception_taxonomy(self) -> None:
        classify = iam_pipeline._receipt_verification_status
        cases = [
            (VerifiedTrustRootRequiredError("no snapshot"), PipelineStatus.UNKNOWN),
            (WitnessIdentityNotFoundError("no identity"), PipelineStatus.UNKNOWN),
            (WitnessKeyNotFoundError("no key"), PipelineStatus.UNKNOWN),
            (WitnessIdentityMismatchError("mismatch"), PipelineStatus.INVALID),
            (WitnessKeyPurposeError("bad purpose"), PipelineStatus.INVALID),
            (WitnessKeyEncodingError("bad encoding"), PipelineStatus.INVALID),
            # TAXONOMY-ONLY: defensive resolver class, unreachable from a
            # verified snapshot (see real-path unreachability test above).
            (WitnessKeyBindingError("broken binding"), PipelineStatus.INVALID),
            (WitnessReceiptSignatureError("bad signature"), PipelineStatus.INVALID),
            (WitnessReceiptPublicKeyError("defensive key"), PipelineStatus.INVALID),
            (WitnessReceiptFieldError("defensive field"), PipelineStatus.INVALID),
            (RuntimeError("unmapped"), PipelineStatus.UNKNOWN),
        ]
        for exc, expected in cases:
            with self.subTest(exception=type(exc).__name__):
                self.assertIs(classify(exc), expected)


class TestWitnessAckServiceE2E(_WitnessAckBase):
    """I1.1-D: real CCJ -> stateless validation -> stateful acceptance."""

    def setUp(self) -> None:
        super().setUp()
        self._tmpdir = Path(tempfile.mkdtemp(prefix="iam-ack-service-"))
        self.db_path = self._tmpdir / "acceptance.sqlite3"
        self.store = WitnessAckAcceptanceStore(self.db_path)

    def tearDown(self) -> None:
        shutil.rmtree(self._tmpdir, ignore_errors=True)

    def process(self, **overrides):
        params = {
            "ccj_bytes": self.ccj_bytes,
            "target_ack_sequence": FIRST_SEQUENCE + 1,
            "anchor": self.anchor,
            "trust_root": self.trust_root,
            "current_time": NOW,
            "current_epoch": EPOCH,
            "acceptance_store": self.store,
        }
        params.update(overrides)
        return verify_and_accept_witness_ack(**params)

    def count(self, table: str) -> int:
        conn = sqlite3.connect(str(self.db_path))
        try:
            return int(
                conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
            )
        finally:
            conn.close()

    def counter_row(self):
        conn = sqlite3.connect(str(self.db_path))
        try:
            return conn.execute(
                "SELECT witness_id, last_counter, last_ack_digest, state "
                "FROM witness_counters"
            ).fetchall()
        finally:
            conn.close()

    def _assert_no_state(self, result) -> None:
        self.assertIsNot(
            result.validation_result.status,
            iam_pipeline.WitnessAckValidationStatus.VALID,
        )
        self.assertIsNot(
            result.acceptance_result.status, WitnessAckAcceptanceStatus.ACCEPTED
        )
        self.assertIsNone(result.acceptance_result.acceptance)
        self.assertEqual(self.count("witness_ack_acceptances"), 0)
        self.assertEqual(self.count("witness_counters"), 0)
        self.assertEqual(self.counter_row(), [])

    def test_real_ccj_is_validated_and_accepted(self) -> None:
        result = self.process()
        validation = result.validation_result
        self.assertIs(
            validation.status, iam_pipeline.WitnessAckValidationStatus.VALID
        )
        candidate = validation.candidate
        self.assertIsNotNone(candidate)
        self.assertEqual(candidate.envelope.receipt_bytes, self.receipt_bytes)

        acceptance = result.acceptance_result
        self.assertIs(acceptance.status, WitnessAckAcceptanceStatus.ACCEPTED)
        record = acceptance.acceptance
        self.assertIsNotNone(record)

        receipt = candidate.envelope.receipt
        witness_id = candidate.receipt_evidence.resolution.witness_id
        self.assertEqual(record.witness_id, witness_id)
        self.assertEqual(record.witness_counter, receipt.witness_counter)
        self.assertEqual(record.target_ack_sequence, FIRST_SEQUENCE + 1)
        self.assertEqual(record.receipt_bytes, self.receipt_bytes)
        self.assertEqual(
            record.receipt_digest, hashlib.sha256(self.receipt_bytes).digest()
        )
        self.assertEqual(record.commit_record_digest, self.commit_record_digest)
        self.assertEqual(
            record.anchor_commit_sequence,
            candidate.anchor_selection.anchor.commit_sequence,
        )
        snapshot = validation.trust_root_snapshot
        self.assertEqual(
            record.trust_root_snapshot_digest,
            snapshot.verification.trust_root.trust_root_digest,
        )
        self.assertEqual(record.counter_gap, 0)

        state = self.store.get_counter(witness_id)
        self.assertIsNotNone(state)
        self.assertEqual(state.last_counter, receipt.witness_counter)
        self.assertEqual(state.state, "ACTIVE")
        self.assertEqual(
            self.store.get_acceptance(record.ack_record_digest), record
        )

    def test_retry_is_exact_duplicate_without_new_writes(self) -> None:
        first = self.process()
        rows_after_first = self.count("witness_ack_acceptances")
        counter_after_first = self.counter_row()
        second = self.process()

        self.assertIs(
            first.acceptance_result.status, WitnessAckAcceptanceStatus.ACCEPTED
        )
        self.assertIs(
            second.acceptance_result.status,
            WitnessAckAcceptanceStatus.EXACT_DUPLICATE,
        )
        self.assertIs(
            second.validation_result.status,
            iam_pipeline.WitnessAckValidationStatus.VALID,
        )
        self.assertEqual(self.count("witness_ack_acceptances"), rows_after_first)
        self.assertEqual(self.counter_row(), counter_after_first)
        self.assertEqual(
            second.acceptance_result.acceptance,
            first.acceptance_result.acceptance,
        )

    def test_tampered_writer_signature_writes_nothing(self) -> None:
        tampered = bytearray(self.ccj_bytes)
        tampered[-1] ^= 0x01
        self._assert_no_state(self.process(ccj_bytes=bytes(tampered)))

    def test_nonexistent_target_sequence_writes_nothing(self) -> None:
        self._assert_no_state(self.process(target_ack_sequence=99))

    def test_target_frame_that_is_not_witness_ack_writes_nothing(self) -> None:
        self._assert_no_state(self.process(target_ack_sequence=FIRST_SEQUENCE))

    def test_envelope_decode_failure_writes_nothing(self) -> None:
        ccj = self.rebuild_ccj(b"\x00\x01")
        self._assert_no_state(self.process(ccj_bytes=ccj))

    def test_caller_cannot_inject_receipt_or_candidate(self) -> None:
        with self.assertRaises(TypeError):
            self.process(receipt_bytes=self.receipt_bytes)
        with self.assertRaises(TypeError):
            self.process(candidate=None)


if __name__ == "__main__":
    unittest.main()
