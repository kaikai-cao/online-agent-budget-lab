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
import struct
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from online_budget.canonical import b64encode, canonical_json_bytes, public_key_bytes
from online_budget import iam_commit_validation
from online_budget import iam_commit_anchor
from online_budget import iam_pipeline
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
    verify_iam_pipeline,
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
            "dec-1": _key_record("decision", _pk_b64(_DECIDER_SK), "decider_id")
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
                    "witness_receipt", b64encode(w_pk)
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


if __name__ == "__main__":
    unittest.main()
