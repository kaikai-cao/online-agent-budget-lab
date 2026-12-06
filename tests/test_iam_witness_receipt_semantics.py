"""Tests for B6-A Witness Receipt semantic binding.

Positive cases build REAL B5 evidence: real Ed25519 key pairs, real Trust Root
signature/digest, real Witness Receipt signature, and the real
``verify_receipt_v2_with_trust_root`` entry point. B6-A itself is never mocked.
Negative cases alter exactly one field at a time unless explicitly labelled as
a priority/combination case.

No CCJ parsing, COMMIT/JointDecision cryptographic verification, counter state
management, clock read, SQLite access, or network access is expected here.
"""

from __future__ import annotations

import copy
import hashlib
import unittest
from dataclasses import FrozenInstanceError, replace
from typing import Any
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import online_budget.iam_witness_receipt_semantics as semantics_mod
from online_budget.canonical import b64encode, canonical_json_bytes, public_key_bytes
from online_budget.iam_trust_root import (
    ALGORITHM_SUITE,
    BOOTSTRAP_VERSION,
    DOMAIN_TRUST_ROOT,
    SCHEMA,
)
from online_budget.iam_witness_key_resolution import (
    WitnessPublicKeyResolutionResult,
    WitnessReceiptTrustRootVerificationResult,
    create_verified_trust_root_snapshot,
    verify_receipt_v2_with_trust_root,
)
from online_budget.iam_witness_receipt import (
    DIGEST_LEN,
    SCHEMA_VERSION,
    UINT64_MAX,
    WitnessReceiptV2,
    build_unsigned_bytes,
)
from online_budget.iam_witness_receipt_verifier import (
    DOMAIN_WITNESS_RECEIPT_V2,
    WitnessReceiptVerificationResult,
)
from online_budget.iam_witness_receipt_semantics import (
    WITNESS_DECISION_CONFIRMED,
    WITNESS_DECISION_DISPUTED,
    ActivationBindingMismatch,
    CommitContextError,
    CommitDigestMismatch,
    CommitSemanticFacts,
    JointDecisionContextError,
    JointDecisionDigestMismatch,
    JointDecisionSemanticError,
    JointDecisionSemanticFacts,
    ReceiptEvidenceError,
    WitnessDecisionError,
    WitnessReceiptSemanticBindingResult,
    WitnessReceiptSemanticError,
    validate_witness_receipt_semantic_binding,
)

NOW = 1_700_000_000
EPOCH = 10
NB = NOW - 1000
EXP = NOW + 1000
FAR = 2**64 - 1

COMMIT_RECORD_DIGEST = bytes(range(DIGEST_LEN))
JOINT_DECISION_DIGEST = bytes(range(DIGEST_LEN, 2 * DIGEST_LEN))
ACTIVATION_ID = "activation-0001"
ACTIVATION_SEQUENCE = 7
CONFIG_VERSION = 42

WITNESS_ID = "wid-1"
EXTERNAL_WITNESS_ID = "ext-1"
WITNESS_KEY_ID = "wit-1"


# --- real B5 evidence builders -------------------------------------------------


def _domain_sha256(raw: bytes) -> bytes:
    return hashlib.sha256(DOMAIN_TRUST_ROOT + raw).digest()


def _identity(witness_id: str) -> dict:
    return {
        "witness_id": witness_id,
        "display_name": "Human-readable label",
        "not_before": NB,
        "expiry": EXP,
        "revoked": False,
        "revocation_epoch": FAR,
    }


def _key_record(purpose: str, *, public_key: str, identity_field: str | None = None) -> dict:
    record = {
        "public_key": public_key,
        "key_purpose": purpose,
        "not_before": NB,
        "expiry": EXP,
        "revoked": False,
        "revocation_epoch": FAR,
    }
    if identity_field is not None:
        record[identity_field] = identity_field.split("_")[0] + "-1"
    return record


def _six_tables(witness_public_key_b64: str) -> dict:
    decider_key = _key_record("decision", public_key=_pk_b64(), identity_field="decider_id")
    actor_key = _key_record("activation_confirmation", public_key=_pk_b64(), identity_field="actor_id")
    writer_key = _key_record("writer_frame", public_key=_pk_b64(), identity_field="writer_id")
    return {
        "witness_identity": {
            WITNESS_ID: _identity(WITNESS_ID),
            "wid-2": _identity("wid-2"),
        },
        "decider_keys": {"dec-1": decider_key},
        "actor_keys": {"act-1": actor_key},
        "writer_key_id": "wrt-1",
        "writer_keys": {"wrt-1": writer_key},
        "witness_keys": {
            WITNESS_ID: {
                WITNESS_KEY_ID: _key_record("witness_receipt", public_key=witness_public_key_b64)
            },
            "wid-2": {"wit-2": _key_record("witness_receipt", public_key=_pk_b64())},
        },
        "external_witness_map": {
            EXTERNAL_WITNESS_ID: {"witness_id": WITNESS_ID},
            "ext-2": {"witness_id": "wid-2"},
        },
    }


def _pk_b64() -> str:
    return b64encode(public_key_bytes(Ed25519PrivateKey.generate().public_key()))


def _make_vector() -> tuple[dict, dict, Ed25519PrivateKey, bytes]:
    witness_sk = Ed25519PrivateKey.generate()
    witness_pk = public_key_bytes(witness_sk.public_key())
    root_sk = Ed25519PrivateKey.generate()
    root_raw = public_key_bytes(root_sk.public_key())
    key_digest = _domain_sha256(root_raw)

    unsigned = {
        "schema": SCHEMA,
        "deployment_id": "dep-A",
        "root_key_digest": "sha256:" + key_digest.hex(),
        "root_cert_digest": "",
        "min_base": 1,
        "algorithm_suite": ALGORITHM_SUITE,
        **_six_tables(b64encode(witness_pk)),
        "trust_root_version": 3,
    }
    signing_input = DOMAIN_TRUST_ROOT + canonical_json_bytes(unsigned)
    trust_root = dict(unsigned)
    trust_root["trust_root_signature"] = b64encode(root_sk.sign(signing_input))
    trust_root_digest = _domain_sha256(canonical_json_bytes(unsigned))
    anchor = {
        "bootstrap_version": BOOTSTRAP_VERSION,
        "deployment_id_expected": "dep-A",
        "root_public_key": root_raw,
        "root_key_digest_expected": key_digest,
        "bootstrap_root_digest": trust_root_digest,
        "current_trust_root_digest": trust_root_digest,
        "algorithm_suite_expected": ALGORITHM_SUITE,
        "bootstrap_epoch": 1,
    }
    return anchor, trust_root, witness_sk, witness_pk


def _make_receipt(witness_sk: Ed25519PrivateKey, **overrides: Any) -> WitnessReceiptV2:
    fields: dict[str, Any] = {
        "witness_receipt_version": SCHEMA_VERSION,
        "witness_id": WITNESS_ID,
        "external_witness_id": EXTERNAL_WITNESS_ID,
        "witness_key_id": WITNESS_KEY_ID,
        "activation_id": ACTIVATION_ID,
        "activation_sequence": ACTIVATION_SEQUENCE,
        "config_version": CONFIG_VERSION,
        "witness_counter": 1001,
        "commit_record_digest": COMMIT_RECORD_DIGEST,
        "joint_decision_digest": JOINT_DECISION_DIGEST,
        "witness_decision": WITNESS_DECISION_CONFIRMED,
    }
    fields.update(overrides)
    probe = WitnessReceiptV2(**fields, witness_signature=bytes(64))
    signature = witness_sk.sign(
        DOMAIN_WITNESS_RECEIPT_V2 + build_unsigned_bytes(probe)
    )
    return WitnessReceiptV2(**fields, witness_signature=signature)


def _make_evidence(**receipt_overrides: Any) -> tuple[
    WitnessReceiptTrustRootVerificationResult, Ed25519PrivateKey, bytes
]:
    anchor, trust_root, witness_sk, witness_pk = _make_vector()
    receipt = _make_receipt(witness_sk, **receipt_overrides)
    snapshot = create_verified_trust_root_snapshot(
        anchor, trust_root, current_time=NOW, current_epoch=EPOCH
    )
    evidence = verify_receipt_v2_with_trust_root(receipt, snapshot)
    return evidence, witness_sk, witness_pk


def _evidence_with_receipt(
    evidence: WitnessReceiptTrustRootVerificationResult,
    receipt: WitnessReceiptV2,
) -> WitnessReceiptTrustRootVerificationResult:
    return WitnessReceiptTrustRootVerificationResult(
        resolution=evidence.resolution,
        verification=WitnessReceiptVerificationResult(
            receipt=receipt,
            witness_public_key=evidence.verification.witness_public_key,
        ),
    )


def _evidence_with_resolution(
    evidence: WitnessReceiptTrustRootVerificationResult,
    resolution: WitnessPublicKeyResolutionResult,
) -> WitnessReceiptTrustRootVerificationResult:
    return WitnessReceiptTrustRootVerificationResult(
        resolution=resolution,
        verification=evidence.verification,
    )


# --- semantic fact builders ----------------------------------------------------


def _commit_facts(**overrides: Any) -> CommitSemanticFacts:
    values: dict[str, Any] = {
        "record_digest": COMMIT_RECORD_DIGEST,
        "activation_id": ACTIVATION_ID,
        "activation_sequence": ACTIVATION_SEQUENCE,
        "config_version": CONFIG_VERSION,
        "joint_decision_digest": JOINT_DECISION_DIGEST,
    }
    values.update(overrides)
    return CommitSemanticFacts(**values)


def _jd_facts(**overrides: Any) -> JointDecisionSemanticFacts:
    values: dict[str, Any] = {
        "joint_decision_digest": JOINT_DECISION_DIGEST,
        "activation_id": ACTIVATION_ID,
        "activation_sequence": ACTIVATION_SEQUENCE,
        "config_version": CONFIG_VERSION,
        "decision": 1,
    }
    values.update(overrides)
    return JointDecisionSemanticFacts(**values)


class ExactAssertions:
    """Assert the exact exception type, not merely subclass compatibility."""

    def assert_exact(self, expected: type[Exception], fn, *args, **kwargs) -> None:  # type: ignore[no-untyped-def]
        with self.assertRaises(expected) as context:
            fn(*args, **kwargs)
        self.assertIs(type(context.exception), expected)


# --- A. Positive cases ---------------------------------------------------------


class PositiveBinding(unittest.TestCase):
    def setUp(self) -> None:
        self.evidence, self.witness_sk, self.witness_pk = _make_evidence()
        self.receipt = self.evidence.verification.receipt
        self.commit = _commit_facts()
        self.jd = _jd_facts()

    def test_a01_confirmed_full_match_succeeds(self) -> None:
        result = validate_witness_receipt_semantic_binding(self.evidence, self.commit, self.jd)
        self.assertIs(type(result), WitnessReceiptSemanticBindingResult)
        self.assertTrue(result.is_confirming_witness)

    def test_a02_disputed_full_match_succeeds(self) -> None:
        evidence, _, _ = _make_evidence(witness_decision=WITNESS_DECISION_DISPUTED)
        result = validate_witness_receipt_semantic_binding(evidence, self.commit, self.jd)
        self.assertFalse(result.is_confirming_witness)

    def test_a03_confirming_flag_exact_per_decision(self) -> None:
        confirmed = validate_witness_receipt_semantic_binding(self.evidence, self.commit, self.jd)
        evidence, _, _ = _make_evidence(witness_decision=WITNESS_DECISION_DISPUTED)
        disputed = validate_witness_receipt_semantic_binding(evidence, self.commit, self.jd)
        self.assertIs(confirmed.is_confirming_witness, True)
        self.assertIs(disputed.is_confirming_witness, False)

    def test_a04_identity_fields_come_from_verified_receipt(self) -> None:
        result = validate_witness_receipt_semantic_binding(self.evidence, self.commit, self.jd)
        self.assertEqual(result.witness_id, WITNESS_ID)
        self.assertEqual(result.external_witness_id, EXTERNAL_WITNESS_ID)
        self.assertEqual(result.witness_key_id, WITNESS_KEY_ID)

    def test_a05_digests_and_activation_fields_are_exact(self) -> None:
        result = validate_witness_receipt_semantic_binding(self.evidence, self.commit, self.jd)
        self.assertEqual(result.commit_record_digest, COMMIT_RECORD_DIGEST)
        self.assertEqual(result.joint_decision_digest, JOINT_DECISION_DIGEST)
        self.assertEqual(result.activation_id, ACTIVATION_ID)
        self.assertEqual(result.activation_sequence, ACTIVATION_SEQUENCE)
        self.assertEqual(result.config_version, CONFIG_VERSION)
        self.assertEqual(result.witness_decision, WITNESS_DECISION_CONFIRMED)

    def test_a06_counter_is_preserved_from_signed_receipt(self) -> None:
        result = validate_witness_receipt_semantic_binding(self.evidence, self.commit, self.jd)
        self.assertEqual(result.witness_counter, self.receipt.witness_counter)
        self.assertIs(type(result.witness_counter), int)

    def test_a07_output_dataclass_is_frozen(self) -> None:
        result = validate_witness_receipt_semantic_binding(self.evidence, self.commit, self.jd)
        with self.assertRaises(FrozenInstanceError):
            result.witness_counter = 9  # type: ignore[misc]
        with self.assertRaises(FrozenInstanceError):
            result.is_confirming_witness = False  # type: ignore[misc]

    def test_a08_module_docstring_records_non_proof_boundary(self) -> None:
        doc = semantics_mod.__doc__ or ""
        self.assertIn("INDEPENDENT SEMANTIC COMPARISON PRIMITIVE", doc)
        self.assertIn("CANNOT prove", doc)
        self.assertIn("caller preconditions", doc.lower())
        self.assertIn("NOT proofs", doc)

    def test_a09_validation_order_is_frozen(self) -> None:
        self.assertEqual(
            semantics_mod.VALIDATION_ORDER,
            (
                "receipt_evidence",
                "facts_context",
                "commit_record_digest",
                "joint_decision_digest",
                "activation_triple",
                "joint_decision_semantic",
                "witness_decision",
                "counter_passthrough",
            ),
        )


# --- B. Receipt evidence negative cases ---------------------------------------


class ReceiptEvidenceNegative(ExactAssertions, unittest.TestCase):
    def setUp(self) -> None:
        self.evidence, _, _ = _make_evidence()
        self.commit = _commit_facts()
        self.jd = _jd_facts()

    def test_b01_wrong_evidence_type(self) -> None:
        self.assert_exact(
            ReceiptEvidenceError,
            validate_witness_receipt_semantic_binding,
            {"not": "evidence"},
            self.commit,
            self.jd,
        )

    def test_b02_wrong_resolution_type(self) -> None:
        bad = WitnessReceiptTrustRootVerificationResult(
            resolution=object(), verification=self.evidence.verification
        )
        self.assert_exact(
            ReceiptEvidenceError,
            validate_witness_receipt_semantic_binding,
            bad,
            self.commit,
            self.jd,
        )

    def test_b03_wrong_verification_type(self) -> None:
        bad = WitnessReceiptTrustRootVerificationResult(
            resolution=self.evidence.resolution, verification=object()
        )
        self.assert_exact(
            ReceiptEvidenceError,
            validate_witness_receipt_semantic_binding,
            bad,
            self.commit,
            self.jd,
        )

    def test_b04_wrong_receipt_type(self) -> None:
        bad_verification = WitnessReceiptVerificationResult(
            receipt=object(),
            witness_public_key=self.evidence.verification.witness_public_key,
        )
        bad = WitnessReceiptTrustRootVerificationResult(
            resolution=self.evidence.resolution, verification=bad_verification
        )
        self.assert_exact(
            ReceiptEvidenceError,
            validate_witness_receipt_semantic_binding,
            bad,
            self.commit,
            self.jd,
        )

    def test_b05_witness_id_mismatch(self) -> None:
        bad = _evidence_with_resolution(
            self.evidence, replace(self.evidence.resolution, witness_id="other")
        )
        self.assert_exact(
            ReceiptEvidenceError,
            validate_witness_receipt_semantic_binding,
            bad,
            self.commit,
            self.jd,
        )

    def test_b06_external_witness_id_mismatch(self) -> None:
        bad = _evidence_with_resolution(
            self.evidence,
            replace(self.evidence.resolution, external_witness_id="ext-other"),
        )
        self.assert_exact(
            ReceiptEvidenceError,
            validate_witness_receipt_semantic_binding,
            bad,
            self.commit,
            self.jd,
        )

    def test_b07_witness_key_id_mismatch(self) -> None:
        bad = _evidence_with_resolution(
            self.evidence, replace(self.evidence.resolution, witness_key_id="wit-other")
        )
        self.assert_exact(
            ReceiptEvidenceError,
            validate_witness_receipt_semantic_binding,
            bad,
            self.commit,
            self.jd,
        )

    def test_b08_public_key_mismatch(self) -> None:
        other_key = bytes(32)
        self.assertNotEqual(other_key, self.evidence.resolution.public_key)
        bad = _evidence_with_resolution(
            self.evidence, replace(self.evidence.resolution, public_key=other_key)
        )
        self.assert_exact(
            ReceiptEvidenceError,
            validate_witness_receipt_semantic_binding,
            bad,
            self.commit,
            self.jd,
        )

    def test_b09_receipt_field_corruption_is_evidence_error(self) -> None:
        receipt = replace(self.evidence.verification.receipt)
        # B1 construction rejects -1, so bypass the dataclass __setattr__ only
        # in this test to exercise B6-A's defensive revalidation path.
        object.__setattr__(receipt, "witness_counter", -1)
        bad = _evidence_with_receipt(self.evidence, receipt)
        self.assert_exact(
            ReceiptEvidenceError,
            validate_witness_receipt_semantic_binding,
            bad,
            self.commit,
            self.jd,
        )


# --- C. COMMIT fact negative cases --------------------------------------------


class CommitFactNegative(ExactAssertions, unittest.TestCase):
    def setUp(self) -> None:
        self.evidence, _, _ = _make_evidence()
        self.commit = _commit_facts()
        self.jd = _jd_facts()

    def test_c01_record_digest_match(self) -> None:
        result = validate_witness_receipt_semantic_binding(self.evidence, self.commit, self.jd)
        self.assertEqual(result.commit_record_digest, COMMIT_RECORD_DIGEST)

    def test_c02_record_digest_mismatch(self) -> None:
        bad = _commit_facts(record_digest=bytes(32))
        self.assert_exact(
            CommitDigestMismatch,
            validate_witness_receipt_semantic_binding,
            self.evidence,
            bad,
            self.jd,
        )

    def test_c03_record_digest_wrong_length(self) -> None:
        self.assert_exact(CommitContextError, _commit_facts, record_digest=bytes(31))

    def test_c04_record_digest_wrong_type(self) -> None:
        self.assert_exact(CommitContextError, _commit_facts, record_digest=bytearray(32))

    def test_c05_bool_in_integer_field_rejected(self) -> None:
        for field in ("activation_sequence", "config_version"):
            with self.subTest(field=field):
                self.assert_exact(CommitContextError, _commit_facts, **{field: True})

    def test_c06_integer_out_of_range_rejected(self) -> None:
        for field in ("activation_sequence", "config_version"):
            with self.subTest(field=field):
                self.assert_exact(
                    CommitContextError, _commit_facts, **{field: UINT64_MAX + 1}
                )

    def test_c07_negative_integer_rejected(self) -> None:
        self.assert_exact(CommitContextError, _commit_facts, config_version=-1)

    def test_c08_activation_string_boundaries(self) -> None:
        self.assert_exact(CommitContextError, _commit_facts, activation_id="")
        self.assert_exact(CommitContextError, _commit_facts, activation_id="a\x00b")
        self.assert_exact(CommitContextError, _commit_facts, activation_id="a" * 129)

    def test_c09_wrong_facts_type(self) -> None:
        self.assert_exact(
            CommitContextError,
            validate_witness_receipt_semantic_binding,
            self.evidence,
            object(),
            self.jd,
        )

    def test_c10_post_construction_field_corruption_rejected(self) -> None:
        facts = _commit_facts()
        object.__setattr__(facts, "activation_sequence", True)
        self.assert_exact(
            CommitContextError,
            validate_witness_receipt_semantic_binding,
            self.evidence,
            facts,
            self.jd,
        )


# --- D. JointDecision fact negative cases -------------------------------------


class JointDecisionFactNegative(ExactAssertions, unittest.TestCase):
    def setUp(self) -> None:
        self.evidence, _, _ = _make_evidence()
        self.commit = _commit_facts()
        self.jd = _jd_facts()

    def test_d01_three_way_digest_match(self) -> None:
        result = validate_witness_receipt_semantic_binding(self.evidence, self.commit, self.jd)
        self.assertEqual(result.joint_decision_digest, JOINT_DECISION_DIGEST)

    def test_d02_receipt_commit_digest_mismatch(self) -> None:
        bad = _commit_facts(joint_decision_digest=bytes(32))
        self.assert_exact(
            JointDecisionDigestMismatch,
            validate_witness_receipt_semantic_binding,
            self.evidence,
            bad,
            self.jd,
        )

    def test_d03_commit_joint_decision_digest_mismatch(self) -> None:
        bad = _jd_facts(joint_decision_digest=bytes(32))
        self.assert_exact(
            JointDecisionDigestMismatch,
            validate_witness_receipt_semantic_binding,
            self.evidence,
            self.commit,
            bad,
        )

    def test_d04_joint_decision_digest_wrong_length(self) -> None:
        self.assert_exact(JointDecisionContextError, _jd_facts, joint_decision_digest=bytes(31))

    def test_d05_joint_decision_digest_wrong_type(self) -> None:
        self.assert_exact(
            JointDecisionContextError, _jd_facts, joint_decision_digest=memoryview(JOINT_DECISION_DIGEST)
        )

    def test_d06_reject_decision_cannot_bind(self) -> None:
        bad = _jd_facts(decision=2)
        self.assert_exact(
            JointDecisionSemanticError,
            validate_witness_receipt_semantic_binding,
            self.evidence,
            self.commit,
            bad,
        )

    def test_d07_unknown_decision_rejected_as_context_error(self) -> None:
        self.assert_exact(JointDecisionContextError, _jd_facts, decision=99)

    def test_d08_decision_bool_rejected(self) -> None:
        self.assert_exact(JointDecisionContextError, _jd_facts, decision=True)

    def test_d09_wrong_facts_type(self) -> None:
        self.assert_exact(
            JointDecisionContextError,
            validate_witness_receipt_semantic_binding,
            self.evidence,
            self.commit,
            object(),
        )

    def test_d10_joint_decision_digest_is_not_a_signature(self) -> None:
        self.assertIs(type(_jd_facts().joint_decision_digest), bytes)
        self.assertEqual(len(_jd_facts().joint_decision_digest), 32)
        self.assertNotIn("verify", semantics_mod._validate_joint_decision_fact_fields.__doc__ or "")


# --- E. Activation binding negative cases -------------------------------------


class ActivationBindingNegative(ExactAssertions, unittest.TestCase):
    def setUp(self) -> None:
        self.evidence, _, _ = _make_evidence()
        self.commit = _commit_facts()
        self.jd = _jd_facts()

    def test_e01_commit_activation_id_only_changed(self) -> None:
        bad = _commit_facts(activation_id="activation-other")
        self.assert_exact(
            ActivationBindingMismatch,
            validate_witness_receipt_semantic_binding,
            self.evidence,
            bad,
            self.jd,
        )

    def test_e02_joint_decision_activation_id_only_changed(self) -> None:
        bad = _jd_facts(activation_id="activation-other")
        self.assert_exact(
            ActivationBindingMismatch,
            validate_witness_receipt_semantic_binding,
            self.evidence,
            self.commit,
            bad,
        )

    def test_e03_commit_activation_sequence_only_changed(self) -> None:
        bad = _commit_facts(activation_sequence=ACTIVATION_SEQUENCE + 1)
        self.assert_exact(
            ActivationBindingMismatch,
            validate_witness_receipt_semantic_binding,
            self.evidence,
            bad,
            self.jd,
        )

    def test_e04_joint_decision_activation_sequence_only_changed(self) -> None:
        bad = _jd_facts(activation_sequence=ACTIVATION_SEQUENCE + 1)
        self.assert_exact(
            ActivationBindingMismatch,
            validate_witness_receipt_semantic_binding,
            self.evidence,
            self.commit,
            bad,
        )

    def test_e05_commit_config_version_only_changed(self) -> None:
        bad = _commit_facts(config_version=CONFIG_VERSION + 1)
        self.assert_exact(
            ActivationBindingMismatch,
            validate_witness_receipt_semantic_binding,
            self.evidence,
            bad,
            self.jd,
        )

    def test_e06_joint_decision_config_version_only_changed(self) -> None:
        bad = _jd_facts(config_version=CONFIG_VERSION + 1)
        self.assert_exact(
            ActivationBindingMismatch,
            validate_witness_receipt_semantic_binding,
            self.evidence,
            self.commit,
            bad,
        )


# --- F. Witness decision cases -------------------------------------------------


class WitnessDecisionCases(ExactAssertions, unittest.TestCase):
    def setUp(self) -> None:
        self.commit = _commit_facts()
        self.jd = _jd_facts()

    def test_f01_confirmed_value(self) -> None:
        evidence, _, _ = _make_evidence(witness_decision=WITNESS_DECISION_CONFIRMED)
        result = validate_witness_receipt_semantic_binding(evidence, self.commit, self.jd)
        self.assertEqual(result.witness_decision, 1)
        self.assertIs(result.is_confirming_witness, True)

    def test_f02_disputed_value(self) -> None:
        evidence, _, _ = _make_evidence(witness_decision=WITNESS_DECISION_DISPUTED)
        result = validate_witness_receipt_semantic_binding(evidence, self.commit, self.jd)
        self.assertEqual(result.witness_decision, 2)
        self.assertIs(result.is_confirming_witness, False)

    def test_f03_unknown_values_rejected(self) -> None:
        for value in (0, 3, 99, 255):
            with self.subTest(value=value):
                evidence, _, _ = _make_evidence(witness_decision=value)
                self.assert_exact(
                    WitnessDecisionError,
                    validate_witness_receipt_semantic_binding,
                    evidence,
                    self.commit,
                    self.jd,
                )

    def test_f04_unknown_value_never_returns_partial_result(self) -> None:
        evidence, _, _ = _make_evidence(witness_decision=7)
        with self.assertRaises(WitnessDecisionError) as context:
            validate_witness_receipt_semantic_binding(evidence, self.commit, self.jd)
        self.assertIs(type(context.exception), WitnessDecisionError)


# --- G. Counter passthrough cases ---------------------------------------------


class CounterPassthrough(unittest.TestCase):
    def setUp(self) -> None:
        self.commit = _commit_facts()
        self.jd = _jd_facts()

    def test_g01_counter_zero(self) -> None:
        evidence, _, _ = _make_evidence(witness_counter=0)
        result = validate_witness_receipt_semantic_binding(evidence, self.commit, self.jd)
        self.assertEqual(result.witness_counter, 0)
        self.assertIs(type(result.witness_counter), int)

    def test_g02_counter_positive(self) -> None:
        evidence, _, _ = _make_evidence(witness_counter=4242)
        result = validate_witness_receipt_semantic_binding(evidence, self.commit, self.jd)
        self.assertEqual(result.witness_counter, 4242)

    def test_g03_counter_uint64_max(self) -> None:
        evidence, _, _ = _make_evidence(witness_counter=UINT64_MAX)
        result = validate_witness_receipt_semantic_binding(evidence, self.commit, self.jd)
        self.assertEqual(result.witness_counter, UINT64_MAX)
        self.assertIs(type(result.witness_counter), int)

    def test_g04_no_implicit_conversion(self) -> None:
        evidence, _, _ = _make_evidence(witness_counter=1)
        result = validate_witness_receipt_semantic_binding(evidence, self.commit, self.jd)
        self.assertIs(result.witness_counter, evidence.verification.receipt.witness_counter)


# --- H. Combination and priority cases ----------------------------------------


class CombinationPriority(ExactAssertions, unittest.TestCase):
    def setUp(self) -> None:
        self.evidence, self.witness_sk, _ = _make_evidence()
        self.receipt = self.evidence.verification.receipt
        self.commit = _commit_facts()
        self.jd = _jd_facts()

    def test_h01_commit_digest_has_priority_over_later_conflicts(self) -> None:
        bad_evidence = _evidence_with_receipt(
            self.evidence, replace(self.receipt, witness_decision=99)
        )
        bad_commit = _commit_facts(record_digest=bytes(32), activation_id="other")
        bad_jd = _jd_facts(decision=2)
        self.assert_exact(
            CommitDigestMismatch,
            validate_witness_receipt_semantic_binding,
            bad_evidence,
            bad_commit,
            bad_jd,
        )

    def test_h02_joint_decision_digest_has_priority_over_activation_and_semantic(self) -> None:
        bad_commit = _commit_facts(joint_decision_digest=bytes(32), activation_id="other")
        bad_jd = _jd_facts(joint_decision_digest=bytes(32), activation_id="other", decision=2)
        self.assert_exact(
            JointDecisionDigestMismatch,
            validate_witness_receipt_semantic_binding,
            self.evidence,
            bad_commit,
            bad_jd,
        )

    def test_h03_activation_has_priority_over_joint_decision_semantic(self) -> None:
        bad_commit = _commit_facts(activation_id="other")
        bad_jd = _jd_facts(activation_id="other", decision=2)
        self.assert_exact(
            ActivationBindingMismatch,
            validate_witness_receipt_semantic_binding,
            self.evidence,
            bad_commit,
            bad_jd,
        )

    def test_h04_joint_decision_semantic_has_priority_over_witness_decision(self) -> None:
        bad_evidence = _evidence_with_receipt(
            self.evidence, replace(self.receipt, witness_decision=99)
        )
        self.assert_exact(
            JointDecisionSemanticError,
            validate_witness_receipt_semantic_binding,
            bad_evidence,
            self.commit,
            _jd_facts(decision=2),
        )


# --- I. Invariant and side-effect boundary cases -------------------------------


class InvariantBoundary(unittest.TestCase):
    def setUp(self) -> None:
        self.evidence, _, _ = _make_evidence()
        self.commit = _commit_facts()
        self.jd = _jd_facts()

    def test_i01_inputs_are_not_modified(self) -> None:
        evidence_before = copy.deepcopy(self.evidence)
        commit_before = copy.deepcopy(self.commit)
        jd_before = copy.deepcopy(self.jd)
        validate_witness_receipt_semantic_binding(self.evidence, self.commit, self.jd)
        self.assertEqual(self.evidence, evidence_before)
        self.assertEqual(self.commit, commit_before)
        self.assertEqual(self.jd, jd_before)

    def test_i02_no_duplicate_verification_or_resolution_or_ccj_or_io(self) -> None:
        forbidden = AssertionError("B6-A must not call this upstream/side-effecting API")
        with patch(
            "online_budget.iam_witness_receipt_verifier.verify_receipt_v2",
            side_effect=forbidden,
        ) as verify_mock, patch(
            "online_budget.iam_witness_key_resolution.verify_receipt_v2_with_trust_root",
            side_effect=forbidden,
        ) as combined_mock, patch(
            "online_budget.iam_witness_key_resolution.resolve_witness_receipt_public_key",
            side_effect=forbidden,
        ) as resolve_mock, patch(
            "online_budget.iam_witness_key_resolution.create_verified_trust_root_snapshot",
            side_effect=forbidden,
        ) as snapshot_mock, patch(
            "online_budget.iam_witness_receipt.decode_receipt_v2",
            side_effect=forbidden,
        ) as decode_mock, patch(
            "online_budget.iam_witness_receipt.build_unsigned_bytes",
            side_effect=forbidden,
        ) as unsigned_mock, patch(
            "cryptography.hazmat.primitives.asymmetric.ed25519.Ed25519PublicKey.verify",
            side_effect=forbidden,
        ) as ed25519_mock, patch(
            "online_budget.iam_ccj.parse_ccj_bytes", side_effect=forbidden
        ) as parse_mock, patch(
            "online_budget.iam_ccj.scan_commit_candidate", side_effect=forbidden
        ) as scan_mock, patch(
            "online_budget.iam_ccj.CcjFrame", side_effect=forbidden
        ) as frame_mock, patch(
            "sqlite3.connect", side_effect=forbidden
        ) as sqlite_mock, patch(
            "time.time", side_effect=forbidden
        ) as time_mock, patch(
            "socket.socket.connect", side_effect=forbidden
        ) as socket_mock:
            result = validate_witness_receipt_semantic_binding(
                self.evidence, self.commit, self.jd
            )

        self.assertIs(type(result), WitnessReceiptSemanticBindingResult)
        for mock in (
            verify_mock,
            combined_mock,
            resolve_mock,
            snapshot_mock,
            decode_mock,
            unsigned_mock,
            ed25519_mock,
            parse_mock,
            scan_mock,
            frame_mock,
            sqlite_mock,
            time_mock,
            socket_mock,
        ):
            mock.assert_not_called()

    def test_i03_repeated_calls_are_deterministic_without_counter_state(self) -> None:
        first = validate_witness_receipt_semantic_binding(self.evidence, self.commit, self.jd)
        second = validate_witness_receipt_semantic_binding(self.evidence, self.commit, self.jd)
        self.assertEqual(first, second)
        self.assertEqual(
            set(vars(first)),
            {
                "witness_id",
                "external_witness_id",
                "witness_key_id",
                "commit_record_digest",
                "joint_decision_digest",
                "activation_id",
                "activation_sequence",
                "config_version",
                "witness_counter",
                "witness_decision",
                "is_confirming_witness",
            },
        )

    def test_i04_error_taxonomy_is_exact(self) -> None:
        classes = (
            ReceiptEvidenceError,
            CommitContextError,
            JointDecisionContextError,
            CommitDigestMismatch,
            JointDecisionDigestMismatch,
            ActivationBindingMismatch,
            JointDecisionSemanticError,
            WitnessDecisionError,
        )
        for cls in classes:
            with self.subTest(cls=cls.__name__):
                self.assertTrue(issubclass(cls, WitnessReceiptSemanticError))
                self.assertTrue(issubclass(cls, ValueError))

    def test_i05_no_protocol_constant_redefinition(self) -> None:
        self.assertEqual(semantics_mod.WITNESS_DECISION_CONFIRMED, 1)
        self.assertEqual(semantics_mod.WITNESS_DECISION_DISPUTED, 2)
        self.assertEqual(semantics_mod.JOINT_DECISION_ACTIVATE, 1)
        self.assertEqual(semantics_mod.JOINT_DECISION_REJECT, 2)


if __name__ == "__main__":
    unittest.main()
