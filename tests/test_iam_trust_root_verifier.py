"""Tests for MVP-02-03 Trust Root verification composition.

All vectors are built with real Ed25519 key pairs and real signatures over the
frozen domain-separated signing input. The two underlying verifiers are never
mocked; only their real exceptions and real result objects are observed.
"""

from __future__ import annotations

import copy
import hashlib
import unittest
from dataclasses import FrozenInstanceError

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from online_budget.canonical import b64encode, canonical_json_bytes, public_key_bytes
from online_budget.iam_trust_root import (
    ALGORITHM_SUITE,
    BOOTSTRAP_VERSION,
    DOMAIN_TRUST_ROOT,
    SCHEMA,
    AnchorValidationError,
    TrustRootDigestError,
    TrustRootSignatureError,
)
from online_budget.iam_trust_root_keys import (
    KeyRecordEncodingError,
    KeyRecordReferenceError,
    KeyRecordRevocationError,
    KeyRecordTimeError,
    validate_trust_root_key_records,
)
from online_budget.iam_trust_root_verifier import (
    TrustRootConfigurationVerificationResult,
    verify_trust_root_configuration,
)
from online_budget.iam_trust_root import verify_trust_root

NOW = 1_700_000_000
EPOCH = 10
NB = NOW - 1000
EXP = NOW + 1000
FAR_EPOCH = 2**64 - 1


# --- independent vector builder ------------------------------------------------


def _domain_sha256(raw: bytes) -> bytes:
    return hashlib.sha256(DOMAIN_TRUST_ROOT + raw).digest()


def _sha256_text(raw: bytes) -> str:
    return "sha256:" + raw.hex()


def _pk_b64() -> str:
    key = Ed25519PrivateKey.generate()
    return b64encode(public_key_bytes(key.public_key()))


def _identity(witness_id: str = "wid-1") -> dict:
    return {
        "witness_id": witness_id,
        "display_name": "Human-readable label",
        "not_before": NB,
        "expiry": EXP,
        "revoked": False,
        "revocation_epoch": FAR_EPOCH,
    }


def _key_record(identity_field: str | None, purpose: str) -> dict:
    record = {
        "public_key": _pk_b64(),
        "key_purpose": purpose,
        "not_before": NB,
        "expiry": EXP,
        "revoked": False,
        "revocation_epoch": FAR_EPOCH,
    }
    if identity_field is not None:
        record[identity_field] = (
            "dec-1" if identity_field == "decider_id"
            else "act-1" if identity_field == "actor_id"
            else "wrt-1"
        )
    return record


def _six_tables() -> dict:
    return {
        "witness_identity": {"wid-1": _identity("wid-1")},
        "decider_keys": {"dec-1": _key_record("decider_id", "decision")},
        "actor_keys": {"act-1": _key_record("actor_id", "activation_confirmation")},
        "writer_key_id": "wrt-1",
        "writer_keys": {"wrt-1": _key_record("writer_id", "writer_frame")},
        "witness_keys": {"wid-1": {"wit-1": _key_record(None, "witness_receipt")}},
        "external_witness_map": {"ext-1": {"witness_id": "wid-1"}},
    }


def _make_vector(*, mutate=None, tamper_signature: bool = False):
    """Build (anchor, trust_root) with a real signature over fields 1-14.

    ``mutate`` is applied BEFORE signing, so a deliberately invalid key record
    can still have a valid Trust Root signature and a matching anchor digest.
    """
    key = Ed25519PrivateKey.generate()
    raw_public = public_key_bytes(key.public_key())
    key_digest = _domain_sha256(raw_public)

    unsigned = {
        "schema": SCHEMA,
        "deployment_id": "dep-A",
        "root_key_digest": _sha256_text(key_digest),
        "root_cert_digest": "",
        "min_base": 1,
        "algorithm_suite": ALGORITHM_SUITE,
        **_six_tables(),
        "trust_root_version": 3,
    }
    assert len(unsigned) == 14
    if mutate is not None:
        mutate(unsigned)

    signing_input = DOMAIN_TRUST_ROOT + canonical_json_bytes(unsigned)
    signature = b"\x00" * 64 if tamper_signature else key.sign(signing_input)

    trust_root = dict(unsigned)
    trust_root["trust_root_signature"] = b64encode(signature)
    trust_root_digest = _domain_sha256(canonical_json_bytes(unsigned))

    anchor = {
        "bootstrap_version": BOOTSTRAP_VERSION,
        "deployment_id_expected": "dep-A",
        "root_public_key": raw_public,
        "root_key_digest_expected": key_digest,
        "bootstrap_root_digest": trust_root_digest,
        "current_trust_root_digest": trust_root_digest,
        "algorithm_suite_expected": ALGORITHM_SUITE,
        "bootstrap_epoch": 1,
    }
    return anchor, trust_root


def _expire_decider(tr: dict) -> None:
    tr["decider_keys"]["dec-1"]["expiry"] = NOW - 1


def _bad_public_key(tr: dict) -> None:
    tr["actor_keys"]["act-1"]["public_key"] = "not base64!!"


def _revoke_writer(tr: dict) -> None:
    tr["writer_keys"]["wrt-1"]["revoked"] = True


def _break_writer_reference(tr: dict) -> None:
    tr["writer_key_id"] = "missing"


def _collide_key_id(tr: dict) -> None:
    tr["actor_keys"]["dec-1"] = _key_record("actor_id", "activation_confirmation")


# --- shared assertion helper ---------------------------------------------------


class CompositionTestCase(unittest.TestCase):
    def _assert_rejected(self, exc_type, anchor, trust_root, **kwargs):
        """Assert fail-closed rejection with no partially returned result."""
        result = None
        try:
            result = verify_trust_root_configuration(anchor, trust_root, **kwargs)
        except exc_type:
            pass
        else:
            self.fail(f"expected {exc_type.__name__} but verification returned")
        self.assertIsNone(result)


# --- required coverage ---------------------------------------------------------


class HappyPath(CompositionTestCase):
    def test_01_full_valid_anchor_and_trust_root_passes(self):
        anchor, tr = _make_vector()
        result = verify_trust_root_configuration(
            anchor, tr, current_time=NOW, current_epoch=EPOCH
        )
        self.assertIsInstance(result, TrustRootConfigurationVerificationResult)
        self.assertEqual(result.trust_root, verify_trust_root(anchor, tr))
        self.assertEqual(
            result.key_records,
            validate_trust_root_key_records(tr, current_time=NOW, current_epoch=EPOCH),
        )
        self.assertEqual(result.trust_root.deployment_id, "dep-A")
        self.assertEqual(result.trust_root.trust_root_version, 3)
        self.assertEqual(result.key_records.as_dict(), {
            "decider_key_count": 1,
            "actor_key_count": 1,
            "writer_key_count": 1,
            "witness_key_count": 1,
            "witness_identity_count": 1,
            "external_witness_count": 1,
        })

    def test_02_result_is_immutable(self):
        anchor, tr = _make_vector()
        result = verify_trust_root_configuration(
            anchor, tr, current_time=NOW, current_epoch=EPOCH
        )
        with self.assertRaises(FrozenInstanceError):
            result.trust_root = None  # type: ignore[misc]


class Mvp0201Rejections(CompositionTestCase):
    def test_03_invalid_bootstrap_anchor_rejected(self):
        anchor, tr = _make_vector()
        anchor["bootstrap_version"] = 2
        self._assert_rejected(
            AnchorValidationError, anchor, tr, current_time=NOW, current_epoch=EPOCH
        )

    def test_04_trust_root_digest_mismatch_rejected(self):
        anchor, tr = _make_vector()
        wrong = hashlib.sha256(b"wrong").digest()
        anchor["bootstrap_root_digest"] = wrong
        anchor["current_trust_root_digest"] = wrong
        self._assert_rejected(
            TrustRootDigestError, anchor, tr, current_time=NOW, current_epoch=EPOCH
        )

    def test_05_trust_root_signature_error_rejected(self):
        anchor, tr = _make_vector(tamper_signature=True)
        self._assert_rejected(
            TrustRootSignatureError, anchor, tr, current_time=NOW, current_epoch=EPOCH
        )


class Mvp0202Rejections(CompositionTestCase):
    def test_06_valid_signature_but_invalid_key_record_rejected(self):
        anchor, tr = _make_vector(mutate=_expire_decider)
        self._assert_rejected(
            KeyRecordTimeError, anchor, tr, current_time=NOW, current_epoch=EPOCH
        )

    def test_07_public_key_encoding_error_rejected(self):
        anchor, tr = _make_vector(mutate=_bad_public_key)
        self._assert_rejected(
            KeyRecordEncodingError, anchor, tr, current_time=NOW, current_epoch=EPOCH
        )

    def test_08_expired_or_revoked_key_rejected(self):
        cases = [
            ("expired", _expire_decider, KeyRecordTimeError),
            ("revoked", _revoke_writer, KeyRecordRevocationError),
        ]
        for label, mutate, exc_type in cases:
            with self.subTest(label=label):
                anchor, tr = _make_vector(mutate=mutate)
                self._assert_rejected(
                    exc_type, anchor, tr, current_time=NOW, current_epoch=EPOCH
                )

    def test_09_cross_table_reference_conflict_rejected(self):
        cases = [
            ("missing_writer_reference", _break_writer_reference),
            ("cross_role_key_id_collision", _collide_key_id),
        ]
        for label, mutate in cases:
            with self.subTest(label=label):
                anchor, tr = _make_vector(mutate=mutate)
                self._assert_rejected(
                    KeyRecordReferenceError,
                    anchor,
                    tr,
                    current_time=NOW,
                    current_epoch=EPOCH,
                )

    def test_10_wrong_current_time_or_epoch_type_rejected(self):
        anchor, tr = _make_vector()
        self._assert_rejected(
            KeyRecordTimeError, anchor, tr, current_time=True, current_epoch=EPOCH
        )
        anchor, tr = _make_vector()
        self._assert_rejected(
            KeyRecordRevocationError,
            anchor,
            tr,
            current_time=NOW,
            current_epoch="10",
        )


class BoundaryProperties(CompositionTestCase):
    def test_11_inputs_are_unchanged_on_success_and_failure(self):
        anchor, tr = _make_vector()
        anchor_before = copy.deepcopy(anchor)
        tr_before = copy.deepcopy(tr)
        verify_trust_root_configuration(
            anchor, tr, current_time=NOW, current_epoch=EPOCH
        )
        self.assertEqual(anchor, anchor_before)
        self.assertEqual(tr, tr_before)

        bad_anchor, bad_tr = _make_vector(mutate=_expire_decider)
        bad_anchor_before = copy.deepcopy(bad_anchor)
        bad_tr_before = copy.deepcopy(bad_tr)
        self._assert_rejected(
            KeyRecordTimeError,
            bad_anchor,
            bad_tr,
            current_time=NOW,
            current_epoch=EPOCH,
        )
        self.assertEqual(bad_anchor, bad_anchor_before)
        self.assertEqual(bad_tr, bad_tr_before)

    def test_12_mvp0201_rejects_before_unauthenticated_key_records(self):
        """Invalid signature plus invalid key record must fail at MVP-02-01."""
        anchor, tr = _make_vector(mutate=_expire_decider, tamper_signature=True)
        # If key records were processed first, KeyRecordTimeError would surface.
        self._assert_rejected(
            TrustRootSignatureError,
            anchor,
            tr,
            current_time=NOW,
            current_epoch=EPOCH,
        )


if __name__ == "__main__":
    unittest.main()
