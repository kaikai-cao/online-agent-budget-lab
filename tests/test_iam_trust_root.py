"""Tests for MVP-02-01 fixed Bootstrap Root verification core.

Every test vector is built by an independent helper that generates a real
Ed25519 key pair and produces a real signature over the protocol signing
input. No verification logic is mocked.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from online_budget.canonical import b64encode, canonical_json_bytes, public_key_bytes
from online_budget.iam_trust_root import (
    ALGORITHM_SUITE,
    BOOTSTRAP_VERSION,
    DOMAIN_TRUST_ROOT,
    RAW32_LEN,
    SCHEMA,
    AnchorValidationError,
    TrustRootBindingError,
    TrustRootDigestError,
    TrustRootSignatureError,
    TrustRootStructureError,
    TrustRootVerificationError,
    verify_trust_root,
    validate_bootstrap_anchor,
)


# --- independent vector builder ------------------------------------------------


def _domain_sha256(raw: bytes) -> bytes:
    return hashlib.sha256(DOMAIN_TRUST_ROOT + raw).digest()


def _sha256_text(raw: bytes) -> str:
    return "sha256:" + raw.hex()


def _make_vector(private_key: Ed25519PrivateKey | None = None, *, deployment_id: str = "dep-A"):
    """Build (anchor, trust_root) with a real signature over fields 1-14."""
    key = private_key or Ed25519PrivateKey.generate()
    raw_public = public_key_bytes(key.public_key())
    key_digest = _domain_sha256(raw_public)

    tr = {
        "schema": SCHEMA,
        "deployment_id": deployment_id,
        "root_key_digest": _sha256_text(key_digest),
        "root_cert_digest": "",  # schema-preserved; not validated in MVP-02-01
        "min_base": 1,
        "algorithm_suite": ALGORITHM_SUITE,
        "witness_identity": {},
        "decider_keys": {},
        "actor_keys": {},
        "writer_key_id": "writer-1",
        "writer_keys": {},
        "witness_keys": {},
        "external_witness_map": {},
        "trust_root_version": 3,
    }
    signing_input = DOMAIN_TRUST_ROOT + canonical_json_bytes(tr)
    tr["trust_root_signature"] = b64encode(key.sign(signing_input))
    tr_digest = _domain_sha256(canonical_json_bytes({k: tr[k] for k in tr if k != "trust_root_signature"}))

    anchor = {
        "bootstrap_version": BOOTSTRAP_VERSION,
        "deployment_id_expected": deployment_id,
        "root_public_key": raw_public,
        "root_key_digest_expected": key_digest,
        "bootstrap_root_digest": tr_digest,
        "current_trust_root_digest": tr_digest,
        "algorithm_suite_expected": ALGORITHM_SUITE,
        "bootstrap_epoch": 1,
    }
    return anchor, tr, key


class TrustRootHappyPath(unittest.TestCase):
    def test_01_valid_anchor_and_trust_root_passes(self):
        anchor, tr, _ = _make_vector()
        result = verify_trust_root(anchor, tr)
        self.assertEqual(result.deployment_id, "dep-A")
        self.assertEqual(result.trust_root_version, 3)
        self.assertEqual(len(result.root_key_digest), RAW32_LEN)
        self.assertEqual(len(result.trust_root_digest), RAW32_LEN)

    def test_01b_validate_anchor_standalone_is_pure(self):
        anchor, _, _ = _make_vector()
        self.assertIsNone(validate_bootstrap_anchor(anchor))

    def test_01c_result_digests_match_recomputed_protocol_values(self):
        anchor, tr, _ = _make_vector()
        result = verify_trust_root(anchor, tr)
        self.assertEqual(result.root_key_digest, _domain_sha256(anchor["root_public_key"]))
        unsigned = {k: tr[k] for k in tr if k != "trust_root_signature"}
        self.assertEqual(result.trust_root_digest, _domain_sha256(canonical_json_bytes(unsigned)))

    def test_01d_domain_separation_is_used_not_bare_sha256(self):
        """Proof the implementation did not use digest()/public_key_digest()."""
        anchor, tr, _ = _make_vector()
        result = verify_trust_root(anchor, tr)
        bare_key_digest = hashlib.sha256(anchor["root_public_key"]).digest()
        bare_tr_digest = hashlib.sha256(canonical_json_bytes(tr)).digest()
        self.assertNotEqual(result.root_key_digest, bare_key_digest)
        self.assertNotEqual(result.trust_root_digest, bare_tr_digest)

    def test_01e_frozen_domain_constant_is_19_bytes(self):
        self.assertEqual(DOMAIN_TRUST_ROOT, b"IAM2-TRUST-ROOT-v1\x00")
        self.assertEqual(len(DOMAIN_TRUST_ROOT), 19)
        self.assertEqual(BOOTSTRAP_VERSION, 1)
        self.assertEqual(SCHEMA, "IAM2-TRUST-ROOT-v1")
        self.assertEqual(ALGORITHM_SUITE, "Ed25519-SHA256-v1")


class SignatureAndDigestFailures(unittest.TestCase):
    def test_02_wrong_public_key_fails(self):
        anchor, tr, _ = _make_vector()
        other_key = Ed25519PrivateKey.generate()
        anchor["root_public_key"] = public_key_bytes(other_key.public_key())
        with self.assertRaises(TrustRootDigestError):
            verify_trust_root(anchor, tr)

    def test_03_tampered_signature_fails(self):
        anchor, tr, key = _make_vector()
        other_key = Ed25519PrivateKey.generate()
        unsigned = {k: tr[k] for k in tr if k != "trust_root_signature"}
        tr["trust_root_signature"] = b64encode(
            other_key.sign(DOMAIN_TRUST_ROOT + canonical_json_bytes(unsigned))
        )
        with self.assertRaises(TrustRootSignatureError):
            verify_trust_root(anchor, tr)

    def test_04_trust_root_digest_mismatch_fails(self):
        anchor, tr, _ = _make_vector()
        anchor["bootstrap_root_digest"] = hashlib.sha256(b"wrong").digest()
        anchor["current_trust_root_digest"] = anchor["bootstrap_root_digest"]
        with self.assertRaises(TrustRootDigestError):
            verify_trust_root(anchor, tr)

    def test_05_root_key_digest_mismatch_fails(self):
        anchor, tr, _ = _make_vector()
        anchor["root_key_digest_expected"] = hashlib.sha256(b"wrong").digest()
        with self.assertRaises(TrustRootDigestError):
            verify_trust_root(anchor, tr)

    def test_06_bootstrap_and_current_digest_mismatch_fails(self):
        anchor, tr, _ = _make_vector()
        anchor["current_trust_root_digest"] = hashlib.sha256(b"other").digest()
        with self.assertRaises(TrustRootDigestError):
            verify_trust_root(anchor, tr)

    def test_14a_digest_equal_but_invalid_signature_fails(self):
        anchor, tr, _ = _make_vector()
        unsigned = {k: tr[k] for k in tr if k != "trust_root_signature"}
        tr["trust_root_signature"] = b64encode(b"\x00" * 64)
        self.assertEqual(len(unsigned), 14)
        with self.assertRaises(TrustRootSignatureError):
            verify_trust_root(anchor, tr)

    def test_14b_signed_by_other_key_with_anchor_digests_recomputed_fails(self):
        anchor, tr, _ = _make_vector()
        other_key = Ed25519PrivateKey.generate()
        raw_other = public_key_bytes(other_key.public_key())
        unsigned = {k: tr[k] for k in tr if k != "trust_root_signature"}
        # Make anchor digest fields internally consistent with the other key,
        # and make trust_root_signature valid for the other key. The overall
        # trust root digest then no longer matches the anchor -> fail closed.
        anchor["root_public_key"] = raw_other
        anchor["root_key_digest_expected"] = _domain_sha256(raw_other)
        tr["root_key_digest"] = _sha256_text(_domain_sha256(raw_other))
        tr["trust_root_signature"] = b64encode(
            other_key.sign(DOMAIN_TRUST_ROOT + canonical_json_bytes(unsigned))
        )
        with self.assertRaises(TrustRootVerificationError):
            verify_trust_root(anchor, tr)


class BindingAndStructureFailures(unittest.TestCase):
    def test_07_deployment_binding_failure(self):
        anchor, tr, _ = _make_vector()
        tr["deployment_id"] = "dep-B"
        with self.assertRaises(TrustRootBindingError):
            verify_trust_root(anchor, tr)

    def test_08_algorithm_suite_mismatch(self):
        anchor, tr, _ = _make_vector()
        tr["algorithm_suite"] = "Ed25519-SHA512-v1"
        with self.assertRaises(TrustRootBindingError):
            verify_trust_root(anchor, tr)

    def test_09_schema_mismatch(self):
        anchor, tr, _ = _make_vector()
        tr["schema"] = "IAM2-TRUST-ROOT-v2"
        with self.assertRaises(TrustRootBindingError):
            verify_trust_root(anchor, tr)

    def test_10_bootstrap_version_unsupported(self):
        anchor, tr, _ = _make_vector()
        anchor["bootstrap_version"] = 2
        with self.assertRaises(AnchorValidationError):
            verify_trust_root(anchor, tr)

    def test_11_trust_root_version_below_min_base(self):
        anchor, tr, _ = _make_vector()
        tr["min_base"] = 4
        with self.assertRaises(TrustRootBindingError):
            verify_trust_root(anchor, tr)

    def test_15a_trust_root_missing_field(self):
        anchor, tr, _ = _make_vector()
        del tr["writer_key_id"]
        with self.assertRaises(TrustRootStructureError):
            verify_trust_root(anchor, tr)

    def test_15b_trust_root_extra_field(self):
        anchor, tr, _ = _make_vector()
        tr["extra_field"] = 1
        with self.assertRaises(TrustRootStructureError):
            verify_trust_root(anchor, tr)

    def test_15c_anchor_missing_field(self):
        anchor, tr, _ = _make_vector()
        del anchor["bootstrap_epoch"]
        with self.assertRaises(AnchorValidationError):
            verify_trust_root(anchor, tr)

    def test_15d_anchor_extra_field(self):
        anchor, tr, _ = _make_vector()
        anchor["extra_field"] = 1
        with self.assertRaises(AnchorValidationError):
            verify_trust_root(anchor, tr)

    def test_root_cert_digest_cannot_substitute_root_key_digest(self):
        anchor, tr, _ = _make_vector()
        other_digest = _domain_sha256(public_key_bytes(Ed25519PrivateKey.generate().public_key()))
        tr["root_key_digest"] = "sha256:" + "00" * 32
        tr["root_cert_digest"] = _sha256_text(other_digest)
        with self.assertRaises(TrustRootVerificationError):
            verify_trust_root(anchor, tr)

    def test_root_cert_digest_non_string_rejected(self):
        anchor, tr, _ = _make_vector()
        tr["root_cert_digest"] = 123
        with self.assertRaises(TrustRootStructureError):
            verify_trust_root(anchor, tr)

    def test_map_fields_must_be_mappings(self):
        anchor, tr, _ = _make_vector()
        tr["decider_keys"] = []
        with self.assertRaises(TrustRootStructureError):
            verify_trust_root(anchor, tr)


class Uint64Cases(unittest.TestCase):
    def _assert_uint64_field_rejected(self, field, obj_name, bad_value, exc_type):
        anchor, tr, _ = _make_vector()
        target = anchor if obj_name == "anchor" else tr
        target[field] = bad_value
        with self.assertRaises(exc_type):
            verify_trust_root(anchor, tr)

    def test_12_anchor_bootstrap_version_bool_rejected(self):
        self._assert_uint64_field_rejected("bootstrap_version", "anchor", True, AnchorValidationError)
        self._assert_uint64_field_rejected("bootstrap_version", "anchor", False, AnchorValidationError)

    def test_12_anchor_bootstrap_epoch_bool_rejected(self):
        self._assert_uint64_field_rejected("bootstrap_epoch", "anchor", True, AnchorValidationError)

    def test_12_anchor_bootstrap_epoch_negative_rejected(self):
        self._assert_uint64_field_rejected("bootstrap_epoch", "anchor", -1, AnchorValidationError)

    def test_12_anchor_bootstrap_epoch_over_upper_bound_rejected(self):
        self._assert_uint64_field_rejected("bootstrap_epoch", "anchor", 2**64, AnchorValidationError)

    def test_12_anchor_bootstrap_epoch_boundaries_accepted(self):
        for value in (0, 2**64 - 1):
            anchor, tr, _ = _make_vector()
            anchor["bootstrap_epoch"] = value
            verify_trust_root(anchor, tr)  # must not raise

    def test_12_trust_root_version_bool_rejected(self):
        self._assert_uint64_field_rejected(
            "trust_root_version", "tr", True, TrustRootStructureError
        )

    def test_12_min_base_negative_rejected(self):
        self._assert_uint64_field_rejected("min_base", "tr", -1, TrustRootStructureError)

    def test_12_min_base_over_upper_bound_rejected(self):
        self._assert_uint64_field_rejected("min_base", "tr", 2**64, TrustRootStructureError)

    def test_12_min_base_string_rejected(self):
        self._assert_uint64_field_rejected("min_base", "tr", "1", TrustRootStructureError)

    def test_12_min_base_float_rejected(self):
        self._assert_uint64_field_rejected("min_base", "tr", 1.0, TrustRootStructureError)

    def test_12_trust_root_version_string_rejected(self):
        self._assert_uint64_field_rejected(
            "trust_root_version", "tr", "3", TrustRootStructureError
        )


class AnchorBytesAndTypeCases(unittest.TestCase):
    def _assert_anchor_field_rejected(self, field, bad_value):
        anchor, tr, _ = _make_vector()
        anchor[field] = bad_value
        with self.assertRaises(AnchorValidationError):
            verify_trust_root(anchor, tr)

    def test_13_public_key_length_short(self):
        self._assert_anchor_field_rejected("root_public_key", b"\x00" * 31)

    def test_13_public_key_length_long(self):
        self._assert_anchor_field_rejected("root_public_key", b"\x00" * 33)

    def test_13_digest_length_wrong(self):
        self._assert_anchor_field_rejected("root_key_digest_expected", b"\x00" * 31)

    def test_13_public_key_bytearray_rejected(self):
        anchor, tr, _ = _make_vector()
        anchor["root_public_key"] = bytearray(anchor["root_public_key"])
        with self.assertRaises(AnchorValidationError):
            verify_trust_root(anchor, tr)

    def test_13_public_key_memoryview_rejected(self):
        anchor, tr, _ = _make_vector()
        anchor["root_public_key"] = memoryview(anchor["root_public_key"])
        with self.assertRaises(AnchorValidationError):
            verify_trust_root(anchor, tr)

    def test_13_public_key_hex_string_rejected(self):
        anchor, tr, _ = _make_vector()
        anchor["root_public_key"] = anchor["root_public_key"].hex()
        with self.assertRaises(AnchorValidationError):
            verify_trust_root(anchor, tr)

    def test_13_bootstrap_digest_string_rejected(self):
        self._assert_anchor_field_rejected(
            "bootstrap_root_digest", "sha256:" + "00" * 32
        )

    def test_anchor_not_mapping_rejected(self):
        anchor, tr, _ = _make_vector()
        with self.assertRaises(AnchorValidationError):
            verify_trust_root([], tr)

    def test_trust_root_not_mapping_rejected(self):
        anchor, tr, _ = _make_vector()
        with self.assertRaises(TrustRootStructureError):
            verify_trust_root(anchor, [])


class SignatureEncodingCases(unittest.TestCase):
    def test_14_base64_illegal_characters_rejected(self):
        anchor, tr, _ = _make_vector()
        tr["trust_root_signature"] = "not-valid-base64!!!"
        with self.assertRaises(TrustRootSignatureError):
            verify_trust_root(anchor, tr)

    def test_14_decoded_signature_wrong_length(self):
        anchor, tr, _ = _make_vector()
        tr["trust_root_signature"] = base64.b64encode(b"\x00" * 63).decode("ascii")
        with self.assertRaises(TrustRootSignatureError):
            verify_trust_root(anchor, tr)

    def test_14_signature_not_string_rejected(self):
        anchor, tr, _ = _make_vector()
        tr["trust_root_signature"] = 123
        with self.assertRaises(TrustRootStructureError):
            verify_trust_root(anchor, tr)

    def test_14_signature_field_must_not_be_in_canonical_input(self):
        """Tampering with field 15 changes signature validity but not digest."""
        anchor, tr, _ = _make_vector()
        original = tr["trust_root_signature"]
        # Change only field 15 by replacing it with a freshly encoded but
        # invalid 64-byte signature; digest inputs (fields 1-14) stay intact.
        tr["trust_root_signature"] = b64encode(b"\x11" * 64)
        self.assertNotEqual(original, tr["trust_root_signature"])
        with self.assertRaises(TrustRootSignatureError):
            verify_trust_root(anchor, tr)


class DigestFormatCases(unittest.TestCase):
    def test_root_key_digest_upper_case_hex_rejected(self):
        anchor, tr, _ = _make_vector()
        tr["root_key_digest"] = tr["root_key_digest"].upper().replace("SHA256:", "sha256:")
        with self.assertRaises(TrustRootDigestError):
            verify_trust_root(anchor, tr)

    def test_root_key_digest_missing_prefix_rejected(self):
        anchor, tr, _ = _make_vector()
        tr["root_key_digest"] = tr["root_key_digest"][7:]
        with self.assertRaises(TrustRootDigestError):
            verify_trust_root(anchor, tr)

    def test_inputs_are_not_mutated(self):
        anchor, tr, _ = _make_vector()
        anchor_copy = copy.deepcopy(anchor)
        tr_copy = copy.deepcopy(tr)
        verify_trust_root(anchor, tr)
        self.assertEqual(anchor, anchor_copy)
        self.assertEqual(tr, tr_copy)


if __name__ == "__main__":
    unittest.main()
