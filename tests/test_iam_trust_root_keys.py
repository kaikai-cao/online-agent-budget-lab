"""Tests for MVP-02-02 Trust Root key-record validation.

Every vector is built by an independent helper that constructs the six nested
record schemas directly (no mock of the validation logic). Real Ed25519 public
keys are encoded as canonical Base64 for the public_key fields.
"""

from __future__ import annotations

import copy
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from online_budget.canonical import b64encode, public_key_bytes
from online_budget.iam_trust_root_keys import (
    KeyRecordEncodingError,
    KeyRecordPurposeError,
    KeyRecordReferenceError,
    KeyRecordRevocationError,
    KeyRecordStructureError,
    KeyRecordTimeError,
    KeyRecordValidationError,
    KeyRecordValidationResult,
    validate_trust_root_key_records,
)

NOW = 1_700_000_000
EPOCH = 10

# Generous window and far-future revocation epoch = "not revoked" in vectors.
NB = NOW - 1000
EXP = NOW + 1000
FAR_EPOCH = 2**64 - 1


# --- independent vector builder ------------------------------------------------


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


def _make_trust_root() -> dict:
    return {
        "witness_identity": {"wid-1": _identity("wid-1")},
        "decider_keys": {"dec-1": _key_record("decider_id", "decision")},
        "actor_keys": {"act-1": _key_record("actor_id", "activation_confirmation")},
        "writer_key_id": "wrt-1",
        "writer_keys": {"wrt-1": _key_record("writer_id", "writer_frame")},
        "witness_keys": {"wid-1": {"wit-1": _key_record(None, "witness_receipt")}},
        "external_witness_map": {"ext-1": {"witness_id": "wid-1"}},
    }


def _validate(tr):
    return validate_trust_root_key_records(tr, current_time=NOW, current_epoch=EPOCH)


# --- happy path & schema --------------------------------------------------------


class KeyRecordHappyPath(unittest.TestCase):
    def test_01_all_six_record_types_valid(self):
        result = _validate(_make_trust_root())
        self.assertIsInstance(result, KeyRecordValidationResult)
        self.assertEqual(result.as_dict(), {
            "decider_key_count": 1,
            "actor_key_count": 1,
            "writer_key_count": 1,
            "witness_key_count": 1,
            "witness_identity_count": 1,
            "external_witness_count": 1,
        })

    def test_02_decider_activation_revocation_purpose_is_valid(self):
        tr = _make_trust_root()
        tr["decider_keys"]["dec-1"]["key_purpose"] = "activation_revocation"
        _validate(tr)

    def test_03_empty_maps_are_valid(self):
        tr = {
            "witness_identity": {},
            "decider_keys": {},
            "actor_keys": {},
            "writer_key_id": "wrt-1",
            "writer_keys": {"wrt-1": _key_record("writer_id", "writer_frame")},
            "witness_keys": {},
            "external_witness_map": {},
        }
        result = _validate(tr)
        self.assertEqual(result.decider_key_count, 0)
        self.assertEqual(result.witness_key_count, 0)

    def test_04_input_object_is_not_modified(self):
        tr = _make_trust_root()
        snapshot = copy.deepcopy(tr)
        _validate(tr)
        self.assertEqual(tr, snapshot)


# --- structure / field set ------------------------------------------------------


class KeyRecordStructureTests(unittest.TestCase):
    def test_10_missing_field_in_each_record_type(self):
        cases = [
            ("decider_keys", "dec-1", "revoked"),
            ("actor_keys", "act-1", "key_purpose"),
            ("writer_keys", "wrt-1", "not_before"),
        ]
        for table, key, field in cases:
            with self.subTest(table=table, field=field):
                tr = _make_trust_root()
                del tr[table][key][field]
                with self.assertRaises(KeyRecordStructureError):
                    _validate(tr)

    def test_11_extra_field_in_each_record_type(self):
        tr = _make_trust_root()
        tr["decider_keys"]["dec-1"]["surprise"] = 1
        with self.assertRaises(KeyRecordStructureError):
            _validate(tr)
        tr = _make_trust_root()
        tr["witness_keys"]["wid-1"]["wit-1"]["surprise"] = 1
        with self.assertRaises(KeyRecordStructureError):
            _validate(tr)

    def test_12_identity_record_field_set(self):
        tr = _make_trust_root()
        del tr["witness_identity"]["wid-1"]["display_name"]
        with self.assertRaises(KeyRecordStructureError):
            _validate(tr)
        tr = _make_trust_root()
        tr["external_witness_map"]["ext-1"]["extra"] = 1
        with self.assertRaises(KeyRecordStructureError):
            _validate(tr)

    def test_13_non_mapping_record_and_non_mapping_table(self):
        tr = _make_trust_root()
        tr["decider_keys"]["dec-1"] = "not a mapping"
        with self.assertRaises(KeyRecordStructureError):
            _validate(tr)
        tr = _make_trust_root()
        tr["actor_keys"] = []
        with self.assertRaises(KeyRecordStructureError):
            _validate(tr)

    def test_14_identity_field_wrong_type(self):
        tr = _make_trust_root()
        tr["actor_keys"]["act-1"]["actor_id"] = 123
        with self.assertRaises(KeyRecordStructureError):
            _validate(tr)


# --- public_key encoding --------------------------------------------------------


class KeyRecordEncodingTests(unittest.TestCase):
    def test_20_four_tables_accept_canonical_base64(self):
        tr = _make_trust_root()
        _validate(tr)  # all four public_key fields are canonical Base64 raw32

    def test_21_wrong_type_bytes_rejected(self):
        tr = _make_trust_root()
        tr["writer_keys"]["wrt-1"]["public_key"] = b"raw bytes"
        with self.assertRaises(KeyRecordEncodingError):
            _validate(tr)

    def test_22_illegal_base64_rejected(self):
        tr = _make_trust_root()
        tr["decider_keys"]["dec-1"]["public_key"] = "not base64!!"
        with self.assertRaises(KeyRecordEncodingError):
            _validate(tr)

    def test_23_wrong_decoded_length_rejected(self):
        tr = _make_trust_root()
        tr["actor_keys"]["act-1"]["public_key"] = b64encode(b"short")
        with self.assertRaises(KeyRecordEncodingError):
            _validate(tr)

    def test_24_noncanonical_base64_rejected(self):
        tr = _make_trust_root()
        canonical = tr["witness_keys"]["wid-1"]["wit-1"]["public_key"]
        # append '=' padding to otherwise valid canonical base64 of 32 bytes
        noncanonical = canonical + "="
        tr["witness_keys"]["wid-1"]["wit-1"]["public_key"] = noncanonical
        with self.assertRaises(KeyRecordEncodingError):
            _validate(tr)

    def test_25_hex_string_rejected(self):
        tr = _make_trust_root()
        tr["decider_keys"]["dec-1"]["public_key"] = "ab" * 32
        with self.assertRaises(KeyRecordEncodingError):
            _validate(tr)


# --- time fields ----------------------------------------------------------------


class KeyRecordTimeTests(unittest.TestCase):
    def test_30_boundaries_are_valid(self):
        tr = _make_trust_root()
        for table, key in (
            ("decider_keys", "dec-1"),
            ("actor_keys", "act-1"),
            ("writer_keys", "wrt-1"),
        ):
            tr[table][key]["not_before"] = NOW
            tr[table][key]["expiry"] = NOW
        tr["witness_keys"]["wid-1"]["wit-1"]["not_before"] = NOW
        tr["witness_keys"]["wid-1"]["wit-1"]["expiry"] = NOW
        _validate(tr)

    def test_31_before_and_after_window_rejected(self):
        tr = _make_trust_root()
        tr["decider_keys"]["dec-1"]["not_before"] = NOW + 1
        with self.assertRaises(KeyRecordTimeError):
            _validate(tr)
        tr = _make_trust_root()
        tr["actor_keys"]["act-1"]["expiry"] = NOW - 1
        with self.assertRaises(KeyRecordTimeError):
            _validate(tr)

    def test_32_time_wrong_types_rejected(self):
        for bad in (True, 1.5, str(NOW), None):
            with self.subTest(bad=bad):
                tr = _make_trust_root()
                tr["writer_keys"]["wrt-1"]["not_before"] = bad
                with self.assertRaises(KeyRecordTimeError):
                    _validate(tr)

    def test_33_current_time_missing_or_wrong_type(self):
        tr = _make_trust_root()
        with self.assertRaises(KeyRecordTimeError):
            validate_trust_root_key_records(tr, current_time=None, current_epoch=EPOCH)
        with self.assertRaises(KeyRecordTimeError):
            validate_trust_root_key_records(tr, current_time=True, current_epoch=EPOCH)
        with self.assertRaises(KeyRecordTimeError):
            validate_trust_root_key_records(tr, current_time="123", current_epoch=EPOCH)


# --- revocation epoch -----------------------------------------------------------


class KeyRecordRevocationTests(unittest.TestCase):
    def test_40_revoked_true_rejected(self):
        tr = _make_trust_root()
        tr["decider_keys"]["dec-1"]["revoked"] = True
        with self.assertRaises(KeyRecordRevocationError):
            _validate(tr)

    def test_41_current_epoch_boundary_rejected(self):
        tr = _make_trust_root()
        tr["actor_keys"]["act-1"]["revocation_epoch"] = EPOCH
        with self.assertRaises(KeyRecordRevocationError):
            _validate(tr)

    def test_42_current_epoch_below_revocation_ok(self):
        tr = _make_trust_root()
        tr["actor_keys"]["act-1"]["revocation_epoch"] = EPOCH + 1
        _validate(tr)

    def test_43_revocation_epoch_wrong_types(self):
        for bad in (True, -1, 2**64, 1.5, "10", None):
            with self.subTest(bad=bad):
                tr = _make_trust_root()
                tr["writer_keys"]["wrt-1"]["revocation_epoch"] = bad
                with self.assertRaises(KeyRecordRevocationError):
                    _validate(tr)

    def test_44_current_epoch_wrong_types_and_missing(self):
        tr = _make_trust_root()
        for bad in (True, -1, 2**64, 1.5, "10"):
            with self.subTest(bad=bad):
                with self.assertRaises(KeyRecordRevocationError):
                    validate_trust_root_key_records(tr, current_time=NOW, current_epoch=bad)

    def test_45_revoked_non_bool_rejected(self):
        tr = _make_trust_root()
        tr["witness_keys"]["wid-1"]["wit-1"]["revoked"] = 1
        with self.assertRaises(KeyRecordRevocationError):
            _validate(tr)


# --- purpose & cross-table rules ------------------------------------------------


class KeyRecordPurposeAndReferenceTests(unittest.TestCase):
    def test_50_wrong_purpose_per_table(self):
        cases = [
            ("decider_keys", "dec-1", "writer_frame"),
            ("actor_keys", "act-1", "decision"),
            ("writer_keys", "wrt-1", "witness_receipt"),
            ("witness_keys", "wit-1", "activation_confirmation"),
        ]
        for table, key, bad_purpose in cases:
            with self.subTest(table=table):
                tr = _make_trust_root()
                if table == "witness_keys":
                    tr[table]["wid-1"][key]["key_purpose"] = bad_purpose
                else:
                    tr[table][key]["key_purpose"] = bad_purpose
                with self.assertRaises(KeyRecordPurposeError):
                    _validate(tr)

    def test_51_unknown_purpose_rejected(self):
        tr = _make_trust_root()
        tr["decider_keys"]["dec-1"]["key_purpose"] = "mystery"
        with self.assertRaises(KeyRecordPurposeError):
            _validate(tr)

    def test_52_cross_role_key_id_collision(self):
        tr = _make_trust_root()
        dup = _key_record("actor_id", "activation_confirmation")
        tr["actor_keys"]["dec-1"] = dup  # same key_id as decider
        with self.assertRaises(KeyRecordReferenceError):
            _validate(tr)

    def test_53_writer_key_id_missing_reference(self):
        tr = _make_trust_root()
        tr["writer_key_id"] = "missing"
        with self.assertRaises(KeyRecordReferenceError):
            _validate(tr)

    def test_54_writer_key_id_points_to_wrong_purpose(self):
        tr = _make_trust_root()
        tr["writer_keys"]["wrt-1"]["key_purpose"] = "decision"
        # writer_keys table itself enforces writer_frame purpose
        with self.assertRaises(KeyRecordPurposeError):
            _validate(tr)

    def test_55_duplicate_witness_key_id_global(self):
        tr = _make_trust_root()
        # same witness_key_id "wit-1" reused under a second witness
        tr["witness_identity"]["wid-2"] = _identity("wid-2")
        tr["witness_keys"]["wid-2"] = {"wit-1": _key_record(None, "witness_receipt")}
        with self.assertRaises(KeyRecordReferenceError):
            _validate(tr)

    def test_56_identity_map_key_mismatch(self):
        tr = _make_trust_root()
        tr["witness_identity"]["wid-1"]["witness_id"] = "different"
        with self.assertRaises(KeyRecordReferenceError):
            _validate(tr)

    def test_57_witness_keys_outer_id_not_in_identity(self):
        tr = _make_trust_root()
        tr["witness_keys"]["ghost"] = {"wit-9": _key_record(None, "witness_receipt")}
        with self.assertRaises(KeyRecordReferenceError):
            _validate(tr)

    def test_58_external_map_not_injective(self):
        tr = _make_trust_root()
        tr["witness_identity"]["wid-2"] = _identity("wid-2")
        tr["witness_keys"]["wid-2"] = {"wit-2": _key_record(None, "witness_receipt")}
        tr["external_witness_map"]["ext-2"] = {"witness_id": "wid-1"}
        with self.assertRaises(KeyRecordReferenceError):
            _validate(tr)

    def test_59_external_map_reference_missing(self):
        tr = _make_trust_root()
        tr["external_witness_map"]["ext-1"]["witness_id"] = "ghost"
        with self.assertRaises(KeyRecordReferenceError):
            _validate(tr)

    def test_60_display_name_wrong_type(self):
        tr = _make_trust_root()
        tr["witness_identity"]["wid-1"]["display_name"] = 123
        with self.assertRaises(KeyRecordStructureError):
            _validate(tr)

    def test_61_any_invalid_record_fails_whole_validation(self):
        tr = _make_trust_root()
        # one bad record among otherwise valid tables
        tr["decider_keys"]["dec-2"] = _key_record("decider_id", "decision")
        tr["decider_keys"]["dec-2"]["expiry"] = NOW - 1
        with self.assertRaises(KeyRecordValidationError):
            _validate(tr)


if __name__ == "__main__":
    unittest.main()
