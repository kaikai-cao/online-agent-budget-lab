"""Tests for B5 Witness Trust-Root key resolution.

Every vector uses REAL Ed25519 key pairs and REAL Trust Root / Receipt
signatures over the frozen domain-separated signing inputs. The underlying
Trust Root verifier, key-record validator and B3 Receipt verifier are never
mocked; their real exceptions and results are observed.

Scope: verified snapshot -> exact identity/key binding -> raw key -> B3.
No CCJ, no DEC01-DEC04 decision, no system clock.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import unittest
from collections import UserDict
from dataclasses import FrozenInstanceError, replace
from types import MappingProxyType
from typing import Any, Mapping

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
)
from online_budget.iam_witness_key_resolution import (
    WITNESS_RECEIPT_PURPOSE,
    VerifiedTrustRootRequiredError,
    VerifiedTrustRootSnapshot,
    WitnessIdentityMismatchError,
    WitnessIdentityNotFoundError,
    WitnessKeyBindingError,
    WitnessKeyEncodingError,
    WitnessKeyNotFoundError,
    WitnessKeyPurposeError,
    WitnessKeyResolutionError,
    WitnessPublicKeyResolutionResult,
    WitnessReceiptTrustRootVerificationResult,
    WitnessTrustRootSnapshotError,
    _deep_freeze,
    _SNAPSHOT_TOKEN,
    create_verified_trust_root_snapshot,
    resolve_witness_receipt_public_key,
    verify_receipt_v2_with_trust_root,
)
from online_budget.iam_witness_receipt import WitnessReceiptV2, build_unsigned_bytes
from online_budget.iam_witness_receipt_verifier import (
    DOMAIN_WITNESS_RECEIPT_V2,
    WitnessReceiptSignatureError,
)

NOW = 1_700_000_000
EPOCH = 10
NB = NOW - 1000
EXP = NOW + 1000
FAR = 2**64 - 1
B64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"


# --- independent vector builder ------------------------------------------------


def _domain_sha256(raw: bytes) -> bytes:
    return hashlib.sha256(DOMAIN_TRUST_ROOT + raw).digest()


def _pk_b64() -> str:
    return b64encode(public_key_bytes(Ed25519PrivateKey.generate().public_key()))


def _identity(witness_id: str, **overrides: Any) -> dict:
    record = {
        "witness_id": witness_id,
        "display_name": "Human-readable label",
        "not_before": NB,
        "expiry": EXP,
        "revoked": False,
        "revocation_epoch": FAR,
    }
    record.update(overrides)
    return record


def _key_record(purpose: str, *, public_key: str | None = None, identity_field: str | None = None, **overrides: Any) -> dict:
    record = {
        "public_key": public_key if public_key is not None else _pk_b64(),
        "key_purpose": purpose,
        "not_before": NB,
        "expiry": EXP,
        "revoked": False,
        "revocation_epoch": FAR,
    }
    if identity_field is not None:
        record[identity_field] = identity_field.split("_")[0] + "-1"
    record.update(overrides)
    return record


def _six_tables(witness_public_key_b64: str) -> dict:
    return {
        "witness_identity": {
            "wid-1": _identity("wid-1"),
            "wid-2": _identity("wid-2"),
        },
        "decider_keys": {"dec-1": _key_record("decision", identity_field="decider_id")},
        "actor_keys": {"act-1": _key_record("activation_confirmation", identity_field="actor_id")},
        "writer_key_id": "wrt-1",
        "writer_keys": {"wrt-1": _key_record("writer_frame", identity_field="writer_id")},
        "witness_keys": {
            "wid-1": {"wit-1": _key_record(WITNESS_RECEIPT_PURPOSE, public_key=witness_public_key_b64)},
            "wid-2": {"wit-2": _key_record(WITNESS_RECEIPT_PURPOSE)},
        },
        "external_witness_map": {
            "ext-1": {"witness_id": "wid-1"},
            "ext-2": {"witness_id": "wid-2"},
        },
    }


def _make_vector(*, mutate=None, tamper_signature: bool = False):
    """Build (anchor, trust_root, witness_private_key) with real signatures.

    ``mutate`` is applied BEFORE Trust Root signing so a deliberately invalid
    key table can still carry a valid Trust Root signature and matching digest.
    """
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
    assert len(unsigned) == 14
    if mutate is not None:
        mutate(unsigned)

    signing_input = DOMAIN_TRUST_ROOT + canonical_json_bytes(unsigned)
    signature = bytes(64) if tamper_signature else root_sk.sign(signing_input)
    trust_root = dict(unsigned)
    trust_root["trust_root_signature"] = b64encode(signature)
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
    return anchor, trust_root, witness_sk


def _make_receipt(witness_sk: Ed25519PrivateKey, **overrides: Any) -> WitnessReceiptV2:
    """Build a Receipt with a REAL witness signature over the frozen domain."""
    fields: dict[str, Any] = {
        "witness_receipt_version": 2,
        "witness_id": "wid-1",
        "external_witness_id": "ext-1",
        "witness_key_id": "wit-1",
        "activation_id": "activation-0001",
        "activation_sequence": 7,
        "config_version": 42,
        "witness_counter": 1001,
        "commit_record_digest": bytes(range(32)),
        "joint_decision_digest": bytes(range(32, 64)),
        "witness_decision": 1,
    }
    fields.update(overrides)
    probe = WitnessReceiptV2(**fields, witness_signature=bytes(64))
    signature = witness_sk.sign(DOMAIN_WITNESS_RECEIPT_V2 + build_unsigned_bytes(probe))
    return WitnessReceiptV2(**fields, witness_signature=signature)


def _snapshot(anchor, trust_root, **kw):
    params = {"current_time": NOW, "current_epoch": EPOCH}
    params.update(kw)
    return create_verified_trust_root_snapshot(anchor, trust_root, **params)


def _noncanonical_b64(raw: bytes) -> str:
    """Return a Base64 string that decodes to raw but is not canonical."""
    canonical = b64encode(raw)
    assert len(canonical) == 44 and canonical.endswith("=")
    index = B64_ALPHABET.index(canonical[42])
    assert index % 4 == 0  # low 2 bits are padding bits
    variant = canonical[:42] + B64_ALPHABET[index + 1] + "="
    assert base64.b64decode(variant, validate=True) == raw
    assert b64encode(base64.b64decode(variant, validate=True)) != variant
    return variant


# mutation helpers used before Trust Root signing
def _expire_identity(tr: dict) -> None:
    tr["witness_identity"]["wid-1"]["expiry"] = NOW - 1


def _not_yet_identity(tr: dict) -> None:
    tr["witness_identity"]["wid-1"]["not_before"] = NOW + 1


def _revoke_identity(tr: dict) -> None:
    tr["witness_identity"]["wid-1"]["revoked"] = True


def _identity_revocation_epoch(tr: dict) -> None:
    tr["witness_identity"]["wid-1"]["revocation_epoch"] = EPOCH


def _expire_key(tr: dict) -> None:
    tr["witness_keys"]["wid-1"]["wit-1"]["expiry"] = NOW - 1


def _not_yet_key(tr: dict) -> None:
    tr["witness_keys"]["wid-1"]["wit-1"]["not_before"] = NOW + 1


def _revoke_key(tr: dict) -> None:
    tr["witness_keys"]["wid-1"]["wit-1"]["revoked"] = True


def _key_revocation_epoch(tr: dict) -> None:
    tr["witness_keys"]["wid-1"]["wit-1"]["revocation_epoch"] = EPOCH


def _break_identity_reference(tr: dict) -> None:
    tr["witness_identity"]["wid-1"]["witness_id"] = "wid-renamed"


def _bad_key_encoding(tr: dict) -> None:
    tr["witness_keys"]["wid-1"]["wit-1"]["public_key"] = "not base64!!"


def _wrong_key_length(tr: dict) -> None:
    tr["witness_keys"]["wid-1"]["wit-1"]["public_key"] = b64encode(bytes(31))


# --- A. Snapshot creation -------------------------------------------------------


class SnapshotCreation(unittest.TestCase):
    def test_a01_valid_anchor_and_trust_root_succeeds(self):
        anchor, tr, _ = _make_vector()
        snap = _snapshot(anchor, tr)
        self.assertIsInstance(snap, VerifiedTrustRootSnapshot)
        self.assertIsInstance(snap.trust_root, MappingProxyType)
        self.assertEqual(snap.current_time, NOW)
        self.assertEqual(snap.current_epoch, EPOCH)
        self.assertEqual(snap.verification.trust_root.deployment_id, "dep-A")

    def test_a02_anchor_error_propagates_unchanged(self):
        anchor, tr, _ = _make_vector()
        anchor["bootstrap_version"] = 2
        with self.assertRaises(AnchorValidationError):
            _snapshot(anchor, tr)

    def test_a03_trust_root_signature_error_propagates(self):
        anchor, tr, _ = _make_vector(tamper_signature=True)
        with self.assertRaises(TrustRootSignatureError):
            _snapshot(anchor, tr)

    def test_a04_trust_root_digest_error_propagates(self):
        anchor, tr, _ = _make_vector()
        wrong = hashlib.sha256(b"wrong").digest()
        anchor["bootstrap_root_digest"] = wrong
        anchor["current_trust_root_digest"] = wrong
        with self.assertRaises(TrustRootDigestError):
            _snapshot(anchor, tr)

    def test_a05_key_table_error_propagates(self):
        anchor, tr, _ = _make_vector(mutate=_expire_identity)
        with self.assertRaises(KeyRecordTimeError):
            _snapshot(anchor, tr)

    def test_a06_current_time_type_error_rejected(self):
        anchor, tr, _ = _make_vector()
        with self.assertRaises(KeyRecordTimeError):
            _snapshot(anchor, tr, current_time=True)

    def test_a07_current_epoch_type_error_rejected(self):
        anchor, tr, _ = _make_vector()
        with self.assertRaises(KeyRecordRevocationError):
            _snapshot(anchor, tr, current_epoch="10")

    def test_a08_custom_mapping_rejected(self):
        anchor, tr, _ = _make_vector()
        evil = UserDict(tr)
        with self.assertRaises(WitnessTrustRootSnapshotError):
            _snapshot(anchor, evil)

    def test_a09_dict_and_list_subclasses_rejected(self):
        class DictSubclass(dict):
            pass

        class ListSubclass(list):
            pass

        anchor, tr, _ = _make_vector()
        with self.assertRaises(WitnessTrustRootSnapshotError):
            _snapshot(anchor, DictSubclass(tr))
        anchor, tr, _ = _make_vector()
        tr["witness_identity"] = ListSubclass([tr["witness_identity"]])
        with self.assertRaises(WitnessTrustRootSnapshotError):
            _snapshot(anchor, tr)

    def test_a10_unsupported_scalar_rejected(self):
        anchor, tr, _ = _make_vector()
        tr["extra_float"] = 1.5
        with self.assertRaises(WitnessTrustRootSnapshotError):
            _snapshot(anchor, tr)

    def test_a11_non_str_dict_key_rejected(self):
        anchor, tr, _ = _make_vector()
        tr[123] = "bad"
        with self.assertRaises(WitnessTrustRootSnapshotError):
            _snapshot(anchor, tr)

    def test_a12_cyclic_reference_rejected(self):
        anchor, tr, _ = _make_vector()
        tr["self"] = tr
        with self.assertRaises(WitnessTrustRootSnapshotError):
            _snapshot(anchor, tr)


# --- B. Snapshot immutability ---------------------------------------------------


class SnapshotImmutability(unittest.TestCase):
    def test_b01_mutating_original_trust_root_does_not_change_snapshot(self):
        anchor, tr, wsk = _make_vector()
        snap = _snapshot(anchor, tr)
        before = snap.trust_root["witness_keys"]["wid-1"]["wit-1"]["key_purpose"]
        tr["witness_keys"]["wid-1"]["wit-1"]["key_purpose"] = "writer_frame"
        self.assertEqual(
            snap.trust_root["witness_keys"]["wid-1"]["wit-1"]["key_purpose"], before
        )
        receipt = _make_receipt(wsk)
        self.assertIsInstance(resolve_witness_receipt_public_key(receipt, snap), WitnessPublicKeyResolutionResult)

    def test_b02_mutating_original_anchor_does_not_change_snapshot_result(self):
        anchor, tr, wsk = _make_vector()
        snap = _snapshot(anchor, tr)
        digest_before = snap.verification.trust_root.trust_root_digest
        anchor["bootstrap_root_digest"] = bytes(32)
        self.assertEqual(snap.verification.trust_root.trust_root_digest, digest_before)
        receipt = _make_receipt(wsk)
        self.assertIsInstance(
            verify_receipt_v2_with_trust_root(receipt, snap),
            WitnessReceiptTrustRootVerificationResult,
        )

    def test_b03_top_level_mapping_is_immutable(self):
        anchor, tr, _ = _make_vector()
        snap = _snapshot(anchor, tr)
        with self.assertRaises(TypeError):
            snap.trust_root["witness_key_id"] = "x"  # type: ignore[index]
        with self.assertRaises(FrozenInstanceError):
            snap.trust_root = {}  # type: ignore[misc]

    def test_b04_nested_mappings_are_immutable(self):
        anchor, tr, _ = _make_vector()
        snap = _snapshot(anchor, tr)
        with self.assertRaises(TypeError):
            snap.trust_root["witness_keys"]["wid-1"]["wit-1"]["key_purpose"] = "x"
        with self.assertRaises(TypeError):
            snap.trust_root["external_witness_map"]["ext-1"]["witness_id"] = "wid-2"

    def test_b05_lists_freeze_to_immutable_tuples(self):
        # A valid Trust Root has no list field, so list-freezing is verified at
        # the documented internal freeze helper level.
        source = {"items": [1, "a", {"nested": [True, None]}]}
        frozen = _deep_freeze(source)
        self.assertIs(type(frozen["items"]), tuple)
        self.assertIs(type(frozen["items"][2]), MappingProxyType)
        self.assertIs(type(frozen["items"][2]["nested"]), tuple)
        with self.assertRaises(TypeError):
            frozen["items"] += (2,)  # type: ignore[operator]

    def test_b06_no_alias_to_original_containers(self):
        anchor, tr, _ = _make_vector()
        snap = _snapshot(anchor, tr)
        self.assertIsNot(snap.trust_root, tr)
        self.assertIsNot(snap.trust_root["witness_keys"], tr["witness_keys"])
        self.assertIsNot(
            snap.trust_root["witness_keys"]["wid-1"], tr["witness_keys"]["wid-1"]
        )
        self.assertIsNot(snap.trust_root["witness_identity"], tr["witness_identity"])

    def test_b07_snapshot_cannot_be_forged_via_public_constructor(self):
        anchor, tr, _ = _make_vector()
        snap = _snapshot(anchor, tr)
        with self.assertRaises(VerifiedTrustRootRequiredError):
            VerifiedTrustRootSnapshot(snap.trust_root, snap.verification, NOW, EPOCH)
        with self.assertRaises(VerifiedTrustRootRequiredError):
            VerifiedTrustRootSnapshot(
                snap.trust_root, snap.verification, NOW, EPOCH, _construction_token=object()
            )
        # The module-private token genuinely unlocks construction (internal API).
        forged = VerifiedTrustRootSnapshot(
            snap.trust_root, snap.verification, NOW, EPOCH, _construction_token=_SNAPSHOT_TOKEN
        )
        self.assertIsInstance(forged, VerifiedTrustRootSnapshot)


# --- helper for defensive resolution branches ----------------------------------


def _thaw(value: Any) -> Any:
    """Recursively convert frozen mappings/tuples back to mutable dict/list."""
    if isinstance(value, MappingProxyType):
        return {key: _thaw(item) for key, item in value.items()}
    if isinstance(value, tuple):
        return [_thaw(item) for item in value]
    return value


def _snapshot_with_tables(snap: VerifiedTrustRootSnapshot, mutate) -> VerifiedTrustRootSnapshot:
    """Build a new snapshot (via private token) with a mutated trust-root table.

    Used ONLY to exercise defensive resolver branches that a fully validated
    snapshot cannot reach (the base validator already rejects those records).
    """
    tables = _thaw(snap.trust_root)
    mutate(tables)
    return VerifiedTrustRootSnapshot(
        _deep_freeze(tables),
        snap.verification,
        snap.current_time,
        snap.current_epoch,
        _construction_token=_SNAPSHOT_TOKEN,
    )


def _snapshot_with_key_record(snap: VerifiedTrustRootSnapshot, **overrides: Any) -> VerifiedTrustRootSnapshot:
    """New snapshot with one mutated witness key record (defensive tests only)."""
    def mutate(tables: dict) -> None:
        tables["witness_keys"]["wid-1"]["wit-1"].update(overrides)

    return _snapshot_with_tables(snap, mutate)


# --- C. Witness identity binding ------------------------------------------------


class IdentityBinding(unittest.TestCase):
    def test_c01_correct_binding_succeeds(self):
        anchor, tr, wsk = _make_vector()
        snap = _snapshot(anchor, tr)
        res = resolve_witness_receipt_public_key(_make_receipt(wsk), snap)
        self.assertEqual(res.witness_id, "wid-1")
        self.assertEqual(res.external_witness_id, "ext-1")
        self.assertEqual(res.witness_key_id, "wit-1")
        self.assertEqual(len(res.public_key), 32)

    def test_c02_external_id_missing_fails(self):
        anchor, tr, wsk = _make_vector()
        snap = _snapshot(anchor, tr)
        receipt = _make_receipt(wsk, external_witness_id="ext-missing")
        with self.assertRaises(WitnessIdentityNotFoundError):
            resolve_witness_receipt_public_key(receipt, snap)

    def test_c03_external_points_to_other_witness_fails(self):
        anchor, tr, wsk = _make_vector()
        snap = _snapshot(anchor, tr)
        # external id ext-2 maps to wid-2; receipt claims wid-1.
        receipt = _make_receipt(wsk, external_witness_id="ext-2")
        with self.assertRaises(WitnessIdentityMismatchError):
            resolve_witness_receipt_public_key(receipt, snap)

    def test_c04_witness_identity_missing_fails(self):
        anchor, tr, wsk = _make_vector()
        snap = _snapshot(anchor, tr)

        def mutate(tables: dict) -> None:
            # Keep external mapping -> wid-1 but remove wid-1 from identity.
            del tables["witness_identity"]["wid-1"]

        modified = _snapshot_with_tables(snap, mutate)
        receipt = _make_receipt(wsk)
        with self.assertRaises(WitnessIdentityNotFoundError):
            resolve_witness_receipt_public_key(receipt, modified)

    def test_c05_identity_map_key_vs_record_mismatch_rejected_by_base(self):
        anchor, tr, _ = _make_vector(mutate=_break_identity_reference)
        with self.assertRaises(KeyRecordReferenceError):
            _snapshot(anchor, tr)


# --- D. Witness key binding -----------------------------------------------------


class KeyBinding(unittest.TestCase):
    def test_d01_correct_key_id_succeeds(self):
        anchor, tr, wsk = _make_vector()
        snap = _snapshot(anchor, tr)
        res = resolve_witness_receipt_public_key(_make_receipt(wsk), snap)
        expected = public_key_bytes(wsk.public_key())
        self.assertEqual(res.public_key, expected)

    def test_d02_key_id_missing_fails(self):
        anchor, tr, wsk = _make_vector()
        snap = _snapshot(anchor, tr)
        with self.assertRaises(WitnessKeyNotFoundError):
            resolve_witness_receipt_public_key(_make_receipt(wsk, witness_key_id="wit-x"), snap)

    def test_d03_other_witness_key_id_fails(self):
        anchor, tr, wsk = _make_vector()
        snap = _snapshot(anchor, tr)
        # wit-2 belongs to wid-2; must not be usable under wid-1.
        with self.assertRaises(WitnessKeyNotFoundError):
            resolve_witness_receipt_public_key(_make_receipt(wsk, witness_key_id="wit-2"), snap)

    def test_d04_no_global_key_search(self):
        anchor, tr, wsk = _make_vector()
        snap = _snapshot(anchor, tr)
        # ext-1 correctly maps to wid-1 and identity hits, but wit-2 is bound
        # ONLY under wid-2. A global key-id search would wrongly succeed; the
        # required double-indexed lookup must fail.
        receipt = _make_receipt(wsk, witness_key_id="wit-2")
        with self.assertRaises(WitnessKeyNotFoundError):
            resolve_witness_receipt_public_key(receipt, snap)

    def test_d05_wrong_purpose_fails(self):
        anchor, tr, wsk = _make_vector()
        snap = _snapshot(anchor, tr)
        modified = _snapshot_with_key_record(snap, key_purpose="writer_frame")
        with self.assertRaises(WitnessKeyPurposeError):
            resolve_witness_receipt_public_key(_make_receipt(wsk), modified)

    def test_d06_wrong_length_key_fails(self):
        anchor, tr, wsk = _make_vector()
        snap = _snapshot(anchor, tr)
        modified = _snapshot_with_key_record(snap, public_key=b64encode(bytes(31)))
        with self.assertRaises(WitnessKeyEncodingError):
            resolve_witness_receipt_public_key(_make_receipt(wsk), modified)

    def test_d07_illegal_base64_fails(self):
        anchor, tr, wsk = _make_vector()
        snap = _snapshot(anchor, tr)
        modified = _snapshot_with_key_record(snap, public_key="not base64!!")
        with self.assertRaises(WitnessKeyEncodingError):
            resolve_witness_receipt_public_key(_make_receipt(wsk), modified)

    def test_d08_noncanonical_base64_fails(self):
        anchor, tr, wsk = _make_vector()
        snap = _snapshot(anchor, tr)
        raw = public_key_bytes(wsk.public_key())
        modified = _snapshot_with_key_record(snap, public_key=_noncanonical_b64(raw))
        with self.assertRaises(WitnessKeyEncodingError):
            resolve_witness_receipt_public_key(_make_receipt(wsk), modified)

    def test_d09_bad_key_encoding_rejected_by_base_validator(self):
        anchor, tr, _ = _make_vector(mutate=_bad_key_encoding)
        with self.assertRaises(KeyRecordEncodingError):
            _snapshot(anchor, tr)

    def test_d10_wrong_key_length_rejected_by_base_validator(self):
        anchor, tr, _ = _make_vector(mutate=_wrong_key_length)
        with self.assertRaises(KeyRecordEncodingError):
            _snapshot(anchor, tr)


# --- E. Time and revocation (through real snapshot creation) --------------------


class TimeAndRevocation(unittest.TestCase):
    def test_e01_not_yet_valid_identity_rejected(self):
        anchor, tr, _ = _make_vector(mutate=_not_yet_identity)
        with self.assertRaises(KeyRecordTimeError):
            _snapshot(anchor, tr)

    def test_e02_expired_identity_rejected(self):
        anchor, tr, _ = _make_vector(mutate=_expire_identity)
        with self.assertRaises(KeyRecordTimeError):
            _snapshot(anchor, tr)

    def test_e03_revoked_identity_rejected(self):
        anchor, tr, _ = _make_vector(mutate=_revoke_identity)
        with self.assertRaises(KeyRecordRevocationError):
            _snapshot(anchor, tr)

    def test_e04_identity_revocation_epoch_boundary_rejected(self):
        anchor, tr, _ = _make_vector(mutate=_identity_revocation_epoch)
        with self.assertRaises(KeyRecordRevocationError):
            _snapshot(anchor, tr)
        # epoch one below revocation epoch passes through the base validator.
        anchor2, tr2, _ = _make_vector(
            mutate=lambda t: t["witness_identity"]["wid-1"].update(revocation_epoch=EPOCH + 1)
        )
        self.assertIsInstance(_snapshot(anchor2, tr2), VerifiedTrustRootSnapshot)

    def test_e05_not_yet_valid_key_rejected(self):
        anchor, tr, _ = _make_vector(mutate=_not_yet_key)
        with self.assertRaises(KeyRecordTimeError):
            _snapshot(anchor, tr)

    def test_e06_expired_key_rejected(self):
        anchor, tr, _ = _make_vector(mutate=_expire_key)
        with self.assertRaises(KeyRecordTimeError):
            _snapshot(anchor, tr)

    def test_e07_revoked_key_rejected(self):
        anchor, tr, _ = _make_vector(mutate=_revoke_key)
        with self.assertRaises(KeyRecordRevocationError):
            _snapshot(anchor, tr)

    def test_e08_key_revocation_epoch_boundary_rejected(self):
        anchor, tr, _ = _make_vector(mutate=_key_revocation_epoch)
        with self.assertRaises(KeyRecordRevocationError):
            _snapshot(anchor, tr)
        anchor2, tr2, _ = _make_vector(
            mutate=lambda t: t["witness_keys"]["wid-1"]["wit-1"].update(revocation_epoch=EPOCH + 1)
        )
        self.assertIsInstance(_snapshot(anchor2, tr2), VerifiedTrustRootSnapshot)


# --- F. Combined verification ---------------------------------------------------


class CombinedVerification(unittest.TestCase):
    def test_f01_correct_triple_succeeds(self):
        anchor, tr, wsk = _make_vector()
        snap = _snapshot(anchor, tr)
        receipt = _make_receipt(wsk)
        result = verify_receipt_v2_with_trust_root(receipt, snap)
        self.assertIsInstance(result, WitnessReceiptTrustRootVerificationResult)
        self.assertIsInstance(result.resolution, WitnessPublicKeyResolutionResult)
        self.assertEqual(result.verification.witness_public_key, public_key_bytes(wsk.public_key()))

    def test_f02_wrong_signature_fails(self):
        anchor, tr, wsk = _make_vector()
        snap = _snapshot(anchor, tr)
        receipt = _make_receipt(wsk)
        tampered = replace(receipt, witness_signature=bytes([receipt.witness_signature[0] ^ 1]) + receipt.witness_signature[1:])
        with self.assertRaises(WitnessReceiptSignatureError):
            verify_receipt_v2_with_trust_root(tampered, snap)

    def test_f03_signed_by_other_key_fails(self):
        anchor, tr, wsk = _make_vector()
        snap = _snapshot(anchor, tr)
        other = Ed25519PrivateKey.generate()
        receipt = _make_receipt(other)  # claims wid-1 / wit-1 but signed by other key
        with self.assertRaises(WitnessReceiptSignatureError):
            verify_receipt_v2_with_trust_root(receipt, snap)

    def test_f04_snapshot_type_error_fails(self):
        anchor, tr, wsk = _make_vector()
        with self.assertRaises(VerifiedTrustRootRequiredError):
            verify_receipt_v2_with_trust_root(_make_receipt(wsk), {"not": "a snapshot"})

    def test_f05_result_holds_resolution_and_verification(self):
        anchor, tr, wsk = _make_vector()
        snap = _snapshot(anchor, tr)
        receipt = _make_receipt(wsk)
        result = verify_receipt_v2_with_trust_root(receipt, snap)
        self.assertEqual(result.resolution.witness_id, receipt.witness_id)
        self.assertEqual(result.verification.receipt, receipt)
        with self.assertRaises(FrozenInstanceError):
            result.resolution = None  # type: ignore[misc]

    def test_f06_inputs_are_not_modified(self):
        anchor, tr, wsk = _make_vector()
        receipt = _make_receipt(wsk)
        anchor_before = copy.deepcopy(anchor)
        tr_before = copy.deepcopy(tr)
        receipt_before = copy.deepcopy(receipt)
        snap = _snapshot(anchor, tr)
        verify_receipt_v2_with_trust_root(receipt, snap)
        self.assertEqual(anchor, anchor_before)
        self.assertEqual(tr, tr_before)
        self.assertEqual(receipt, receipt_before)


if __name__ == "__main__":
    unittest.main()
