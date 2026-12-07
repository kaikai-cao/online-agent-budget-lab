"""Tests for B6-B JointDecision canonical codec and dual-signature verifier.

All cryptographic vectors use REAL Ed25519 key pairs and REAL B5 Trust Root
snapshots. No production verifier, key validator or snapshot creator is mocked
in the positive path. Negative snapshot-authorisation vectors deliberately
create invalid Trust Roots and assert the real B5 failure.

Scope: JointDecision v1 only. No COMMIT binding, no ACTIVATE policy, no CCJ.
"""

from __future__ import annotations

import copy
import hashlib
import socket
import sqlite3
import struct
import time
import unittest
from dataclasses import FrozenInstanceError, replace
from types import MappingProxyType
from typing import Any, Callable
from unittest import mock

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from online_budget.canonical import (
    b64encode,
    canonical_json_bytes,
    public_key_bytes,
)
from online_budget.iam_joint_decision import (
    ACTOR_PURPOSE,
    DECISION_ACTIVATE,
    DECISION_REJECT,
    DECISION_VERSION_V1,
    DECIDER_PURPOSE,
    DOMAIN_JOINT_DECISION,
    DOMAIN_SIGNATURE,
    JointDecisionBytesError,
    JointDecisionEncodingError,
    JointDecisionError,
    JointDecisionFieldError,
    JointDecisionIdentityMismatchError,
    JointDecisionIntegerError,
    JointDecisionKeyPurposeError,
    JointDecisionKeyResolutionError,
    JointDecisionPublicKeyError,
    JointDecisionSignatureError,
    JointDecisionSnapshotRequiredError,
    JointDecisionStringError,
    JointDecisionV1,
    JointDecisionVerificationResult,
    JointDecisionVersionError,
    build_joint_decision_unsigned_bytes,
    compute_joint_decision_digest,
    decode_joint_decision_v1,
    encode_joint_decision_v1,
    verify_joint_decision_v1,
)
from online_budget.iam_trust_root import (
    ALGORITHM_SUITE,
    BOOTSTRAP_VERSION,
    DOMAIN_TRUST_ROOT,
    SCHEMA,
)
from online_budget.iam_trust_root_keys import (
    KeyRecordEncodingError,
    KeyRecordPurposeError,
    KeyRecordReferenceError,
    KeyRecordRevocationError,
    KeyRecordTimeError,
)
from online_budget.iam_witness_key_resolution import (
    VerifiedTrustRootSnapshot,
    VerifiedTrustRootRequiredError,
    _SNAPSHOT_TOKEN,
    _deep_freeze,
    create_verified_trust_root_snapshot,
)

NOW = 1_700_000_000
EPOCH = 10
NB = NOW - 1000
EXP = NOW + 1000
FAR = 2**64 - 1
B64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

DIGEST_A = bytes(range(32))
DIGEST_B = bytes(range(32, 64))
DIGEST_C = bytes(range(64, 96))


# --- independent vector builders ----------------------------------------------


def _domain_sha256(raw: bytes) -> bytes:
    return hashlib.sha256(DOMAIN_TRUST_ROOT + raw).digest()


def _pk_b64(private_key: Ed25519PrivateKey) -> str:
    return b64encode(public_key_bytes(private_key.public_key()))


def _key_record(
    purpose: str,
    private_key: Ed25519PrivateKey,
    *,
    identity_field: str | None = None,
    identity_value: str | None = None,
    public_key: str | None = None,
    **overrides: Any,
) -> dict:
    record: dict[str, Any] = {
        "public_key": public_key if public_key is not None else _pk_b64(private_key),
        "key_purpose": purpose,
        "not_before": NB,
        "expiry": EXP,
        "revoked": False,
        "revocation_epoch": FAR,
    }
    if identity_field is not None:
        record[identity_field] = identity_value or f"{identity_field.split('_')[0]}-1"
    record.update(overrides)
    return record


def _six_tables(
    *,
    decider_sk: Ed25519PrivateKey,
    actor_sk: Ed25519PrivateKey,
    decider_purpose: str = DECIDER_PURPOSE,
    actor_purpose: str = ACTOR_PURPOSE,
    decider_overrides: dict | None = None,
    actor_overrides: dict | None = None,
) -> dict:
    decider_record = _key_record(
        decider_purpose,
        decider_sk,
        identity_field="decider_id",
        identity_value="decider-1",
    )
    actor_record = _key_record(
        actor_purpose,
        actor_sk,
        identity_field="actor_id",
        identity_value="actor-1",
    )
    if decider_overrides:
        decider_record.update(decider_overrides)
    if actor_overrides:
        actor_record.update(actor_overrides)

    writer_sk = Ed25519PrivateKey.generate()
    witness_sk = Ed25519PrivateKey.generate()
    return {
        "witness_identity": {
            "wid-1": {
                "witness_id": "wid-1",
                "display_name": "label",
                "not_before": NB,
                "expiry": EXP,
                "revoked": False,
                "revocation_epoch": FAR,
            }
        },
        "decider_keys": {"dec-1": decider_record},
        "actor_keys": {"act-1": actor_record},
        "writer_key_id": "wrt-1",
        "writer_keys": {
            "wrt-1": _key_record(
                "writer_frame", writer_sk, identity_field="writer_id", identity_value="writer-1"
            )
        },
        "witness_keys": {
            "wid-1": {"wit-1": _key_record("witness_receipt", witness_sk)}
        },
        "external_witness_map": {"ext-1": {"witness_id": "wid-1"}},
    }


def _make_vector(
    *,
    mutate_tables: Callable[[dict], None] | None = None,
    decider_purpose: str = DECIDER_PURPOSE,
    actor_purpose: str = ACTOR_PURPOSE,
    decider_overrides: dict | None = None,
    actor_overrides: dict | None = None,
    decider_sk: Ed25519PrivateKey | None = None,
    actor_sk: Ed25519PrivateKey | None = None,
) -> tuple[dict, dict, Ed25519PrivateKey, Ed25519PrivateKey]:
    """Build (anchor, trust_root, decider_sk, actor_sk) with real Trust Root signature."""
    resolved_decider_sk = decider_sk or Ed25519PrivateKey.generate()
    resolved_actor_sk = actor_sk or Ed25519PrivateKey.generate()
    decider_sk = resolved_decider_sk
    actor_sk = resolved_actor_sk
    root_sk = Ed25519PrivateKey.generate()
    root_raw = public_key_bytes(root_sk.public_key())
    key_digest = _domain_sha256(root_raw)

    unsigned = {
        "schema": SCHEMA,
        "deployment_id": "dep-JD",
        "root_key_digest": "sha256:" + key_digest.hex(),
        "root_cert_digest": "",
        "min_base": 1,
        "algorithm_suite": ALGORITHM_SUITE,
        **_six_tables(
            decider_sk=decider_sk,
            actor_sk=actor_sk,
            decider_purpose=decider_purpose,
            actor_purpose=actor_purpose,
            decider_overrides=decider_overrides,
            actor_overrides=actor_overrides,
        ),
        "trust_root_version": 3,
    }
    assert len(unsigned) == 14
    if mutate_tables is not None:
        mutate_tables(unsigned)

    signing_input = DOMAIN_TRUST_ROOT + canonical_json_bytes(unsigned)
    trust_root = dict(unsigned)
    trust_root["trust_root_signature"] = b64encode(root_sk.sign(signing_input))
    trust_root_digest = _domain_sha256(canonical_json_bytes(unsigned))
    anchor = {
        "bootstrap_version": BOOTSTRAP_VERSION,
        "deployment_id_expected": "dep-JD",
        "root_public_key": root_raw,
        "root_key_digest_expected": key_digest,
        "bootstrap_root_digest": trust_root_digest,
        "current_trust_root_digest": trust_root_digest,
        "algorithm_suite_expected": ALGORITHM_SUITE,
        "bootstrap_epoch": 1,
    }
    return anchor, trust_root, decider_sk, actor_sk


def _snapshot(anchor: dict, trust_root: dict, **kwargs: Any) -> VerifiedTrustRootSnapshot:
    params = {"current_time": NOW, "current_epoch": EPOCH}
    params.update(kwargs)
    return create_verified_trust_root_snapshot(anchor, trust_root, **params)


def _base_decision(**overrides: Any) -> JointDecisionV1:
    fields: dict[str, Any] = {
        "decision_version": DECISION_VERSION_V1,
        "decision_id": "jd-0001",
        "activation_id": "activation-0001",
        "activation_sequence": 7,
        "config_version": 42,
        "service_config_digest": DIGEST_A,
        "executor_config_digest": DIGEST_B,
        "manifest_digest": DIGEST_C,
        "decision_policy_id": "policy-1",
        "actor_id": "actor-1",
        "actor_key_id": "act-1",
        "decider_id": "decider-1",
        "decider_key_id": "dec-1",
        "decision": DECISION_ACTIVATE,
        "activation_confirmation_signature": bytes(64),
        "decision_signature": bytes(64),
    }
    fields.update(overrides)
    return JointDecisionV1(**fields)


def _signed_decision(
    decider_sk: Ed25519PrivateKey,
    actor_sk: Ed25519PrivateKey,
    **overrides: Any,
) -> JointDecisionV1:
    """Build a JointDecision with real dual signatures over the frozen inputs."""
    probe = _base_decision(**overrides)
    unsigned = build_joint_decision_unsigned_bytes(probe)
    decision_signature = decider_sk.sign(DOMAIN_JOINT_DECISION + unsigned)
    with_decider_sig = replace(probe, decision_signature=decision_signature)
    actor_message = (
        unsigned + bytes([16]) + (64).to_bytes(4, "big") + decision_signature
    )
    actor_signature = actor_sk.sign(DOMAIN_SIGNATURE + actor_message)
    return replace(with_decider_sig, activation_confirmation_signature=actor_signature)


def _signed_bytes(
    decider_sk: Ed25519PrivateKey,
    actor_sk: Ed25519PrivateKey,
    **overrides: Any,
) -> bytes:
    return encode_joint_decision_v1(_signed_decision(decider_sk, actor_sk, **overrides))


def _case(**overrides: Any) -> tuple[VerifiedTrustRootSnapshot, bytes]:
    anchor, trust_root, decider_sk, actor_sk = _make_vector()
    return _snapshot(anchor, trust_root), _signed_bytes(decider_sk, actor_sk, **overrides)


# --- binary helpers ------------------------------------------------------------


def _chunks(data: bytes) -> list[tuple[int, int, bytes, bytes]]:
    """Return (tag, length, value, raw) for every TLV in canonical order."""
    result: list[tuple[int, int, bytes, bytes]] = []
    pos = 0
    while pos < len(data):
        tag = data[pos]
        length = int.from_bytes(data[pos + 1 : pos + 5], "big")
        raw = data[pos : pos + 5 + length]
        result.append((tag, length, raw[5:], raw))
        pos += 5 + length
    assert pos == len(data)
    return result


# --- B6-B.1 independent golden vector -----------------------------------------
#
# These values are derived offline from R3.2.6 §7.3 using only struct/hashlib and
# test-owned Ed25519 keys. They are NOT produced by copying results from the
# production codec. The production encoder/digest/verifier must match them.

_GOLDEN_DOMAIN_JD = b"IAM2-JOINT-DECISION-v1\x00"
_GOLDEN_DOMAIN_SIG = b"IAM2-SIG-v1\x00"

_GOLDEN_UNSIGNED_HEX = (
    "01000000010102000000076a642d30303031030000000f61637469766174696f6e2d"
    "30303031040000000800000000000000070500000008000000000000002a0600000020"
    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f070000"
    "0020202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f08"
    "00000020404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e"
    "5f0900000008706f6c6963792d310a000000076163746f722d310b000000056163742d"
    "310c00000009646563696465722d310d000000056465632d310e0000000101"
)
_GOLDEN_UNSIGNED_LENGTH = 240
_GOLDEN_DIGEST_HEX = (
    "0777c1ba3b1176fb1dee7877cafb5451cb4c2590f8e55bc420b10760c1bfb980"
)
_GOLDEN_DECIDER_PUBLIC_KEY_HEX = (
    "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8"
)
_GOLDEN_ACTOR_PUBLIC_KEY_HEX = (
    "29acbae141bccaf0b22e1a94d34d0bc7361e526d0bfe12c89794bc9322966dd7"
)
_GOLDEN_DECIDER_SIGNATURE_HEX = (
    "9ccf75fccb3a010661de2d8cd922df1a5c4db2fc8457072ebfc20f6edf69508a"
    "ab18cc12058b5e543f7e452ed807f65633f8d41c0e549d6016c7f74463e0a30e"
)
_GOLDEN_ACTOR_SIGNATURE_HEX = (
    "b4f8ea01800903488e5b3d261578ef76290ecd510f347623a3065b52eaa3ccca"
    "4723372f2842c79d30aafd0a9c3eaa309eb585e8198bddaf8c3b26c55ae56b0d"
)
_GOLDEN_FULL_HEX = (
    "01000000010102000000076a642d30303031030000000f61637469766174696f6e2d"
    "30303031040000000800000000000000070500000008000000000000002a0600000020"
    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f070000"
    "0020202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f08"
    "00000020404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e"
    "5f0900000008706f6c6963792d310a000000076163746f722d310b000000056163742d"
    "310c00000009646563696465722d310d000000056465632d310e00000001010f000000"
    "40b4f8ea01800903488e5b3d261578ef76290ecd510f347623a3065b52eaa3ccca4723"
    "372f2842c79d30aafd0a9c3eaa309eb585e8198bddaf8c3b26c55ae56b0d1000000040"
    "9ccf75fccb3a010661de2d8cd922df1a5c4db2fc8457072ebfc20f6edf69508aab18cc"
    "12058b5e543f7e452ed807f65633f8d41c0e549d6016c7f74463e0a30e"
)
_GOLDEN_FULL_LENGTH = 378


def _golden_tlv(tag: int, value: bytes) -> bytes:
    """Independent TLV writer: tag(u8) || length(uint32 BE) || value."""
    return struct.pack("B", tag) + struct.pack(">I", len(value)) + value


def _golden_decider_private_key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(bytes(range(32)))


def _golden_actor_private_key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(bytes(range(32, 64)))


def _independent_golden_unsigned_bytes() -> bytes:
    """Build R3.2.6 §7.3 fields 1..14 without any production codec call."""
    fields = (
        (1, bytes([1])),
        (2, b"jd-0001"),
        (3, b"activation-0001"),
        (4, struct.pack(">Q", 7)),
        (5, struct.pack(">Q", 42)),
        (6, bytes(range(32))),
        (7, bytes(range(32, 64))),
        (8, bytes(range(64, 96))),
        (9, b"policy-1"),
        (10, b"actor-1"),
        (11, b"act-1"),
        (12, b"decider-1"),
        (13, b"dec-1"),
        (14, bytes([1])),
    )
    return b"".join(_golden_tlv(tag, value) for tag, value in fields)


def _independent_golden_full_bytes() -> bytes:
    """Build all 16 TLV fields and both signatures without production encoding."""
    unsigned = _independent_golden_unsigned_bytes()
    decider_signature = _golden_decider_private_key().sign(
        _GOLDEN_DOMAIN_JD + unsigned
    )
    actor_message = (
        unsigned
        + struct.pack("B", 16)
        + struct.pack(">I", 64)
        + decider_signature
    )
    actor_signature = _golden_actor_private_key().sign(
        _GOLDEN_DOMAIN_SIG + actor_message
    )
    return (
        unsigned
        + _golden_tlv(15, actor_signature)
        + _golden_tlv(16, decider_signature)
    )


def _golden_decision() -> JointDecisionV1:
    """Dataclass carrying the fixed golden values, built without production codec."""
    return JointDecisionV1(
        decision_version=1,
        decision_id="jd-0001",
        activation_id="activation-0001",
        activation_sequence=7,
        config_version=42,
        service_config_digest=bytes(range(32)),
        executor_config_digest=bytes(range(32, 64)),
        manifest_digest=bytes(range(64, 96)),
        decision_policy_id="policy-1",
        actor_id="actor-1",
        actor_key_id="act-1",
        decider_id="decider-1",
        decider_key_id="dec-1",
        decision=DECISION_ACTIVATE,
        activation_confirmation_signature=bytes.fromhex(_GOLDEN_ACTOR_SIGNATURE_HEX),
        decision_signature=bytes.fromhex(_GOLDEN_DECIDER_SIGNATURE_HEX),
    )


def _replace_golden_tlv(
    data: bytes,
    index: int,
    value: bytes,
    *,
    declared_length: int | None = None,
) -> bytes:
    """Replace one TLV in a golden wire object, preserving all other raw bytes."""
    chunks = _chunks(data)
    tag = chunks[index][0]
    length = len(value) if declared_length is None else declared_length
    chunks[index] = (
        tag,
        length,
        value,
        struct.pack("B", tag) + struct.pack(">I", length) + value,
    )
    return b"".join(chunk[3] for chunk in chunks)


def _noncanonical_b64(raw: bytes) -> str:
    canonical = b64encode(raw)
    assert len(canonical) == 44 and canonical.endswith("=")
    index = B64_ALPHABET.index(canonical[42])
    replacement = B64_ALPHABET[(index + 1) % len(B64_ALPHABET)]
    return canonical[:42] + replacement + canonical[43:]


def _thaw(value: Any) -> Any:
    if isinstance(value, MappingProxyType):
        return {key: _thaw(item) for key, item in value.items()}
    if isinstance(value, tuple):
        return [_thaw(item) for item in value]
    return value


def _artificial_snapshot(
    snapshot: VerifiedTrustRootSnapshot,
    mutate: Callable[[dict], None],
) -> VerifiedTrustRootSnapshot:
    """Test-only exact-type snapshot with a modified frozen Trust Root.

    This uses the B5 module-private construction token; it is NOT a production
    path. It only lets a test exercise a B6-B guard that B5 already rejects.
    """
    trust_root = _thaw(snapshot.trust_root)
    mutate(trust_root)
    return replace(
        snapshot,
        trust_root=_deep_freeze(trust_root),
        _construction_token=_SNAPSHOT_TOKEN,
    )


class _ExactRaisesMixin:
    def assertExactRaises(
        self,
        expected: type[BaseException],
        func: Callable[..., Any],
        *args: Any,
        **kwargs: Any,
    ) -> BaseException:
        with self.assertRaises(expected) as context:
            func(*args, **kwargs)
        self.assertIs(type(context.exception), expected)
        return context.exception


# --- data model and codec ------------------------------------------------------


class TestJointDecisionDataModelAndCodec(_ExactRaisesMixin, unittest.TestCase):
    def test_001_legal_object_construction(self) -> None:
        decision = _base_decision()
        self.assertIs(type(decision), JointDecisionV1)
        self.assertEqual(decision.decision_version, 1)
        self.assertEqual(decision.decision, DECISION_ACTIVATE)
        self.assertEqual(len(decision.service_config_digest), 32)
        self.assertEqual(len(decision.decision_signature), 64)

    def test_002_uint8_version_and_decision_boundaries(self) -> None:
        for bad in (0, 2, True, False, "1"):
            with self.subTest(bad=bad):
                self.assertExactRaises(
                    JointDecisionVersionError, _base_decision, decision_version=bad
                )
        for good in (DECISION_ACTIVATE, DECISION_REJECT):
            with self.subTest(good=good):
                self.assertEqual(_base_decision(decision=good).decision, good)
        for bad in (-1, 3, 256, True, False, "1"):
            with self.subTest(bad=bad):
                self.assertExactRaises(JointDecisionIntegerError, _base_decision, decision=bad)

    def test_003_uint64_fields_reject_bool_negative_and_overflow(self) -> None:
        for name in ("activation_sequence", "config_version"):
            for bad in (-1, 2**64, True, False, 1.0, "7"):
                with self.subTest(name=name, bad=bad):
                    self.assertExactRaises(
                        JointDecisionIntegerError, _base_decision, **{name: bad}
                    )
            for good in (0, 2**64 - 1):
                with self.subTest(name=name, good=good):
                    self.assertEqual(getattr(_base_decision(**{name: good}), name), good)

    def test_004_string_fields_enforce_type_utf8_length_and_nul(self) -> None:
        names = (
            "decision_id",
            "activation_id",
            "decision_policy_id",
            "actor_id",
            "actor_key_id",
            "decider_id",
            "decider_key_id",
        )
        for name in names:
            for bad in (b"x", None, "", "a" * 129, "a\x00b", "\ud800"):
                with self.subTest(name=name, bad=repr(bad)):
                    self.assertExactRaises(
                        JointDecisionStringError, _base_decision, **{name: bad}
                    )
            for good in ("a", "a" * 128):
                with self.subTest(name=name, good=len(good)):
                    self.assertEqual(getattr(_base_decision(**{name: good}), name), good)

    def test_005_digest_and_signature_fields_are_exact_bytes(self) -> None:
        digest_fields = (
            "service_config_digest",
            "executor_config_digest",
            "manifest_digest",
        )
        for name in digest_fields:
            for bad in (bytes(31), bytes(33), bytearray(32), "x" * 32):
                with self.subTest(name=name, bad=type(bad).__name__):
                    self.assertExactRaises(
                        JointDecisionBytesError, _base_decision, **{name: bad}
                    )
        for name in ("activation_confirmation_signature", "decision_signature"):
            for bad in (bytes(63), bytes(65), bytearray(64), "x" * 64):
                with self.subTest(name=name, bad=type(bad).__name__):
                    self.assertExactRaises(
                        JointDecisionBytesError, _base_decision, **{name: bad}
                    )

    def test_006_encode_decode_roundtrip(self) -> None:
        _, _, decider_sk, actor_sk = _make_vector()
        decision = _signed_decision(decider_sk, actor_sk)
        encoded = encode_joint_decision_v1(decision)
        decoded = decode_joint_decision_v1(encoded)
        self.assertEqual(decoded, decision)
        self.assertEqual(encode_joint_decision_v1(decoded), encoded)

    def test_007_unsigned_bytes_contain_only_tags_1_to_14(self) -> None:
        _, _, decider_sk, actor_sk = _make_vector()
        decision = _signed_decision(decider_sk, actor_sk)
        unsigned = build_joint_decision_unsigned_bytes(decision)
        full = encode_joint_decision_v1(decision)
        tags = [tag for tag, _, _, _ in _chunks(unsigned)]
        self.assertEqual(tags, list(range(1, 15)))
        self.assertEqual(len(full), len(unsigned) + 2 * (1 + 4 + 64))
        suffix = full[len(unsigned) :]
        self.assertEqual(
            suffix,
            bytes([15])
            + (64).to_bytes(4, "big")
            + decision.activation_confirmation_signature
            + bytes([16])
            + (64).to_bytes(4, "big")
            + decision.decision_signature,
        )

    def test_008_digest_formula_is_independent_of_signatures(self) -> None:
        _, _, decider_sk, actor_sk = _make_vector()
        decision = _signed_decision(decider_sk, actor_sk)
        unsigned = build_joint_decision_unsigned_bytes(decision)
        expected = hashlib.sha256(DOMAIN_JOINT_DECISION + unsigned).digest()
        self.assertEqual(compute_joint_decision_digest(decision), expected)
        self.assertEqual(len(expected), 32)

    def test_009_missing_any_tag_fails(self) -> None:
        data = _signed_bytes(*_make_vector()[2:4])
        chunks = _chunks(data)
        for index in range(16):
            with self.subTest(missing_tag=index + 1):
                mutated = b"".join(chunk[3] for i, chunk in enumerate(chunks) if i != index)
                self.assertExactRaises(
                    JointDecisionEncodingError, decode_joint_decision_v1, mutated
                )

    def test_010_duplicate_tag_fails(self) -> None:
        chunks = _chunks(_signed_bytes(*_make_vector()[2:4]))
        duplicated = chunks[:1] + chunks[:1] + chunks[2:]
        data = b"".join(chunk[3] for chunk in duplicated)
        self.assertExactRaises(JointDecisionEncodingError, decode_joint_decision_v1, data)

    def test_011_unknown_tag_fails(self) -> None:
        chunks = _chunks(_signed_bytes(*_make_vector()[2:4]))
        chunks[15] = (17, chunks[15][1], chunks[15][2], bytes([17]) + chunks[15][3][1:])
        data = b"".join(chunk[3] for chunk in chunks)
        self.assertExactRaises(JointDecisionEncodingError, decode_joint_decision_v1, data)
        self.assertExactRaises(
            JointDecisionEncodingError,
            decode_joint_decision_v1,
            data + bytes([17]) + (0).to_bytes(4, "big"),
        )

    def test_012_out_of_order_tags_fail(self) -> None:
        chunks = _chunks(_signed_bytes(*_make_vector()[2:4]))
        chunks[0], chunks[1] = chunks[1], chunks[0]
        data = b"".join(chunk[3] for chunk in chunks)
        self.assertExactRaises(JointDecisionEncodingError, decode_joint_decision_v1, data)

    def test_013_truncated_length_prefix_fails(self) -> None:
        chunks = _chunks(_signed_bytes(*_make_vector()[2:4]))
        for index in range(16):
            with self.subTest(tag=index + 1):
                mutated = list(chunks)
                raw = mutated[index][3]
                mutated[index] = (
                    mutated[index][0],
                    mutated[index][1],
                    mutated[index][2],
                    raw[:2] + raw[3:],
                )
                data = b"".join(chunk[3] for chunk in mutated)
                self.assertExactRaises(
                    JointDecisionEncodingError, decode_joint_decision_v1, data
                )

    def test_014_truncated_value_fails(self) -> None:
        chunks = _chunks(_signed_bytes(*_make_vector()[2:4]))
        for index in range(16):
            with self.subTest(tag=index + 1):
                mutated = list(chunks)
                raw = mutated[index][3]
                mutated[index] = (
                    mutated[index][0],
                    mutated[index][1],
                    mutated[index][2],
                    raw[:-1],
                )
                data = b"".join(chunk[3] for chunk in mutated)
                self.assertExactRaises(
                    JointDecisionEncodingError, decode_joint_decision_v1, data
                )

    def test_015_trailing_data_fails(self) -> None:
        data = _signed_bytes(*_make_vector()[2:4]) + b"\x00"
        self.assertExactRaises(JointDecisionEncodingError, decode_joint_decision_v1, data)

    def test_016_wrong_fixed_field_lengths_fail(self) -> None:
        chunks = _chunks(_signed_bytes(*_make_vector()[2:4]))
        for index in (0, 3, 4, 5, 6, 7, 13, 14, 15):
            with self.subTest(tag=index + 1):
                mutated = list(chunks)
                tag, length, value, raw = mutated[index]
                wrong_length = length + 1
                mutated[index] = (
                    tag,
                    wrong_length,
                    value,
                    bytes([tag]) + wrong_length.to_bytes(4, "big") + value,
                )
                data = b"".join(chunk[3] for chunk in mutated)
                self.assertExactRaises(
                    JointDecisionEncodingError, decode_joint_decision_v1, data
                )

    def test_017_noncanonical_string_length_fails(self) -> None:
        chunks = _chunks(_signed_bytes(*_make_vector()[2:4]))
        for index in (1, 2, 8, 9, 10, 11, 12):
            with self.subTest(tag=index + 1):
                mutated = list(chunks)
                tag, _, value, _ = mutated[index]
                mutated[index] = (
                    tag,
                    0,
                    value,
                    bytes([tag]) + (0).to_bytes(4, "big") + value,
                )
                data = b"".join(chunk[3] for chunk in mutated)
                self.assertExactRaises(
                    JointDecisionEncodingError, decode_joint_decision_v1, data
                )

    def test_018_decode_requires_exact_bytes(self) -> None:
        data = _signed_bytes(*_make_vector()[2:4])
        for bad in (bytearray(data), memoryview(data), data.decode("latin-1")):
            with self.subTest(bad=type(bad).__name__):
                self.assertExactRaises(
                    JointDecisionEncodingError, decode_joint_decision_v1, bad
                )

    def test_019_public_helpers_require_exact_dataclass_type(self) -> None:
        fake = object()
        for func in (
            build_joint_decision_unsigned_bytes,
            encode_joint_decision_v1,
            compute_joint_decision_digest,
        ):
            with self.subTest(func=func.__name__):
                self.assertExactRaises(JointDecisionFieldError, func, fake)


# --- Trust Root dual-signature verification ------------------------------------


class TestJointDecisionVerification(_ExactRaisesMixin, unittest.TestCase):
    def test_001_activate_full_match_succeeds(self) -> None:
        snapshot, data = _case()
        result = verify_joint_decision_v1(data, snapshot)
        self.assertIs(type(result), JointDecisionVerificationResult)
        self.assertEqual(result.joint_decision.decision, DECISION_ACTIVATE)

    def test_002_reject_passes_self_verification(self) -> None:
        snapshot, data = _case(decision=DECISION_REJECT)
        result = verify_joint_decision_v1(data, snapshot)
        self.assertEqual(result.joint_decision.decision, DECISION_REJECT)
        self.assertEqual(len(result.joint_decision_digest), 32)

    def test_003_result_fields_come_from_verified_object(self) -> None:
        snapshot, data = _case()
        decision = decode_joint_decision_v1(data)
        result = verify_joint_decision_v1(data, snapshot)
        self.assertEqual(result.joint_decision, decision)
        self.assertEqual(result.decider_key_id, decision.decider_key_id)
        self.assertEqual(result.actor_key_id, decision.actor_key_id)
        self.assertEqual(result.jd_unsigned_bytes, build_joint_decision_unsigned_bytes(decision))
        self.assertEqual(result.joint_decision_digest, compute_joint_decision_digest(decision))
        self.assertEqual(len(result.decider_public_key), 32)
        self.assertEqual(len(result.actor_public_key), 32)
        self.assertNotEqual(result.decider_public_key, result.actor_public_key)

    def test_004_result_is_frozen(self) -> None:
        snapshot, data = _case()
        result = verify_joint_decision_v1(data, snapshot)
        with self.assertRaises(FrozenInstanceError):
            result.decider_key_id = "changed"  # type: ignore[misc]

    def test_005_decider_signature_bitflip_fails(self) -> None:
        snapshot, data = _case()
        chunks = _chunks(data)
        tag, length, value, _ = chunks[15]
        flipped = value[:-1] + bytes([value[-1] ^ 1])
        chunks[15] = (tag, length, flipped, bytes([tag]) + length.to_bytes(4, "big") + flipped)
        self.assertExactRaises(
            JointDecisionSignatureError,
            verify_joint_decision_v1,
            b"".join(chunk[3] for chunk in chunks),
            snapshot,
        )

    def test_006_activation_signature_bitflip_fails(self) -> None:
        snapshot, data = _case()
        chunks = _chunks(data)
        tag, length, value, _ = chunks[14]
        flipped = value[:-1] + bytes([value[-1] ^ 1])
        chunks[14] = (tag, length, flipped, bytes([tag]) + length.to_bytes(4, "big") + flipped)
        self.assertExactRaises(
            JointDecisionSignatureError,
            verify_joint_decision_v1,
            b"".join(chunk[3] for chunk in chunks),
            snapshot,
        )

    def test_007_actor_signature_must_cover_field_16_tlv(self) -> None:
        anchor, trust_root, decider_sk, actor_sk = _make_vector()
        snapshot = _snapshot(anchor, trust_root)
        probe = _base_decision()
        unsigned = build_joint_decision_unsigned_bytes(probe)
        decider_signature = decider_sk.sign(DOMAIN_JOINT_DECISION + unsigned)
        wrong_message = DOMAIN_SIGNATURE + unsigned  # missing TLV(16)||decision_signature
        decision = replace(
            probe,
            decision_signature=decider_signature,
            activation_confirmation_signature=actor_sk.sign(wrong_message),
        )
        self.assertExactRaises(
            JointDecisionSignatureError,
            verify_joint_decision_v1,
            encode_joint_decision_v1(decision),
            snapshot,
        )

    def test_008_actor_signature_must_not_cover_field_15(self) -> None:
        anchor, trust_root, decider_sk, actor_sk = _make_vector()
        snapshot = _snapshot(anchor, trust_root)
        probe = _base_decision()
        unsigned = build_joint_decision_unsigned_bytes(probe)
        decider_signature = decider_sk.sign(DOMAIN_JOINT_DECISION + unsigned)
        wrong_message = (
            DOMAIN_SIGNATURE
            + unsigned
            + bytes([16])
            + (64).to_bytes(4, "big")
            + decider_signature
            + bytes([15])
            + (64).to_bytes(4, "big")
            + bytes(64)
        )
        decision = replace(
            probe,
            decision_signature=decider_signature,
            activation_confirmation_signature=actor_sk.sign(wrong_message),
        )
        self.assertExactRaises(
            JointDecisionSignatureError,
            verify_joint_decision_v1,
            encode_joint_decision_v1(decision),
            snapshot,
        )

    def test_009_decision_signature_must_not_be_over_digest(self) -> None:
        anchor, trust_root, decider_sk, actor_sk = _make_vector()
        snapshot = _snapshot(anchor, trust_root)
        probe = _base_decision()
        unsigned = build_joint_decision_unsigned_bytes(probe)
        digest = compute_joint_decision_digest(probe)
        decider_signature = decider_sk.sign(DOMAIN_JOINT_DECISION + digest)
        actor_message = unsigned + bytes([16]) + (64).to_bytes(4, "big") + decider_signature
        decision = replace(
            probe,
            decision_signature=decider_signature,
            activation_confirmation_signature=actor_sk.sign(DOMAIN_SIGNATURE + actor_message),
        )
        self.assertExactRaises(
            JointDecisionSignatureError,
            verify_joint_decision_v1,
            encode_joint_decision_v1(decision),
            snapshot,
        )

    def test_010_public_keys_swapped_decider_side(self) -> None:
        decider_sk = Ed25519PrivateKey.generate()
        actor_sk = Ed25519PrivateKey.generate()
        anchor, trust_root, _, _ = _make_vector(
            decider_sk=decider_sk,
            actor_sk=actor_sk,
            decider_overrides={"public_key": _pk_b64(actor_sk)},
        )
        snapshot = _snapshot(anchor, trust_root)
        data = _signed_bytes(decider_sk, actor_sk)
        self.assertExactRaises(
            JointDecisionSignatureError, verify_joint_decision_v1, data, snapshot
        )

    def test_011_public_keys_swapped_actor_side(self) -> None:
        decider_sk = Ed25519PrivateKey.generate()
        actor_sk = Ed25519PrivateKey.generate()
        anchor, trust_root, _, _ = _make_vector(
            decider_sk=decider_sk,
            actor_sk=actor_sk,
            actor_overrides={"public_key": _pk_b64(decider_sk)},
        )
        snapshot = _snapshot(anchor, trust_root)
        data = _signed_bytes(decider_sk, actor_sk)
        self.assertExactRaises(
            JointDecisionSignatureError, verify_joint_decision_v1, data, snapshot
        )

    def test_012_wrong_decider_key_id_is_resolution_error(self) -> None:
        snapshot, data = _case(decider_key_id="dec-missing")
        self.assertExactRaises(
            JointDecisionKeyResolutionError, verify_joint_decision_v1, data, snapshot
        )

    def test_013_wrong_actor_key_id_is_resolution_error(self) -> None:
        snapshot, data = _case(actor_key_id="act-missing")
        self.assertExactRaises(
            JointDecisionKeyResolutionError, verify_joint_decision_v1, data, snapshot
        )

    def test_014_decider_id_mismatch_is_identity_error(self) -> None:
        snapshot, data = _case(decider_id="decider-other")
        self.assertExactRaises(
            JointDecisionIdentityMismatchError, verify_joint_decision_v1, data, snapshot
        )

    def test_015_actor_id_mismatch_is_identity_error(self) -> None:
        snapshot, data = _case(actor_id="actor-other")
        self.assertExactRaises(
            JointDecisionIdentityMismatchError, verify_joint_decision_v1, data, snapshot
        )

    def test_016_decider_activation_revocation_purpose_rejected(self) -> None:
        anchor, trust_root, decider_sk, actor_sk = _make_vector(
            decider_purpose="activation_revocation"
        )
        snapshot = _snapshot(anchor, trust_root)  # B5 allows this purpose.
        data = _signed_bytes(decider_sk, actor_sk)
        self.assertExactRaises(
            JointDecisionKeyPurposeError, verify_joint_decision_v1, data, snapshot
        )

    def test_017_wrong_actor_purpose_fails_snapshot_creation(self) -> None:
        anchor, trust_root, _, _ = _make_vector(actor_purpose="decision")
        self.assertExactRaises(KeyRecordPurposeError, _snapshot, anchor, trust_root)

    def test_018_actor_purpose_guard_direct(self) -> None:
        snapshot, data = _case()
        broken = _artificial_snapshot(
            snapshot,
            lambda tr: tr["actor_keys"]["act-1"].update(key_purpose="decision"),
        )
        self.assertExactRaises(
            JointDecisionKeyPurposeError, verify_joint_decision_v1, data, broken
        )

    def test_019_malformed_decider_public_key_fails_snapshot(self) -> None:
        anchor, trust_root, _, _ = _make_vector(
            decider_overrides={"public_key": "not base64!!"}
        )
        self.assertExactRaises(KeyRecordEncodingError, _snapshot, anchor, trust_root)

    def test_020_malformed_actor_public_key_fails_snapshot(self) -> None:
        anchor, trust_root, _, _ = _make_vector(
            actor_overrides={"public_key": "not base64!!"}
        )
        self.assertExactRaises(KeyRecordEncodingError, _snapshot, anchor, trust_root)

    def test_021_wrong_decider_public_key_length_fails_snapshot(self) -> None:
        anchor, trust_root, _, _ = _make_vector(
            decider_overrides={"public_key": b64encode(bytes(31))}
        )
        self.assertExactRaises(KeyRecordEncodingError, _snapshot, anchor, trust_root)

    def test_022_wrong_actor_public_key_length_fails_snapshot(self) -> None:
        anchor, trust_root, _, _ = _make_vector(
            actor_overrides={"public_key": b64encode(bytes(33))}
        )
        self.assertExactRaises(KeyRecordEncodingError, _snapshot, anchor, trust_root)

    def test_023_noncanonical_base64_fails_snapshot(self) -> None:
        _, _, decider_sk, _ = _make_vector()
        anchor, trust_root, _, _ = _make_vector(
            decider_overrides={"public_key": _noncanonical_b64(public_key_bytes(decider_sk.public_key()))}
        )
        self.assertExactRaises(KeyRecordEncodingError, _snapshot, anchor, trust_root)

    def test_024_public_key_guard_direct(self) -> None:
        snapshot, data = _case()

        def mutate(tr: dict) -> None:
            tr["decider_keys"]["dec-1"]["public_key"] = "not base64!!"
            tr["actor_keys"]["act-1"]["public_key"] = b64encode(bytes(31))

        broken = _artificial_snapshot(snapshot, mutate)
        self.assertExactRaises(
            JointDecisionPublicKeyError, verify_joint_decision_v1, data, broken
        )

    def test_025_snapshot_type_guard(self) -> None:
        snapshot, data = _case()
        for bad in (None, {}, object(), snapshot.trust_root):
            with self.subTest(bad=type(bad).__name__):
                self.assertExactRaises(
                    JointDecisionSnapshotRequiredError,
                    verify_joint_decision_v1,
                    data,
                    bad,
                )
        self.assertExactRaises(
            VerifiedTrustRootRequiredError,
            VerifiedTrustRootSnapshot,
            snapshot.trust_root,
            snapshot.verification,
            NOW,
            EPOCH,
        )

    def test_026_expired_decider_key_fails_snapshot(self) -> None:
        anchor, trust_root, _, _ = _make_vector(
            decider_overrides={"expiry": NOW - 1}
        )
        self.assertExactRaises(KeyRecordTimeError, _snapshot, anchor, trust_root)

    def test_027_not_yet_valid_actor_key_fails_snapshot(self) -> None:
        anchor, trust_root, _, _ = _make_vector(
            actor_overrides={"not_before": NOW + 1}
        )
        self.assertExactRaises(KeyRecordTimeError, _snapshot, anchor, trust_root)

    def test_028_revoked_decider_key_fails_snapshot(self) -> None:
        anchor, trust_root, _, _ = _make_vector(
            decider_overrides={"revoked": True}
        )
        self.assertExactRaises(KeyRecordRevocationError, _snapshot, anchor, trust_root)

    def test_029_epoch_revocation_fails_snapshot(self) -> None:
        anchor, trust_root, _, _ = _make_vector(
            actor_overrides={"revocation_epoch": EPOCH}
        )
        self.assertExactRaises(KeyRecordRevocationError, _snapshot, anchor, trust_root)

    def test_030_future_epoch_revocation_allows_snapshot(self) -> None:
        anchor, trust_root, decider_sk, actor_sk = _make_vector(
            actor_overrides={"revocation_epoch": EPOCH + 1}
        )
        snapshot = _snapshot(anchor, trust_root)
        result = verify_joint_decision_v1(_signed_bytes(decider_sk, actor_sk), snapshot)
        self.assertEqual(result.actor_key_id, "act-1")

    def test_031_cross_role_key_id_collision_fails_snapshot(self) -> None:
        def collide(unsigned: dict) -> None:
            actor_record = unsigned["actor_keys"].pop("act-1")
            unsigned["actor_keys"]["dec-1"] = actor_record

        anchor, trust_root, decider_sk, actor_sk = _make_vector(mutate_tables=collide)
        self.assertExactRaises(KeyRecordReferenceError, _snapshot, anchor, trust_root)
        # The original decider/actor keys still exist as Python objects but no
        # successful verification result can be produced from the failed snapshot.

    def test_032_snapshot_failure_never_returns_success(self) -> None:
        anchor, trust_root, decider_sk, actor_sk = _make_vector(
            actor_overrides={"revoked": True}
        )
        data = _signed_bytes(decider_sk, actor_sk)
        with self.assertRaises(KeyRecordRevocationError):
            _snapshot(anchor, trust_root)
        # No snapshot and therefore no call to verify_joint_decision_v1 is possible.

    def test_033_snapshot_does_not_observe_later_revocation(self) -> None:
        anchor, trust_root, decider_sk, actor_sk = _make_vector()
        snapshot = _snapshot(anchor, trust_root)
        trust_root["decider_keys"]["dec-1"]["revoked"] = True
        result = verify_joint_decision_v1(_signed_bytes(decider_sk, actor_sk), snapshot)
        self.assertEqual(result.decider_key_id, "dec-1")

    def test_034_missing_key_table_guard_direct(self) -> None:
        snapshot, data = _case()
        broken = _artificial_snapshot(snapshot, lambda tr: tr.pop("decider_keys"))
        self.assertExactRaises(
            JointDecisionKeyResolutionError, verify_joint_decision_v1, data, broken
        )

    def test_035_error_taxonomy_is_disjoint_and_rooted(self) -> None:
        classes = (
            JointDecisionFieldError,
            JointDecisionEncodingError,
            JointDecisionKeyResolutionError,
            JointDecisionKeyPurposeError,
            JointDecisionIdentityMismatchError,
            JointDecisionPublicKeyError,
            JointDecisionSignatureError,
            JointDecisionSnapshotRequiredError,
        )
        for cls in classes:
            with self.subTest(cls=cls.__name__):
                self.assertTrue(issubclass(cls, JointDecisionError))
        self.assertTrue(issubclass(JointDecisionVersionError, JointDecisionFieldError))
        self.assertTrue(issubclass(JointDecisionIntegerError, JointDecisionFieldError))
        self.assertTrue(issubclass(JointDecisionStringError, JointDecisionFieldError))
        self.assertTrue(issubclass(JointDecisionBytesError, JointDecisionFieldError))
        self.assertTrue(issubclass(JointDecisionKeyPurposeError, JointDecisionKeyResolutionError))

    def test_036_validation_priority_is_documented_order(self) -> None:
        anchor, trust_root, decider_sk, actor_sk = _make_vector()
        snapshot = _snapshot(anchor, trust_root)
        good_data = _signed_bytes(decider_sk, actor_sk)

        # Snapshot type is checked before decoding.
        self.assertExactRaises(
            JointDecisionSnapshotRequiredError,
            verify_joint_decision_v1,
            b"not a jd",
            {},
        )
        # Decode is checked before key resolution.
        broken_key = _artificial_snapshot(
            snapshot, lambda tr: tr["decider_keys"].pop("dec-1")
        )
        self.assertExactRaises(
            JointDecisionEncodingError, verify_joint_decision_v1, b"not a jd", broken_key
        )
        # Decider signature is checked before Actor key resolution.
        actor_broken = _artificial_snapshot(
            snapshot, lambda tr: tr["actor_keys"].pop("act-1")
        )
        chunks = _chunks(good_data)
        tag, length, value, _ = chunks[15]
        flipped = value[:-1] + bytes([value[-1] ^ 1])
        chunks[15] = (tag, length, flipped, bytes([tag]) + length.to_bytes(4, "big") + flipped)
        self.assertExactRaises(
            JointDecisionSignatureError,
            verify_joint_decision_v1,
            b"".join(chunk[3] for chunk in chunks),
            actor_broken,
        )


# --- invariants ----------------------------------------------------------------


class TestJointDecisionInvariants(_ExactRaisesMixin, unittest.TestCase):
    def test_001_inputs_are_not_mutated(self) -> None:
        anchor, trust_root, decider_sk, actor_sk = _make_vector()
        snapshot = _snapshot(anchor, trust_root)
        data = _signed_bytes(decider_sk, actor_sk)
        anchor_before = copy.deepcopy(anchor)
        trust_root_before = copy.deepcopy(trust_root)
        data_before = bytes(data)
        verify_joint_decision_v1(data, snapshot)
        self.assertEqual(anchor, anchor_before)
        self.assertEqual(trust_root, trust_root_before)
        self.assertEqual(data, data_before)

    def test_002_no_b3_or_trust_root_creator_replay(self) -> None:
        snapshot, data = _case()
        with mock.patch(
            "online_budget.iam_witness_receipt_verifier.verify_receipt_v2"
        ) as b3, mock.patch(
            "online_budget.iam_witness_key_resolution.create_verified_trust_root_snapshot"
        ) as creator:
            verify_joint_decision_v1(data, snapshot)
        b3.assert_not_called()
        creator.assert_not_called()

    def test_003_no_json_signature_helper_or_ccj_object(self) -> None:
        snapshot, data = _case()
        with mock.patch("online_budget.canonical.verify_signature") as json_verifier, mock.patch(
            "online_budget.iam_ccj.CcjFrame"
        ) as ccj_frame:
            verify_joint_decision_v1(data, snapshot)
        json_verifier.assert_not_called()
        ccj_frame.assert_not_called()

    def test_004_no_sqlite_socket_or_system_clock(self) -> None:
        snapshot, data = _case()
        with mock.patch("sqlite3.connect") as connect, mock.patch(
            "socket.socket"
        ) as sock, mock.patch("time.time") as clock:
            verify_joint_decision_v1(data, snapshot)
        connect.assert_not_called()
        sock.assert_not_called()
        clock.assert_not_called()

    def test_005_no_counter_state_is_created(self) -> None:
        snapshot, data = _case()
        result = verify_joint_decision_v1(data, snapshot)
        self.assertFalse(hasattr(result, "witness_counter"))
        self.assertFalse(hasattr(result, "counter"))

    def test_006_repeated_verification_is_deterministic(self) -> None:
        snapshot, data = _case()
        first = verify_joint_decision_v1(data, snapshot)
        second = verify_joint_decision_v1(data, snapshot)
        self.assertEqual(first, second)

    def test_007_domain_constants_are_exact(self) -> None:
        self.assertEqual(DOMAIN_JOINT_DECISION, b"IAM2-JOINT-DECISION-v1\x00")
        self.assertEqual(DOMAIN_SIGNATURE, b"IAM2-SIG-v1\x00")
        self.assertEqual(len(DOMAIN_JOINT_DECISION), 23)
        self.assertEqual(len(DOMAIN_SIGNATURE), 12)


# --- B6-B.1 independent golden vector tests -----------------------------------


class TestJointDecisionIndependentGoldenVector(_ExactRaisesMixin, unittest.TestCase):
    def setUp(self) -> None:
        anchor, trust_root, _, _ = _make_vector(
            decider_sk=_golden_decider_private_key(),
            actor_sk=_golden_actor_private_key(),
        )
        self.snapshot = _snapshot(anchor, trust_root)
        self.golden = _independent_golden_full_bytes()

    def test_001_golden_constants_are_offline_self_consistent(self) -> None:
        unsigned = _independent_golden_unsigned_bytes()
        self.assertEqual(unsigned.hex(), _GOLDEN_UNSIGNED_HEX)
        self.assertEqual(len(unsigned), _GOLDEN_UNSIGNED_LENGTH)
        digest = hashlib.sha256(_GOLDEN_DOMAIN_JD + unsigned).digest()
        self.assertEqual(digest.hex(), _GOLDEN_DIGEST_HEX)
        self.assertEqual(self.golden.hex(), _GOLDEN_FULL_HEX)
        self.assertEqual(len(self.golden), _GOLDEN_FULL_LENGTH)
        self.assertEqual(
            _golden_decider_private_key().public_key().public_bytes_raw().hex(),
            _GOLDEN_DECIDER_PUBLIC_KEY_HEX,
        )
        self.assertEqual(
            _golden_actor_private_key().public_key().public_bytes_raw().hex(),
            _GOLDEN_ACTOR_PUBLIC_KEY_HEX,
        )

    def test_002_golden_construction_never_calls_production_codec(self) -> None:
        with mock.patch(
            "online_budget.iam_joint_decision.build_joint_decision_unsigned_bytes"
        ) as build, mock.patch(
            "online_budget.iam_joint_decision.encode_joint_decision_v1"
        ) as encode, mock.patch(
            "online_budget.iam_joint_decision.compute_joint_decision_digest"
        ) as digest:
            unsigned = _independent_golden_unsigned_bytes()
            full = _independent_golden_full_bytes()
            decision = _golden_decision()
        build.assert_not_called()
        encode.assert_not_called()
        digest.assert_not_called()
        self.assertEqual(len(unsigned), _GOLDEN_UNSIGNED_LENGTH)
        self.assertEqual(len(full), _GOLDEN_FULL_LENGTH)
        self.assertIs(type(decision), JointDecisionV1)

    def test_003_production_codec_matches_independent_golden_bytes(self) -> None:
        decision = _golden_decision()
        unsigned = _independent_golden_unsigned_bytes()
        self.assertEqual(
            build_joint_decision_unsigned_bytes(decision),
            unsigned,
        )
        self.assertEqual(
            compute_joint_decision_digest(decision),
            bytes.fromhex(_GOLDEN_DIGEST_HEX),
        )
        self.assertEqual(encode_joint_decision_v1(decision), self.golden)
        self.assertEqual(decode_joint_decision_v1(self.golden), decision)
        self.assertEqual([tag for tag, _, _, _ in _chunks(unsigned)], list(range(1, 15)))
        self.assertEqual([tag for tag, _, _, _ in _chunks(self.golden)], list(range(1, 17)))

    def test_004_golden_full_verifies_with_real_b5_snapshot(self) -> None:
        result = verify_joint_decision_v1(self.golden, self.snapshot)
        self.assertEqual(
            result.jd_unsigned_bytes,
            bytes.fromhex(_GOLDEN_UNSIGNED_HEX),
        )
        self.assertEqual(
            result.joint_decision_digest,
            bytes.fromhex(_GOLDEN_DIGEST_HEX),
        )
        self.assertEqual(result.joint_decision, _golden_decision())
        self.assertEqual(result.decider_key_id, "dec-1")
        self.assertEqual(result.actor_key_id, "act-1")
        self.assertEqual(
            result.decider_public_key,
            bytes.fromhex(_GOLDEN_DECIDER_PUBLIC_KEY_HEX),
        )
        self.assertEqual(
            result.actor_public_key,
            bytes.fromhex(_GOLDEN_ACTOR_PUBLIC_KEY_HEX),
        )

    def test_005_wire_level_invalid_utf8_fails_closed(self) -> None:
        data = _replace_golden_tlv(
            self.golden, 1, b"\xff\xfe", declared_length=2
        )
        self.assertExactRaises(JointDecisionStringError, decode_joint_decision_v1, data)
        self.assertExactRaises(
            JointDecisionStringError, verify_joint_decision_v1, data, self.snapshot
        )

    def test_006_wire_level_nul_byte_fails_closed(self) -> None:
        data = _replace_golden_tlv(
            self.golden, 1, b"jd\x00", declared_length=3
        )
        self.assertExactRaises(JointDecisionStringError, decode_joint_decision_v1, data)
        self.assertExactRaises(
            JointDecisionStringError, verify_joint_decision_v1, data, self.snapshot
        )

    def test_007_wire_level_empty_string_fails_closed(self) -> None:
        data = _replace_golden_tlv(self.golden, 1, b"", declared_length=0)
        self.assertExactRaises(JointDecisionEncodingError, decode_joint_decision_v1, data)
        self.assertExactRaises(
            JointDecisionEncodingError, verify_joint_decision_v1, data, self.snapshot
        )

    def test_008_wire_level_overlong_string_fails_closed(self) -> None:
        data = _replace_golden_tlv(
            self.golden, 1, b"a" * 129, declared_length=129
        )
        self.assertExactRaises(JointDecisionEncodingError, decode_joint_decision_v1, data)
        self.assertExactRaises(
            JointDecisionEncodingError, verify_joint_decision_v1, data, self.snapshot
        )

    def test_009_wire_level_tlv_length_value_mismatch_fails_closed(self) -> None:
        data = _replace_golden_tlv(
            self.golden, 1, b"jd-0001", declared_length=8
        )
        self.assertExactRaises(JointDecisionEncodingError, decode_joint_decision_v1, data)
        self.assertExactRaises(
            JointDecisionEncodingError, verify_joint_decision_v1, data, self.snapshot
        )


class TestB6CVerificationStageMarker(
    _ExactRaisesMixin, unittest.TestCase
):
    """B6-C backward-compatible regression: stage marker on signature errors.

    The exception class, message and verification order are unchanged; the
    marker is read from the exception attribute, never from its message.
    """

    def setUp(self) -> None:
        self.snapshot, self.good = _case()

    def test_001_base_class_has_default_none(self) -> None:
        self.assertIsNone(JointDecisionError.verification_stage)

    def test_002_decider_signature_flip_marked_decider(self) -> None:
        chunks = _chunks(self.good)
        # tag 16 = decision_signature (Decider side)
        tag, length, value, _ = chunks[15]
        flipped = value[:-1] + bytes([value[-1] ^ 1])
        chunks[15] = (
            tag,
            length,
            flipped,
            bytes([tag]) + length.to_bytes(4, "big") + flipped,
        )
        exc = self.assertExactRaises(
            JointDecisionSignatureError,
            verify_joint_decision_v1,
            b"".join(chunk[3] for chunk in chunks),
            self.snapshot,
        )
        self.assertEqual(exc.verification_stage, "DECIDER")

    def test_003_actor_signature_flip_marked_actor(self) -> None:
        chunks = _chunks(self.good)
        # tag 15 = activation_confirmation_signature (Actor side)
        tag, length, value, _ = chunks[14]
        flipped = value[:-1] + bytes([value[-1] ^ 1])
        chunks[14] = (
            tag,
            length,
            flipped,
            bytes([tag]) + length.to_bytes(4, "big") + flipped,
        )
        exc = self.assertExactRaises(
            JointDecisionSignatureError,
            verify_joint_decision_v1,
            b"".join(chunk[3] for chunk in chunks),
            self.snapshot,
        )
        self.assertEqual(exc.verification_stage, "ACTOR")

    def test_004_decider_key_resolution_marked_decider(self) -> None:
        broken = _artificial_snapshot(
            self.snapshot, lambda tr: tr["decider_keys"].pop("dec-1")
        )
        exc = self.assertExactRaises(
            JointDecisionKeyResolutionError,
            verify_joint_decision_v1,
            self.good,
            broken,
        )
        self.assertEqual(exc.verification_stage, "DECIDER")

    def test_005_actor_key_resolution_marked_actor(self) -> None:
        broken = _artificial_snapshot(
            self.snapshot, lambda tr: tr["actor_keys"].pop("act-1")
        )
        exc = self.assertExactRaises(
            JointDecisionKeyResolutionError,
            verify_joint_decision_v1,
            self.good,
            broken,
        )
        self.assertEqual(exc.verification_stage, "ACTOR")

    def test_006_schema_error_has_no_stage(self) -> None:
        exc = self.assertExactRaises(
            JointDecisionEncodingError, verify_joint_decision_v1, b"bad", self.snapshot
        )
        self.assertIsNone(exc.verification_stage)

    def test_007_success_sets_no_marker_on_result(self) -> None:
        result = verify_joint_decision_v1(self.good, self.snapshot)
        self.assertFalse(hasattr(result, "verification_stage"))


if __name__ == "__main__":
    unittest.main()
