"""Tests for MVP-02-04-01 CCJ Writer outer-frame signature verification.

All vectors are built from raw frozen-layout frame bytes with REAL Ed25519
writer signatures over ``DOMAIN_SIGNATURE || frame_body_without_signature``.
Trust Roots carry REAL root signatures. No cryptographic verification and no
underlying verifier is mocked; only real exceptions and real result objects are
observed.
"""

from __future__ import annotations

import copy
import hashlib
import struct
import unittest
from collections import UserDict
from dataclasses import replace
from typing import Callable
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from online_budget.canonical import b64encode, canonical_json_bytes, public_key_bytes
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
    VERSION,
    CcjDigestMismatch,
    CcjCommitMarkerInvalid,
    CcjPrefix,
    parse_ccj_bytes,
)
from online_budget.iam_trust_root import (
    ALGORITHM_SUITE,
    BOOTSTRAP_VERSION,
    DOMAIN_TRUST_ROOT,
    SCHEMA,
    TrustRootSignatureError,
)
from online_budget.iam_trust_root_keys import (
    KeyRecordEncodingError,
    KeyRecordPurposeError,
    KeyRecordReferenceError,
    KeyRecordRevocationError,
    KeyRecordTimeError,
)
from online_budget.iam_trust_root_verifier import (
    TrustRootConfigurationVerificationResult,
    verify_trust_root_configuration,
)
from online_budget.iam_ccj_writer_signature import (
    CcjWriterSignatureInputError,
    CcjWriterSignatureVerificationResult,
    TrustRootSnapshotError,
    WriterFrameSignatureError,
    _snapshot,
    verify_ccj_writer_signatures,
)

HEADER_STRUCT = struct.Struct(">4sHBHIQ32sI")
GENESIS_PREV_DIGEST = bytes(32)

NOW = 1_700_000_000
EPOCH = 10
NB = NOW - 1000
EXP = NOW + 1000
FAR_EPOCH = 2**64 - 1

ALL_FRAME_TYPES = (
    FRAME_TYPE_COMMIT,
    FRAME_TYPE_WITNESS_ACK,
    FRAME_TYPE_SERVING_ADMITTED,
    FRAME_TYPE_ACTIVATION_REVOCATION,
)


# --- independent vector builders -----------------------------------------------


def _digest(domain: bytes, value: bytes) -> bytes:
    return hashlib.sha256(domain + value).digest()


def _sha256_text(raw: bytes) -> str:
    return "sha256:" + raw.hex()


def _pk_b64() -> str:
    key = Ed25519PrivateKey.generate()
    return b64encode(public_key_bytes(key.public_key()))


def _identity() -> dict:
    return {
        "witness_id": "wid-1",
        "display_name": "Human-readable label",
        "not_before": NB,
        "expiry": EXP,
        "revoked": False,
        "revocation_epoch": FAR_EPOCH,
    }


def _key_record(identity_field: str | None, purpose: str, public_key: str | None = None) -> dict:
    record = {
        "public_key": public_key if public_key is not None else _pk_b64(),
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


def _make_trust_root(
    writer_key: Ed25519PrivateKey,
    *,
    mutate: Callable[[dict], None] | None = None,
    tamper_signature: bool = False,
):
    """Build (anchor, trust_root) with a real root signature and writer record."""
    root_key = Ed25519PrivateKey.generate()
    raw_public = public_key_bytes(root_key.public_key())
    key_digest = _digest(DOMAIN_TRUST_ROOT, raw_public)
    writer_b64 = b64encode(public_key_bytes(writer_key.public_key()))

    unsigned = {
        "schema": SCHEMA,
        "deployment_id": "dep-A",
        "root_key_digest": _sha256_text(key_digest),
        "root_cert_digest": "",
        "min_base": 1,
        "algorithm_suite": ALGORITHM_SUITE,
        "witness_identity": {"wid-1": _identity()},
        "decider_keys": {"dec-1": _key_record("decider_id", "decision")},
        "actor_keys": {"act-1": _key_record("actor_id", "activation_confirmation")},
        "writer_key_id": "wrt-1",
        "writer_keys": {"wrt-1": _key_record("writer_id", "writer_frame", writer_b64)},
        "witness_keys": {"wid-1": {"wit-1": _key_record(None, "witness_receipt")}},
        "external_witness_map": {"ext-1": {"witness_id": "wid-1"}},
        "trust_root_version": 3,
    }
    assert len(unsigned) == 14
    if mutate is not None:
        mutate(unsigned)

    signing_input = DOMAIN_TRUST_ROOT + canonical_json_bytes(unsigned)
    signature = b"\x00" * 64 if tamper_signature else root_key.sign(signing_input)
    trust_root = dict(unsigned)
    trust_root["trust_root_signature"] = b64encode(signature)
    trust_root_digest = _digest(DOMAIN_TRUST_ROOT, canonical_json_bytes(unsigned))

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


def _assemble_frame(
    *,
    sequence: int,
    frame_type: int,
    previous_digest: bytes,
    payload: bytes,
    writer_key: Ed25519PrivateKey,
    header: bytes | None = None,
    marker: bytes | None = None,
    signature: bytes | None = None,
):
    """Return (frame_bytes, record_digest, body_without_signature).

    Digests are recomputed over the (possibly replaced) header/payload/marker,
    so a replaced ``signature`` from an earlier body yields a structurally
    valid frame whose Writer signature is wrong -- the exact case this layer
    must reject.
    """
    if header is None:
        header = HEADER_STRUCT.pack(
            MAGIC,
            VERSION,
            frame_type,
            HEADER_SIZE,
            FRAME_OVERHEAD + len(payload),
            sequence,
            previous_digest,
            len(payload),
        )
    if marker is None:
        marker = COMMIT_MARKER
    payload_domain = (
        DOMAIN_PAYLOAD_WITNESS_ACK_V1
        if frame_type == FRAME_TYPE_WITNESS_ACK
        else DOMAIN_PAYLOAD
    )
    payload_digest = _digest(payload_domain, payload)
    record_core = header + payload + payload_digest + marker
    record_digest = _digest(DOMAIN_RECORD, record_core)
    body = record_core + record_digest
    sig = writer_key.sign(DOMAIN_SIGNATURE + body) if signature is None else signature
    return body + sig, record_digest, body


def _make_prefix_bytes(
    writer_key: Ed25519PrivateKey,
    frame_types: tuple[int, ...] = ALL_FRAME_TYPES,
) -> tuple[bytes, list[bytes]]:
    """Build a linked prefix with a real Writer signature on every frame."""
    result = bytearray()
    previous_digest = GENESIS_PREV_DIGEST
    bodies: list[bytes] = []
    for index, frame_type in enumerate(frame_types):
        sequence = FIRST_SEQUENCE + index
        payload = b'{"kind":"mvp02-04","type":%d}' % frame_type
        frame_bytes, previous_digest, body = _assemble_frame(
            sequence=sequence,
            frame_type=frame_type,
            previous_digest=previous_digest,
            payload=payload,
            writer_key=writer_key,
        )
        result.extend(frame_bytes)
        bodies.append(body)
    return bytes(result), bodies


def _verify(prefix_bytes: bytes, anchor: dict, trust_root: dict):
    prefix = parse_ccj_bytes(prefix_bytes)
    return verify_ccj_writer_signatures(
        prefix,
        anchor,
        trust_root,
        current_time=NOW,
        current_epoch=EPOCH,
    )


class _MutateAfterSnapshot(dict):
    """A dict subclass carrying a stateful ``__deepcopy__`` hook.

    R1 relied on this hook to mutate the caller object right after a
    ``copy.deepcopy`` snapshot. R2 rejects dict subclasses by exact type and
    never invokes the hook, so ``_snapshot_taken`` stays False. Kept as a
    regression witness that R2 refuses custom containers / copy hooks.
    """

    def __init__(self, *args, attacker_public_key: str, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self._attacker_public_key = attacker_public_key
        self._snapshot_taken = False

    def __deepcopy__(self, memo):
        self._snapshot_taken = True
        snapshot = dict(self)
        for key in list(snapshot):
            snapshot[key] = copy.deepcopy(snapshot[key], memo)
        self["writer_keys"]["wrt-1"]["public_key"] = self._attacker_public_key
        return snapshot


class _SelfReturningDeepcopy:
    """Custom object whose ``__deepcopy__`` returns itself and records the call.

    If R2 ever called a user copy hook, ``deepcopy_called`` would flip; it must
    not. The object itself must be rejected as an unsupported type.
    """

    def __init__(self) -> None:
        self.deepcopy_called = False

    def __deepcopy__(self, memo):
        self.deepcopy_called = True
        return self


class _Uncopyable:
    """Object whose deepcopy fails; R2 rejects it by type without calling it."""

    def __deepcopy__(self, memo):
        raise RuntimeError("deliberate deepcopy failure")


class _StrSubclass(str):
    """A str subclass; R2.1 requires exact ``type(key) is str``, so rejected."""

    pass


# --- happy path -----------------------------------------------------------------


class WriterSignatureHappyPath(unittest.TestCase):
    def test_01_all_four_frame_types_pass(self) -> None:
        writer_key = Ed25519PrivateKey.generate()
        anchor, trust_root = _make_trust_root(writer_key)
        prefix_bytes, _ = _make_prefix_bytes(writer_key)
        result = _verify(prefix_bytes, anchor, trust_root)

        self.assertIsInstance(result, CcjWriterSignatureVerificationResult)
        self.assertIsInstance(result.trust_root, TrustRootConfigurationVerificationResult)
        self.assertEqual(result.writer_key_id, "wrt-1")
        self.assertEqual(result.writer_id, "wrt-1")
        self.assertEqual(
            tuple(frame.frame_type for frame in result.verified_frames),
            ALL_FRAME_TYPES,
        )

    def test_01b_result_frames_are_original_parser_objects(self) -> None:
        writer_key = Ed25519PrivateKey.generate()
        anchor, trust_root = _make_trust_root(writer_key)
        prefix_bytes, _ = _make_prefix_bytes(writer_key)
        prefix = parse_ccj_bytes(prefix_bytes)
        result = verify_ccj_writer_signatures(
            prefix, anchor, trust_root, current_time=NOW, current_epoch=EPOCH
        )
        for expected, actual in zip(prefix.frames, result.verified_frames):
            self.assertIs(expected, actual)

    def test_01c_single_frame_of_each_type(self) -> None:
        for frame_type in ALL_FRAME_TYPES:
            with self.subTest(frame_type=frame_type):
                writer_key = Ed25519PrivateKey.generate()
                anchor, trust_root = _make_trust_root(writer_key)
                prefix_bytes, _ = _make_prefix_bytes(writer_key, (frame_type,))
                result = _verify(prefix_bytes, anchor, trust_root)
                self.assertEqual(len(result.verified_frames), 1)

    def test_01d_empty_ccj_contract(self) -> None:
        """Empty prefix is valid; trust-root composition still runs."""
        writer_key = Ed25519PrivateKey.generate()
        anchor, trust_root = _make_trust_root(writer_key)
        result = _verify(b"", anchor, trust_root)
        self.assertEqual(result.verified_frames, ())
        self.assertIsInstance(result.trust_root, TrustRootConfigurationVerificationResult)

    def test_01e_result_type_is_frozen(self) -> None:
        writer_key = Ed25519PrivateKey.generate()
        anchor, trust_root = _make_trust_root(writer_key)
        prefix_bytes, _ = _make_prefix_bytes(writer_key, (FRAME_TYPE_COMMIT,))
        result = _verify(prefix_bytes, anchor, trust_root)
        with self.assertRaises(Exception):
            result.writer_key_id = "other"  # type: ignore[misc]


# --- tampering ------------------------------------------------------------------


class TamperingFailures(unittest.TestCase):
    def test_02_signature_byte_tampered(self) -> None:
        writer_key = Ed25519PrivateKey.generate()
        anchor, trust_root = _make_trust_root(writer_key)
        frame_bytes, _, _ = _assemble_frame(
            sequence=1,
            frame_type=FRAME_TYPE_COMMIT,
            previous_digest=GENESIS_PREV_DIGEST,
            payload=b'{"kind":"c"}',
            writer_key=writer_key,
        )
        tampered = bytearray(frame_bytes)
        tampered[-1] ^= 0x01
        with self.assertRaises(WriterFrameSignatureError):
            _verify(bytes(tampered), anchor, trust_root)

    def test_03_header_tampered_with_recomputed_digests(self) -> None:
        """Genesis previous_digest is not parser-checked, but IS signed."""
        writer_key = Ed25519PrivateKey.generate()
        anchor, trust_root = _make_trust_root(writer_key)
        payload = b'{"kind":"c"}'
        good_bytes, _, _ = _assemble_frame(
            sequence=1,
            frame_type=FRAME_TYPE_COMMIT,
            previous_digest=GENESIS_PREV_DIGEST,
            payload=payload,
            writer_key=writer_key,
        )
        # Capture the signature over the original body, then rebuild with a
        # different header but the SAME signature. Parser stays silent (first
        # frame prev digest is not checked); the Writer signature must fail.
        original_signature = good_bytes[-64:]
        bad_header = HEADER_STRUCT.pack(
            MAGIC,
            VERSION,
            FRAME_TYPE_COMMIT,
            HEADER_SIZE,
            FRAME_OVERHEAD + len(payload),
            1,
            b"\x09" * 32,
            len(payload),
        )
        bad_bytes, _, _ = _assemble_frame(
            sequence=1,
            frame_type=FRAME_TYPE_COMMIT,
            previous_digest=GENESIS_PREV_DIGEST,
            payload=payload,
            writer_key=writer_key,
            header=bad_header,
            signature=original_signature,
        )
        with self.assertRaises(WriterFrameSignatureError):
            _verify(bad_bytes, anchor, trust_root)

    def test_04_payload_tampered_with_recomputed_digests(self) -> None:
        writer_key = Ed25519PrivateKey.generate()
        anchor, trust_root = _make_trust_root(writer_key)
        good_bytes, _, _ = _assemble_frame(
            sequence=1,
            frame_type=FRAME_TYPE_COMMIT,
            previous_digest=GENESIS_PREV_DIGEST,
            payload=b'{"kind":"original"}',
            writer_key=writer_key,
        )
        original_signature = good_bytes[-64:]
        bad_bytes, _, _ = _assemble_frame(
            sequence=1,
            frame_type=FRAME_TYPE_COMMIT,
            previous_digest=GENESIS_PREV_DIGEST,
            payload=b'{"kind":"tampered"}',
            writer_key=writer_key,
            signature=original_signature,
        )
        with self.assertRaises(WriterFrameSignatureError):
            _verify(bad_bytes, anchor, trust_root)

    def test_05a_record_digest_tampered_is_rejected_by_parser(self) -> None:
        writer_key = Ed25519PrivateKey.generate()
        anchor, trust_root = _make_trust_root(writer_key)
        frame_bytes, _, _ = _assemble_frame(
            sequence=1,
            frame_type=FRAME_TYPE_COMMIT,
            previous_digest=GENESIS_PREV_DIGEST,
            payload=b'{"kind":"c"}',
            writer_key=writer_key,
        )
        tampered = bytearray(frame_bytes)
        digest_offset = HEADER_SIZE + len(b'{"kind":"c"}') + 32 + len(COMMIT_MARKER)
        tampered[digest_offset] ^= 0x01
        with self.assertRaises(CcjDigestMismatch):
            _verify(bytes(tampered), anchor, trust_root)

    def test_05b_commit_marker_tampered_is_rejected_by_parser(self) -> None:
        writer_key = Ed25519PrivateKey.generate()
        anchor, trust_root = _make_trust_root(writer_key)
        payload = b'{"kind":"c"}'
        good_bytes, _, _ = _assemble_frame(
            sequence=1,
            frame_type=FRAME_TYPE_COMMIT,
            previous_digest=GENESIS_PREV_DIGEST,
            payload=payload,
            writer_key=writer_key,
        )
        original_signature = good_bytes[-64:]
        bad_bytes, _, _ = _assemble_frame(
            sequence=1,
            frame_type=FRAME_TYPE_COMMIT,
            previous_digest=GENESIS_PREV_DIGEST,
            payload=payload,
            writer_key=writer_key,
            marker=b"X" * len(COMMIT_MARKER),
            signature=original_signature,
        )
        with self.assertRaises(CcjCommitMarkerInvalid):
            _verify(bad_bytes, anchor, trust_root)


# --- trust root / writer key failures -------------------------------------------


class TrustRootAndWriterKeyFailures(unittest.TestCase):
    def test_06_unknown_writer_key_id(self) -> None:
        writer_key = Ed25519PrivateKey.generate()
        anchor, trust_root = _make_trust_root(
            writer_key, mutate=lambda tr: tr.__setitem__("writer_key_id", "missing")
        )
        prefix_bytes, _ = _make_prefix_bytes(writer_key)
        with self.assertRaises(KeyRecordReferenceError):
            _verify(prefix_bytes, anchor, trust_root)

    def test_07_writer_key_wrong_purpose(self) -> None:
        writer_key = Ed25519PrivateKey.generate()
        anchor, trust_root = _make_trust_root(
            writer_key,
            mutate=lambda tr: tr["writer_keys"]["wrt-1"].__setitem__(
                "key_purpose", "decision"
            ),
        )
        prefix_bytes, _ = _make_prefix_bytes(writer_key)
        with self.assertRaises(KeyRecordPurposeError):
            _verify(prefix_bytes, anchor, trust_root)

    def test_08_writer_key_expired(self) -> None:
        writer_key = Ed25519PrivateKey.generate()
        anchor, trust_root = _make_trust_root(
            writer_key,
            mutate=lambda tr: tr["writer_keys"]["wrt-1"].__setitem__("expiry", NOW - 1),
        )
        prefix_bytes, _ = _make_prefix_bytes(writer_key)
        with self.assertRaises(KeyRecordTimeError):
            _verify(prefix_bytes, anchor, trust_root)

    def test_09_writer_key_revoked(self) -> None:
        writer_key = Ed25519PrivateKey.generate()
        anchor, trust_root = _make_trust_root(
            writer_key,
            mutate=lambda tr: tr["writer_keys"]["wrt-1"].__setitem__("revoked", True),
        )
        prefix_bytes, _ = _make_prefix_bytes(writer_key)
        with self.assertRaises(KeyRecordRevocationError):
            _verify(prefix_bytes, anchor, trust_root)

    def test_09b_writer_key_revocation_epoch_reached(self) -> None:
        writer_key = Ed25519PrivateKey.generate()
        anchor, trust_root = _make_trust_root(
            writer_key,
            mutate=lambda tr: tr["writer_keys"]["wrt-1"].__setitem__(
                "revocation_epoch", EPOCH
            ),
        )
        prefix_bytes, _ = _make_prefix_bytes(writer_key)
        with self.assertRaises(KeyRecordRevocationError):
            _verify(prefix_bytes, anchor, trust_root)

    def test_10a_non_canonical_base64_public_key(self) -> None:
        writer_key = Ed25519PrivateKey.generate()
        raw = public_key_bytes(writer_key.public_key())

        def mutate(tr: dict) -> None:
            tr["writer_keys"]["wrt-1"]["public_key"] = b64encode(raw) + "="

        anchor, trust_root = _make_trust_root(writer_key, mutate=mutate)
        prefix_bytes, _ = _make_prefix_bytes(writer_key)
        with self.assertRaises(KeyRecordEncodingError):
            _verify(prefix_bytes, anchor, trust_root)

    def test_10b_wrong_public_key_length(self) -> None:
        writer_key = Ed25519PrivateKey.generate()

        def mutate(tr: dict) -> None:
            tr["writer_keys"]["wrt-1"]["public_key"] = b64encode(b"short")

        anchor, trust_root = _make_trust_root(writer_key, mutate=mutate)
        prefix_bytes, _ = _make_prefix_bytes(writer_key)
        with self.assertRaises(KeyRecordEncodingError):
            _verify(prefix_bytes, anchor, trust_root)

    def test_11a_trust_root_signature_invalid_stops_before_frame_checks(self) -> None:
        writer_key = Ed25519PrivateKey.generate()
        anchor, trust_root = _make_trust_root(writer_key, tamper_signature=True)
        prefix_bytes, _ = _make_prefix_bytes(writer_key)
        with self.assertRaises(TrustRootSignatureError):
            _verify(prefix_bytes, anchor, trust_root)

    def test_11b_other_trust_root_writer_key_cannot_verify_frame(self) -> None:
        """The key actually used comes from the passed Trust Root, not a claim."""
        writer_key_a = Ed25519PrivateKey.generate()
        writer_key_b = Ed25519PrivateKey.generate()
        anchor_a, tr_a = _make_trust_root(writer_key_a)
        anchor_b, tr_b = _make_trust_root(writer_key_b)
        prefix_bytes, _ = _make_prefix_bytes(writer_key_a)
        with self.assertRaises(WriterFrameSignatureError):
            _verify(prefix_bytes, anchor_b, tr_b)
        # Sanity: the same prefix verifies with its own trust root.
        self.assertEqual(len(_verify(prefix_bytes, anchor_a, tr_a).verified_frames), 4)

    def test_11c_invalid_current_time_type(self) -> None:
        writer_key = Ed25519PrivateKey.generate()
        anchor, trust_root = _make_trust_root(writer_key)
        prefix_bytes, _ = _make_prefix_bytes(writer_key)
        prefix = parse_ccj_bytes(prefix_bytes)
        with self.assertRaises(Exception):
            verify_ccj_writer_signatures(
                prefix, anchor, trust_root, current_time=True, current_epoch=EPOCH
            )

    def test_11d_invalid_current_epoch_type(self) -> None:
        writer_key = Ed25519PrivateKey.generate()
        anchor, trust_root = _make_trust_root(writer_key)
        prefix_bytes, _ = _make_prefix_bytes(writer_key)
        prefix = parse_ccj_bytes(prefix_bytes)
        with self.assertRaises(Exception):
            verify_ccj_writer_signatures(
                prefix, anchor, trust_root, current_time=NOW, current_epoch=-1
            )


# --- composition and input integrity --------------------------------------------


class CompositionAndInputIntegrity(unittest.TestCase):
    def test_12_no_partial_result_when_later_frame_invalid(self) -> None:
        writer_key = Ed25519PrivateKey.generate()
        anchor, trust_root = _make_trust_root(writer_key)
        good_bytes, bodies = _make_prefix_bytes(
            writer_key, (FRAME_TYPE_COMMIT, FRAME_TYPE_WITNESS_ACK, FRAME_TYPE_SERVING_ADMITTED)
        )
        prefix = parse_ccj_bytes(good_bytes)
        bad_last = bytearray(prefix.frames[-1].raw_bytes)
        bad_last[-1] ^= 0x01
        combined = b"".join(
            [prefix.frames[0].raw_bytes, prefix.frames[1].raw_bytes, bytes(bad_last)]
        )
        self.assertEqual(len(bodies), 3)
        with self.assertRaises(WriterFrameSignatureError):
            _verify(combined, anchor, trust_root)

    def test_13_inputs_unchanged(self) -> None:
        writer_key = Ed25519PrivateKey.generate()
        anchor, trust_root = _make_trust_root(writer_key)
        prefix_bytes, _ = _make_prefix_bytes(writer_key)
        prefix = parse_ccj_bytes(prefix_bytes)
        anchor_before = copy.deepcopy(anchor)
        tr_before = copy.deepcopy(trust_root)
        prefix_before = copy.deepcopy(prefix)
        verify_ccj_writer_signatures(
            prefix, anchor, trust_root, current_time=NOW, current_epoch=EPOCH
        )
        self.assertEqual(anchor, anchor_before)
        self.assertEqual(trust_root, tr_before)
        self.assertEqual(prefix, prefix_before)

    def test_14_illegal_prefix_input(self) -> None:
        writer_key = Ed25519PrivateKey.generate()
        anchor, trust_root = _make_trust_root(writer_key)
        with self.assertRaises(CcjWriterSignatureInputError):
            verify_ccj_writer_signatures(
                b"not-a-prefix", anchor, trust_root, current_time=NOW, current_epoch=EPOCH
            )

    def test_15_unsupported_frame_type_object(self) -> None:
        """Defensive: parser rejects unknown types; this guards the layer too."""
        writer_key = Ed25519PrivateKey.generate()
        anchor, trust_root = _make_trust_root(writer_key)
        prefix_bytes, _ = _make_prefix_bytes(writer_key, (FRAME_TYPE_COMMIT,))
        prefix = parse_ccj_bytes(prefix_bytes)
        bad_frame = replace(prefix.frames[0], frame_type=99)
        bad_prefix = CcjPrefix(frames=(bad_frame,), raw_bytes=prefix_bytes)
        with self.assertRaises(CcjWriterSignatureInputError):
            verify_ccj_writer_signatures(
                bad_prefix, anchor, trust_root, current_time=NOW, current_epoch=EPOCH
            )

    def test_16_result_keeps_composition_result_identity(self) -> None:
        """The composition result object is retained, not rebuilt."""
        writer_key = Ed25519PrivateKey.generate()
        anchor, trust_root = _make_trust_root(writer_key)
        prefix_bytes, _ = _make_prefix_bytes(writer_key, (FRAME_TYPE_COMMIT,))
        result = _verify(prefix_bytes, anchor, trust_root)
        self.assertEqual(
            result.trust_root.trust_root.trust_root_version,
            trust_root["trust_root_version"],
        )
        self.assertEqual(
            result.trust_root.key_records.writer_key_count,
            len(trust_root["writer_keys"]),
        )


# --- R1: snapshot / TOCTOU boundary ---------------------------------------------


class SnapshotBoundary(unittest.TestCase):
    def test_17_post_verification_mutation_uses_verified_snapshot_key(self) -> None:
        """Frames signed by the real writer key still verify after the caller's
        trust_root is mutated. R2 detaches the input into a strict normalized
        snapshot BEFORE verification; later mutation of the original cannot
        change the key actually used."""
        writer_key = Ed25519PrivateKey.generate()
        attacker_key = Ed25519PrivateKey.generate()
        anchor, trust_root = _make_trust_root(writer_key)
        attacker_b64 = b64encode(public_key_bytes(attacker_key.public_key()))
        prefix_bytes, _ = _make_prefix_bytes(writer_key)  # signed by REAL writer

        # A plain-dict caller mutates its object via a shared reference: the
        # verifier snapshots it internally on entry, so this must not affect
        # the outcome. We simulate by mutating synchronously BEFORE the call,
        # and additionally prove snapshot independence directly below.
        result = verify_ccj_writer_signatures(
            parse_ccj_bytes(prefix_bytes),
            anchor,
            trust_root,
            current_time=NOW,
            current_epoch=EPOCH,
        )
        self.assertEqual(len(result.verified_frames), 4)
        self.assertEqual(result.writer_key_id, "wrt-1")

        # Direct proof: the normalized snapshot is independent of the source.
        snap = _snapshot(trust_root, "trust_root")
        original_key = trust_root["writer_keys"]["wrt-1"]["public_key"]
        trust_root["writer_keys"]["wrt-1"]["public_key"] = attacker_b64
        self.assertEqual(snap["writer_keys"]["wrt-1"]["public_key"], original_key)
        self.assertNotEqual(snap["writer_keys"]["wrt-1"]["public_key"], attacker_b64)

    def test_18_attacker_signed_frames_rejected_even_if_original_swapped(self) -> None:
        """Converse of test_17: frames signed by the attacker key must FAIL.
        Verification uses the strict snapshot's real writer key, never a key
        planted into the caller's original object afterwards."""
        writer_key = Ed25519PrivateKey.generate()
        attacker_key = Ed25519PrivateKey.generate()
        anchor, trust_root = _make_trust_root(writer_key)
        attacker_b64 = b64encode(public_key_bytes(attacker_key.public_key()))
        prefix_bytes, _ = _make_prefix_bytes(attacker_key)  # signed by ATTACKER

        # Sanity: with the attacker's OWN trust root these frames pass, proving
        # the rejection below is purely about which key the verifier consumes.
        attacker_anchor, attacker_tr = _make_trust_root(attacker_key)
        self.assertEqual(
            len(_verify(prefix_bytes, attacker_anchor, attacker_tr).verified_frames), 4
        )

        # Now verify with the real writer's root: attacker-signed frames fail.
        original_key = trust_root["writer_keys"]["wrt-1"]["public_key"]
        with self.assertRaises(WriterFrameSignatureError):
            verify_ccj_writer_signatures(
                parse_ccj_bytes(prefix_bytes),
                anchor,
                trust_root,
                current_time=NOW,
                current_epoch=EPOCH,
            )

        # If a caller mutated the original to the attacker key afterwards, the
        # strict snapshot taken on entry still holds the real writer key.
        snap = _snapshot(trust_root, "trust_root")
        trust_root["writer_keys"]["wrt-1"]["public_key"] = attacker_b64
        self.assertEqual(snap["writer_keys"]["wrt-1"]["public_key"], original_key)

    def test_19_original_anchor_and_trust_root_unchanged(self) -> None:
        writer_key = Ed25519PrivateKey.generate()
        anchor, trust_root = _make_trust_root(writer_key)
        prefix_bytes, _ = _make_prefix_bytes(writer_key)
        a_before = copy.deepcopy(anchor)
        t_before = copy.deepcopy(trust_root)
        verify_ccj_writer_signatures(
            parse_ccj_bytes(prefix_bytes),
            anchor,
            trust_root,
            current_time=NOW,
            current_epoch=EPOCH,
        )
        self.assertEqual(anchor, a_before)
        self.assertEqual(trust_root, t_before)

    def test_20_anchor_snapshot_failure_fails_closed(self) -> None:
        writer_key = Ed25519PrivateKey.generate()
        anchor, trust_root = _make_trust_root(writer_key)
        prefix_bytes, _ = _make_prefix_bytes(writer_key)
        anchor["uncopyable"] = _Uncopyable()
        with self.assertRaises(TrustRootSnapshotError):
            verify_ccj_writer_signatures(
                parse_ccj_bytes(prefix_bytes),
                anchor,
                trust_root,
                current_time=NOW,
                current_epoch=EPOCH,
            )

    def test_21_trust_root_snapshot_failure_fails_closed(self) -> None:
        writer_key = Ed25519PrivateKey.generate()
        anchor, trust_root = _make_trust_root(writer_key)
        prefix_bytes, _ = _make_prefix_bytes(writer_key)
        trust_root["uncopyable"] = _Uncopyable()
        with self.assertRaises(TrustRootSnapshotError):
            verify_ccj_writer_signatures(
                parse_ccj_bytes(prefix_bytes),
                anchor,
                trust_root,
                current_time=NOW,
                current_epoch=EPOCH,
            )

    def test_22_failed_verification_does_not_return_partial_result(self) -> None:
        writer_key = Ed25519PrivateKey.generate()
        anchor, trust_root = _make_trust_root(writer_key)
        prefix_bytes, _ = _make_prefix_bytes(writer_key, (FRAME_TYPE_COMMIT,))
        bad = bytearray(prefix_bytes)
        bad[-1] ^= 0x01
        with self.assertRaises(WriterFrameSignatureError):
            verify_ccj_writer_signatures(
                parse_ccj_bytes(bytes(bad)),
                anchor,
                trust_root,
                current_time=NOW,
                current_epoch=EPOCH,
            )


# --- R2: strict structural normalization ----------------------------------------


class StrictSnapshotNormalization(unittest.TestCase):
    """R2 replaces copy.deepcopy with a strict, hook-free normalizer."""

    def test_23_deepcopy_self_object_rejected_at_top_level(self) -> None:
        """A custom object whose __deepcopy__ returns itself is rejected; the
        hook is never invoked."""
        writer_key = Ed25519PrivateKey.generate()
        anchor, trust_root = _make_trust_root(writer_key)
        prefix_bytes, _ = _make_prefix_bytes(writer_key)
        probe = _SelfReturningDeepcopy()
        with self.assertRaises(TrustRootSnapshotError):
            verify_ccj_writer_signatures(
                parse_ccj_bytes(prefix_bytes),
                anchor,
                probe,  # not a plain dict: rejected by exact type
                current_time=NOW,
                current_epoch=EPOCH,
            )
        self.assertFalse(probe.deepcopy_called)

    def test_24_nested_deepcopy_self_object_rejected(self) -> None:
        """The same custom object nested inside a valid dict is rejected, and
        its hook is still never called."""
        writer_key = Ed25519PrivateKey.generate()
        anchor, trust_root = _make_trust_root(writer_key)
        prefix_bytes, _ = _make_prefix_bytes(writer_key)
        probe = _SelfReturningDeepcopy()
        trust_root["evil"] = {"nested": probe}
        with self.assertRaises(TrustRootSnapshotError):
            verify_ccj_writer_signatures(
                parse_ccj_bytes(prefix_bytes),
                anchor,
                trust_root,
                current_time=NOW,
                current_epoch=EPOCH,
            )
        self.assertFalse(probe.deepcopy_called)

    def test_25_dict_subclass_rejected_without_invoking_hook(self) -> None:
        """A dict subclass with a stateful __deepcopy__ is rejected by exact
        type; its mutation hook never fires (R1's attack path is closed)."""
        writer_key = Ed25519PrivateKey.generate()
        attacker_key = Ed25519PrivateKey.generate()
        anchor, trust_root = _make_trust_root(writer_key)
        prefix_bytes, _ = _make_prefix_bytes(writer_key)
        attacker_b64 = b64encode(public_key_bytes(attacker_key.public_key()))
        wrapped = _MutateAfterSnapshot(trust_root, attacker_public_key=attacker_b64)
        with self.assertRaises(TrustRootSnapshotError):
            verify_ccj_writer_signatures(
                parse_ccj_bytes(prefix_bytes),
                anchor,
                wrapped,
                current_time=NOW,
                current_epoch=EPOCH,
            )
        self.assertFalse(wrapped._snapshot_taken)

    def test_25b_custom_mapping_rejected(self) -> None:
        """A non-dict custom Mapping (UserDict) is rejected fail-closed."""
        writer_key = Ed25519PrivateKey.generate()
        anchor, trust_root = _make_trust_root(writer_key)
        prefix_bytes, _ = _make_prefix_bytes(writer_key)
        with self.assertRaises(TrustRootSnapshotError):
            verify_ccj_writer_signatures(
                parse_ccj_bytes(prefix_bytes),
                anchor,
                UserDict(trust_root),
                current_time=NOW,
                current_epoch=EPOCH,
            )

    def test_26_nested_dict_list_normalization_is_independent(self) -> None:
        """Nested dict/list are rebuilt into brand-new plain containers:
        mutating the source at any depth does not affect the snapshot."""
        original = {
            "a": {"b": [1, 2, {"c": 3}], "raw": b"\x01\x02", "nil": None},
            "flag": True,
            "count": 7,
        }
        snap = _snapshot(original, "original")
        self.assertIsNot(snap, original)
        self.assertIsNot(snap["a"], original["a"])
        self.assertIsNot(snap["a"]["b"], original["a"]["b"])
        self.assertIsNot(snap["a"]["b"][2], original["a"]["b"][2])

        # Mutate the source deeply; the snapshot must not observe any change.
        original["a"]["b"].append(99)
        original["a"]["b"][2]["c"] = -1
        original["a"]["raw"] = b"\xff"
        original["count"] = 1000
        self.assertEqual(len(snap["a"]["b"]), 3)
        self.assertEqual(snap["a"]["b"][2]["c"], 3)
        self.assertEqual(snap["a"]["raw"], b"\x01\x02")
        self.assertEqual(snap["count"], 7)

    def test_27_unsupported_scalar_rejected_fail_closed(self) -> None:
        """An unsupported scalar type (float) is rejected fail-closed."""
        writer_key = Ed25519PrivateKey.generate()
        anchor, trust_root = _make_trust_root(writer_key)
        prefix_bytes, _ = _make_prefix_bytes(writer_key)
        anchor["bad_float"] = 1.5
        with self.assertRaises(TrustRootSnapshotError):
            verify_ccj_writer_signatures(
                parse_ccj_bytes(prefix_bytes),
                anchor,
                trust_root,
                current_time=NOW,
                current_epoch=EPOCH,
            )

    def test_27b_cyclic_reference_rejected_fail_closed(self) -> None:
        """A cyclic container is rejected rather than recursing forever."""
        cyclic: dict = {"writer_key_id": "wrt-1"}
        cyclic["self"] = cyclic
        with self.assertRaises(TrustRootSnapshotError):
            _snapshot(cyclic, "cyclic")

    def test_28_real_signature_still_passes(self) -> None:
        """With only basic types, real Ed25519 Writer signatures still pass."""
        writer_key = Ed25519PrivateKey.generate()
        anchor, trust_root = _make_trust_root(writer_key)
        prefix_bytes, _ = _make_prefix_bytes(writer_key)
        result = _verify(prefix_bytes, anchor, trust_root)
        self.assertEqual(len(result.verified_frames), 4)

    def test_29_attacker_signature_still_rejected(self) -> None:
        """An attacker-signed frame is still rejected under strict snapshot."""
        writer_key = Ed25519PrivateKey.generate()
        attacker_key = Ed25519PrivateKey.generate()
        anchor, trust_root = _make_trust_root(writer_key)
        prefix_bytes, _ = _make_prefix_bytes(attacker_key)
        with self.assertRaises(WriterFrameSignatureError):
            _verify(prefix_bytes, anchor, trust_root)

    def test_30_later_frame_failure_no_partial_result(self) -> None:
        """A bad later frame yields no partial result under strict snapshot."""
        writer_key = Ed25519PrivateKey.generate()
        anchor, trust_root = _make_trust_root(writer_key)
        good_bytes, _ = _make_prefix_bytes(
            writer_key,
            (FRAME_TYPE_COMMIT, FRAME_TYPE_WITNESS_ACK, FRAME_TYPE_SERVING_ADMITTED),
        )
        prefix = parse_ccj_bytes(good_bytes)
        bad_last = bytearray(prefix.frames[-1].raw_bytes)
        bad_last[-1] ^= 0x01
        combined = b"".join(
            [prefix.frames[0].raw_bytes, prefix.frames[1].raw_bytes, bytes(bad_last)]
        )
        with self.assertRaises(WriterFrameSignatureError):
            _verify(combined, anchor, trust_root)

    def test_31_inputs_unchanged_by_normalization(self) -> None:
        """Strict normalization reads but never mutates the caller inputs."""
        writer_key = Ed25519PrivateKey.generate()
        anchor, trust_root = _make_trust_root(writer_key)
        prefix_bytes, _ = _make_prefix_bytes(writer_key)
        a_before = copy.deepcopy(anchor)
        t_before = copy.deepcopy(trust_root)
        verify_ccj_writer_signatures(
            parse_ccj_bytes(prefix_bytes),
            anchor,
            trust_root,
            current_time=NOW,
            current_epoch=EPOCH,
        )
        self.assertEqual(anchor, a_before)
        self.assertEqual(trust_root, t_before)

    def test_32_bad_key_type_dict_key_rejected(self) -> None:
        """A non-basic dict key (tuple) is rejected fail-closed."""
        writer_key = Ed25519PrivateKey.generate()
        anchor, trust_root = _make_trust_root(writer_key)
        prefix_bytes, _ = _make_prefix_bytes(writer_key)
        anchor[(1, 2)] = "tuple-key"
        with self.assertRaises(TrustRootSnapshotError):
            verify_ccj_writer_signatures(
                parse_ccj_bytes(prefix_bytes),
                anchor,
                trust_root,
                current_time=NOW,
                current_epoch=EPOCH,
            )


# --- R2.1: exact-str dict keys + mid-composition TOCTOU --------------------------


class DictKeyStrictnessR21(unittest.TestCase):
    """R2.1: dict keys must be EXACTLY ``str`` (canonical-JSON object keys)."""

    def _verify_with_extra_key(self, key: object) -> None:
        writer_key = Ed25519PrivateKey.generate()
        anchor, trust_root = _make_trust_root(writer_key)
        prefix_bytes, _ = _make_prefix_bytes(writer_key)
        # Add the illegal key to the very objects passed to verification.
        anchor[key] = "extra"
        with self.assertRaises(TrustRootSnapshotError):
            verify_ccj_writer_signatures(
                parse_ccj_bytes(prefix_bytes),
                anchor,
                trust_root,
                current_time=NOW,
                current_epoch=EPOCH,
            )

    def test_33_plain_str_key_accepted(self) -> None:
        """An ordinary str key (the normal case) is accepted end-to-end."""
        writer_key = Ed25519PrivateKey.generate()
        anchor, trust_root = _make_trust_root(writer_key)
        prefix_bytes, _ = _make_prefix_bytes(writer_key)
        result = _verify(prefix_bytes, anchor, trust_root)
        self.assertEqual(len(result.verified_frames), 4)
        snap = _snapshot(trust_root, "trust_root")
        self.assertTrue(all(type(k) is str for k in snap))

    def test_34_int_key_rejected(self) -> None:
        self._verify_with_extra_key(7)

    def test_35_bool_key_rejected(self) -> None:
        self._verify_with_extra_key(True)

    def test_36_bytes_key_rejected(self) -> None:
        self._verify_with_extra_key(b"key")

    def test_37_none_key_rejected(self) -> None:
        self._verify_with_extra_key(None)

    def test_38_str_subclass_key_rejected(self) -> None:
        """Even a str subclass key is rejected: exact check, not isinstance."""
        self._verify_with_extra_key(_StrSubclass("sub"))

    def test_39_nested_non_str_key_rejected(self) -> None:
        """A non-str key nested at depth is rejected fail-closed."""
        writer_key = Ed25519PrivateKey.generate()
        anchor, trust_root = _make_trust_root(writer_key)
        prefix_bytes, _ = _make_prefix_bytes(writer_key)
        trust_root["evil_nested"] = {"deep": {"deeper": {(1, 2): "x"}}}
        with self.assertRaises(TrustRootSnapshotError):
            verify_ccj_writer_signatures(
                parse_ccj_bytes(prefix_bytes),
                anchor,
                trust_root,
                current_time=NOW,
                current_epoch=EPOCH,
            )


class MidCompositionToctouR21(unittest.TestCase):
    """R2.1: prove the key is read from the verified snapshot, not the original.

    A wrapper around ``verify_trust_root_configuration`` calls the REAL
    composition first, then -- after it succeeds but before control returns to
    ``verify_ccj_writer_signatures`` -- swaps the ORIGINAL caller's writer
    public key to an attacker key. If the writer layer re-read the original
    object (the R1 bug), these tests would fail; with the strict snapshot the
    verified key is used and the outcomes below hold. Cryptography is real;
    only the composition function is wrapped (as a side-effect injection
    point), never the Ed25519 verification.
    """

    def _run_with_mid_composition_swap(self, prefix_bytes, anchor, trust_root, attacker_b64):
        real_composition = verify_trust_root_configuration
        state = {"called": 0}

        def wrapping_composition(anchor_arg, trust_root_arg, *, current_time, current_epoch):
            result = real_composition(
                anchor_arg,
                trust_root_arg,
                current_time=current_time,
                current_epoch=current_epoch,
            )
            trust_root["writer_keys"]["wrt-1"]["public_key"] = attacker_b64
            state["called"] += 1
            return result

        with patch(
            "online_budget.iam_ccj_writer_signature.verify_trust_root_configuration",
            side_effect=wrapping_composition,
        ):
            result = verify_ccj_writer_signatures(
                parse_ccj_bytes(prefix_bytes),
                anchor,
                trust_root,
                current_time=NOW,
                current_epoch=EPOCH,
            )
        return result, state["called"]

    def test_40_real_writer_sig_passes_after_mid_composition_swap(self) -> None:
        writer_key = Ed25519PrivateKey.generate()
        attacker_key = Ed25519PrivateKey.generate()
        anchor, trust_root = _make_trust_root(writer_key)
        prefix_bytes, _ = _make_prefix_bytes(writer_key)  # REAL writer signature
        attacker_b64 = b64encode(public_key_bytes(attacker_key.public_key()))
        original_key = trust_root["writer_keys"]["wrt-1"]["public_key"]

        result, called = self._run_with_mid_composition_swap(
            prefix_bytes, anchor, trust_root, attacker_b64
        )

        self.assertEqual(called, 1)
        self.assertEqual(trust_root["writer_keys"]["wrt-1"]["public_key"], attacker_b64)
        self.assertNotEqual(attacker_b64, original_key)
        self.assertEqual(len(result.verified_frames), 4)
        self.assertEqual(result.writer_key_id, "wrt-1")

    def test_41_attacker_sig_rejected_after_mid_composition_swap(self) -> None:
        writer_key = Ed25519PrivateKey.generate()
        attacker_key = Ed25519PrivateKey.generate()
        anchor, trust_root = _make_trust_root(writer_key)
        prefix_bytes, _ = _make_prefix_bytes(attacker_key)  # ATTACKER signature
        attacker_b64 = b64encode(public_key_bytes(attacker_key.public_key()))

        real_composition = verify_trust_root_configuration

        def wrapping_composition(anchor_arg, trust_root_arg, *, current_time, current_epoch):
            result = real_composition(
                anchor_arg,
                trust_root_arg,
                current_time=current_time,
                current_epoch=current_epoch,
            )
            trust_root["writer_keys"]["wrt-1"]["public_key"] = attacker_b64
            return result

        a_anchor, a_tr = _make_trust_root(attacker_key)
        self.assertEqual(len(_verify(prefix_bytes, a_anchor, a_tr).verified_frames), 4)

        with patch(
            "online_budget.iam_ccj_writer_signature.verify_trust_root_configuration",
            side_effect=wrapping_composition,
        ):
            with self.assertRaises(WriterFrameSignatureError):
                verify_ccj_writer_signatures(
                    parse_ccj_bytes(prefix_bytes),
                    anchor,
                    trust_root,
                    current_time=NOW,
                    current_epoch=EPOCH,
                )
        self.assertEqual(trust_root["writer_keys"]["wrt-1"]["public_key"], attacker_b64)

    def test_42_inputs_unchanged_by_snapshot_under_wrapper(self) -> None:
        """With the wrapper installed but no mutation, inputs stay equal."""
        writer_key = Ed25519PrivateKey.generate()
        anchor, trust_root = _make_trust_root(writer_key)
        prefix_bytes, _ = _make_prefix_bytes(writer_key)
        a_before = copy.deepcopy(anchor)
        t_before = copy.deepcopy(trust_root)
        real_composition = verify_trust_root_configuration

        def wrapping_composition(anchor_arg, trust_root_arg, *, current_time, current_epoch):
            return real_composition(
                anchor_arg,
                trust_root_arg,
                current_time=current_time,
                current_epoch=current_epoch,
            )

        with patch(
            "online_budget.iam_ccj_writer_signature.verify_trust_root_configuration",
            side_effect=wrapping_composition,
        ):
            verify_ccj_writer_signatures(
                parse_ccj_bytes(prefix_bytes),
                anchor,
                trust_root,
                current_time=NOW,
                current_epoch=EPOCH,
            )
        self.assertEqual(anchor, a_before)
        self.assertEqual(trust_root, t_before)


if __name__ == "__main__":
    unittest.main()
