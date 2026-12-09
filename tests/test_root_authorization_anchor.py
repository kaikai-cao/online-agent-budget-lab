from __future__ import annotations

import json
import struct
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from online_budget.parent_registry import AuthorityKeyPin as ParentAuthorityKeyPin
from online_budget.root_authorization_anchor import (
    ANCHOR_DIGEST_DOMAIN,
    ANCHOR_DOMAIN,
    MAX_ANCHOR_AGE,
    ROOT_ANCHOR_CONFLICT,
    ROOT_ANCHOR_MISMATCH,
    ROOT_ANCHOR_SIGNATURE_INVALID,
    ROOT_ANCHOR_STALE,
    ROOT_ANCHOR_STATE_CORRUPT,
    ROOT_ANCHOR_STATE_WRITE_FAILED,
    ROOT_AUTHORITY_KEY_AMBIGUOUS,
    ROOT_AUTHORITY_KEY_CONFLICT,
    ROOT_AUTHORITY_KEY_EXPIRED,
    ROOT_AUTHORITY_KEY_REUSED,
    ROOT_AUTHORITY_KEY_UNKNOWN,
    RootAuthorizationAnchor,
    RootAuthorizationAnchorError,
    RootAuthorityKeyPin,
    accept_root_anchor,
    decode_root_anchor_wire,
    encode_anchor_signed_bytes,
    encode_anchor_wire,
    load_root_anchor_state,
    root_anchor_digest,
    verify_root_anchor_wire,
)

# Experimental Root opening vector (valid_chain_with_depth(MAX_DEPTH)).
# Produced by the Rust Native Poseidon helper and independently constrained by
# the R1CS gadget in root_authorization_anchor_binding.rs.
ROOT_COMMIT_HEX = "5337d5d0144594f55f9fe649103b638656e697ec9b959a477504031bf46bcec9"
ROOT_COMMIT = bytes.fromhex(ROOT_COMMIT_HEX)

ROOT_ID = "9f8e7d6c-5b4a-4382-9170-6f5e4d3c2b1a"
ROOT_ID_B = "11111111-1111-4111-8111-111111111111"
KEY_ID = "root-authority-2026"
KEY_ID_OLD = "root-authority-2025"
ROOT_SEED = bytes.fromhex("404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f")
OLD_SEED = bytes.fromhex("606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f")
ROOT_PUBLIC = bytes.fromhex("2543b92ff1095511476adc8369db6ddc933665a11978dda1404ee1066ca9559d")

ISSUED_AT = 1700000000
NOT_BEFORE = 1699999900
EXPIRES_AT = 1700003600
NOW = 1700000050

SIGNED_BYTES = bytes.fromhex(
    "50325f355f315f524f4f545f415554484f52495a4154494f4e5f414e43484f525f563100010000002400000039663865376436632d356234612d343338322d393137302d3666356534643363326231615337d5d0144594f55f9fe649103b638656e697ec9b959a477504031bf46bcec913000000726f6f742d617574686f726974792d32303236010000000000000000f15365000000009cf053650000000010ff536500000000"
)
SIGNATURE = bytes.fromhex(
    "2181500389fe330a49c41419efc2ea9cf463a9f9e2ea33169c2b6feaa40461edcc55ba04ab85688f9f4efdc53be97762419d6f2542d3a4d48536f10431cbd30b"
)
WIRE = bytes.fromhex(
    "a700000050325f355f315f524f4f545f415554484f52495a4154494f4e5f414e43484f525f563100010000002400000039663865376436632d356234612d343338322d393137302d3666356534643363326231615337d5d0144594f55f9fe649103b638656e697ec9b959a477504031bf46bcec913000000726f6f742d617574686f726974792d32303236010000000000000000f15365000000009cf053650000000010ff5365000000002181500389fe330a49c41419efc2ea9cf463a9f9e2ea33169c2b6feaa40461edcc55ba04ab85688f9f4efdc53be97762419d6f2542d3a4d48536f10431cbd30b"
)
DIGEST = "2a1e47057114776408cdd3f1e1e9a913ba1ce7ee2ad67986a98a9c3262f181b5"

PARENT_PUBLIC = bytes.fromhex(
    "7776e870b93354f2a0b24c23f2a36cc4e80e223218c1b97926fdd018396a2b9b"
)


def _private(seed: bytes) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(seed)


def root_pin(not_after: int | None = None) -> RootAuthorityKeyPin:
    return RootAuthorityKeyPin(KEY_ID, ROOT_PUBLIC, not_after)


def old_root_pin(not_after: int | None = None) -> RootAuthorityKeyPin:
    public = (
        _private(OLD_SEED)
        .public_key()
        .public_bytes(
            encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
        )
    )
    return RootAuthorityKeyPin(KEY_ID_OLD, public, not_after)


def parent_pin(key_id: str = "parent-registry-authority", public: bytes = PARENT_PUBLIC):
    return ParentAuthorityKeyPin(key_id, public)


def make_anchor(**overrides) -> RootAuthorizationAnchor:
    values = dict(
        root_id=ROOT_ID,
        root_authorization_commit=ROOT_COMMIT,
        root_authority_key_id=KEY_ID,
        revision=1,
        issued_at=ISSUED_AT,
        not_before=NOT_BEFORE,
        expires_at=EXPIRES_AT,
    )
    values.update(overrides)
    return RootAuthorizationAnchor(**values)


def sign_anchor(anchor: RootAuthorizationAnchor, seed: bytes = ROOT_SEED) -> bytes:
    return encode_anchor_wire(anchor, _private(seed).sign(encode_anchor_signed_bytes(anchor)))


def _u32(value: int) -> bytes:
    return struct.pack("<I", value)


def _u64(value: int) -> bytes:
    return struct.pack("<Q", value)


def _tlv(value: str) -> bytes:
    raw = value.encode("utf-8")
    return _u32(len(raw)) + raw


def pack_signed(
    *,
    root_id_tlv: bytes | None = None,
    commitment: bytes = ROOT_COMMIT,
    key_id_tlv: bytes | None = None,
    revision: int = 1,
    issued_at: int = ISSUED_AT,
    not_before: int = NOT_BEFORE,
    expires_at: int = EXPIRES_AT,
    domain: bytes = ANCHOR_DOMAIN.encode("ascii"),
    schema: int = 1,
) -> bytes:
    return b"".join(
        [
            domain,
            b"\x00",
            _u32(schema),
            root_id_tlv if root_id_tlv is not None else _tlv(ROOT_ID),
            commitment,
            key_id_tlv if key_id_tlv is not None else _tlv(KEY_ID),
            _u64(revision),
            _u64(issued_at),
            _u64(not_before),
            _u64(expires_at),
        ]
    )


def wrap_wire(signed: bytes, signature: bytes = b"\x00" * 64) -> bytes:
    return _u32(len(signed)) + signed + signature


def assert_code(test: unittest.TestCase, code: str, function, *args, **kwargs) -> None:
    with test.assertRaises(RootAuthorizationAnchorError) as context:
        function(*args, **kwargs)
    test.assertEqual(context.exception.code, code, str(context.exception))


class AnchorEncodingTests(unittest.TestCase):
    def test_reference_signed_wire_and_digest(self) -> None:
        anchor = make_anchor()
        self.assertEqual(encode_anchor_signed_bytes(anchor), SIGNED_BYTES)
        self.assertEqual(encode_anchor_wire(anchor, SIGNATURE), WIRE)
        self.assertEqual(root_anchor_digest(SIGNED_BYTES), DIGEST)

    def test_decode_round_trip(self) -> None:
        decoded = decode_root_anchor_wire(WIRE)
        self.assertEqual(decoded.signed_bytes, SIGNED_BYTES)
        self.assertEqual(decoded.signature, SIGNATURE)
        self.assertEqual(decoded.anchor.root_id, ROOT_ID)
        self.assertEqual(decoded.anchor.root_authorization_commit, ROOT_COMMIT)
        self.assertEqual(decoded.anchor.revision, 1)
        self.assertEqual(
            encode_anchor_signed_bytes(decoded.anchor), decoded.signed_bytes
        )

    def test_domain_separation_required(self) -> None:
        assert_code(
            self,
            "INVALID_DOMAIN",
            decode_root_anchor_wire,
            wrap_wire(pack_signed(domain=b"P2_5_1_WRONG_DOMAIN")),
        )
        assert_code(
            self,
            "INVALID_DIGEST_INPUT",
            root_anchor_digest,
            b"not-an-anchor",
        )
        self.assertEqual(root_anchor_digest(SIGNED_BYTES), DIGEST)
        self.assertNotEqual(
            DIGEST,
            root_anchor_digest(encode_anchor_signed_bytes(make_anchor(revision=2))),
        )

    def test_schema_version_required(self) -> None:
        assert_code(
            self,
            "INVALID_SCHEMA_VERSION",
            decode_root_anchor_wire,
            wrap_wire(pack_signed(schema=2)),
        )

    def test_strict_field_validation(self) -> None:
        assert_code(
            self,
            "NON_CANONICAL_UUID",
            decode_root_anchor_wire,
            wrap_wire(pack_signed(root_id_tlv=_tlv(ROOT_ID.upper()))),
        )
        modulus = (
            0x73EDA753299D7D483339D80809A1D80553BDA402FFFE5BFEFFFFFFFF00000001
        ).to_bytes(32, "big")
        assert_code(
            self,
            "NON_CANONICAL_FR",
            decode_root_anchor_wire,
            wrap_wire(pack_signed(commitment=modulus)),
        )
        assert_code(
            self,
            "INVALID_UTF8",
            decode_root_anchor_wire,
            wrap_wire(pack_signed(root_id_tlv=_u32(2) + b"\xff\xfe")),
        )
        assert_code(
            self,
            "INVALID_UTF8",
            decode_root_anchor_wire,
            wrap_wire(pack_signed(key_id_tlv=_u32(1) + b"\xff")),
        )

    def test_wire_strictness(self) -> None:
        assert_code(
            self,
            "TRUNCATED",
            decode_root_anchor_wire,
            _u32(9999) + b"abc",
        )
        assert_code(self, "TRUNCATED", decode_root_anchor_wire, b"\x01\x02")
        assert_code(
            self,
            "INVALID_SIGNATURE",
            decode_root_anchor_wire,
            WIRE[:-1],
        )
        assert_code(
            self,
            "TRAILING_BYTES",
            decode_root_anchor_wire,
            wrap_wire(SIGNED_BYTES + b"\x00"),
        )

    def test_commitment_must_be_32_bytes(self) -> None:
        assert_code(
            self,
            "INVALID_COMMITMENT",
            RootAuthorizationAnchor,
            ROOT_ID,
            b"\x00" * 31,
            KEY_ID,
            1,
            ISSUED_AT,
            NOT_BEFORE,
            EXPIRES_AT,
        )


class RootTrustTests(unittest.TestCase):
    def test_correct_pin(self) -> None:
        anchor = verify_root_anchor_wire(WIRE, root_pin())
        self.assertEqual(anchor.root_id, ROOT_ID)

    def test_unknown_authority_key(self) -> None:
        pin = RootAuthorityKeyPin("other-root-authority", ROOT_PUBLIC)
        assert_code(self, ROOT_AUTHORITY_KEY_UNKNOWN, verify_root_anchor_wire, WIRE, pin)

    def test_expired_authority_key(self) -> None:
        assert_code(
            self,
            ROOT_AUTHORITY_KEY_EXPIRED,
            verify_root_anchor_wire,
            WIRE,
            root_pin(not_after=NOW),
            now=NOW,
        )
        self.assertEqual(
            verify_root_anchor_wire(WIRE, root_pin(not_after=NOW + 1), now=NOW).root_id,
            ROOT_ID,
        )

    def test_duplicate_key_id_rejected(self) -> None:
        duplicate = RootAuthorityKeyPin(KEY_ID, old_root_pin().public_key)
        assert_code(
            self,
            ROOT_AUTHORITY_KEY_AMBIGUOUS,
            verify_root_anchor_wire,
            WIRE,
            (root_pin(), duplicate),
        )

    def test_parent_registry_authority_key_id_conflict(self) -> None:
        assert_code(
            self,
            ROOT_AUTHORITY_KEY_CONFLICT,
            verify_root_anchor_wire,
            WIRE,
            root_pin(),
            parent_authority_pins=(parent_pin(key_id=KEY_ID),),
        )

    def test_same_ed25519_key_reused_across_authorities(self) -> None:
        assert_code(
            self,
            ROOT_AUTHORITY_KEY_REUSED,
            verify_root_anchor_wire,
            WIRE,
            root_pin(),
            parent_authority_pins=(parent_pin(key_id="parent-registry", public=ROOT_PUBLIC),),
        )

    def test_authority_key_rotation_window(self) -> None:
        old_anchor = make_anchor(root_authority_key_id=KEY_ID_OLD)
        old_wire = sign_anchor(old_anchor, OLD_SEED)
        pins = (old_root_pin(), root_pin())
        self.assertEqual(verify_root_anchor_wire(WIRE, pins).root_id, ROOT_ID)
        self.assertEqual(verify_root_anchor_wire(old_wire, pins).root_authority_key_id, KEY_ID_OLD)

    def test_invalid_and_tampered_signature(self) -> None:
        wrong_signature = encode_anchor_wire(
            make_anchor(), _private(OLD_SEED).sign(encode_anchor_signed_bytes(make_anchor()))
        )
        assert_code(
            self,
            ROOT_ANCHOR_SIGNATURE_INVALID,
            verify_root_anchor_wire,
            wrong_signature,
            root_pin(),
        )
        tampered = WIRE[:-1] + bytes([WIRE[-1] ^ 0x01])
        assert_code(
            self,
            ROOT_ANCHOR_SIGNATURE_INVALID,
            verify_root_anchor_wire,
            tampered,
            root_pin(),
        )


class FreshnessTests(unittest.TestCase):
    def _accept(self, now: int, anchor: RootAuthorizationAnchor | None = None) -> None:
        with tempfile.TemporaryDirectory() as state_dir:
            accept_root_anchor(
                sign_anchor(anchor or make_anchor()),
                root_pin(),
                state_dir=state_dir,
                now=now,
            )

    def test_not_before_boundaries(self) -> None:
        assert_code(self, ROOT_ANCHOR_STALE, self._accept, NOT_BEFORE - 1)
        self._accept(NOT_BEFORE)

    def test_expires_at_boundaries(self) -> None:
        near_expiry = make_anchor(issued_at=EXPIRES_AT - 100)
        self._accept(EXPIRES_AT - 1, near_expiry)
        assert_code(
            self,
            ROOT_ANCHOR_STALE,
            self._accept,
            EXPIRES_AT,
            near_expiry,
        )

    def test_max_age_boundaries(self) -> None:
        self._accept(ISSUED_AT + MAX_ANCHOR_AGE)
        assert_code(self, ROOT_ANCHOR_STALE, self._accept, ISSUED_AT + MAX_ANCHOR_AGE + 1)


class RevisionAndBindingTests(unittest.TestCase):
    def setUp(self) -> None:
        self._directory = tempfile.TemporaryDirectory()
        self.addCleanup(self._directory.cleanup)
        self.state_dir = self._directory.name

    def _accept(self, anchor: RootAuthorizationAnchor, now: int = NOW) -> None:
        accept_root_anchor(
            sign_anchor(anchor, ROOT_SEED if anchor.root_authority_key_id == KEY_ID else OLD_SEED),
            root_pin(),
            state_dir=self.state_dir,
            now=now,
        )

    def test_first_revision_must_be_one(self) -> None:
        assert_code(
            self,
            ROOT_ANCHOR_MISMATCH,
            accept_root_anchor,
            sign_anchor(make_anchor(revision=2)),
            root_pin(),
            state_dir=self.state_dir,
            now=NOW,
        )
        self.assertEqual(load_root_anchor_state(self.state_dir).roots, {})

    def test_initial_accept_and_restart(self) -> None:
        self._accept(make_anchor())
        state = load_root_anchor_state(self.state_dir)
        entry = state.roots[ROOT_ID]
        self.assertEqual(entry.revision, 1)
        self.assertEqual(entry.digest, DIGEST)
        self.assertEqual(entry.root_authorization_commit, ROOT_COMMIT)

        self._accept(make_anchor(revision=2))
        restarted = load_root_anchor_state(self.state_dir)
        self.assertEqual(restarted.roots[ROOT_ID].revision, 2)

    def test_same_revision_same_digest_idempotent(self) -> None:
        self._accept(make_anchor())
        self._accept(make_anchor())
        self.assertEqual(load_root_anchor_state(self.state_dir).roots[ROOT_ID].revision, 1)

    def test_same_revision_different_digest_rejected(self) -> None:
        self._accept(make_anchor())
        changed = make_anchor(not_before=NOT_BEFORE - 10)
        assert_code(
            self,
            ROOT_ANCHOR_MISMATCH,
            accept_root_anchor,
            sign_anchor(changed),
            root_pin(),
            state_dir=self.state_dir,
            now=NOW,
        )

    def test_lower_revision_rejected(self) -> None:
        self._accept(make_anchor())
        self._accept(make_anchor(revision=3))
        assert_code(
            self,
            ROOT_ANCHOR_MISMATCH,
            accept_root_anchor,
            sign_anchor(make_anchor(revision=2)),
            root_pin(),
            state_dir=self.state_dir,
            now=NOW,
        )
        self.assertEqual(load_root_anchor_state(self.state_dir).roots[ROOT_ID].revision, 3)

    def test_higher_revision_same_commitment_accepted(self) -> None:
        self._accept(make_anchor())
        self._accept(make_anchor(revision=2, issued_at=ISSUED_AT + 10))
        self.assertEqual(load_root_anchor_state(self.state_dir).roots[ROOT_ID].revision, 2)

    def test_higher_revision_different_commitment_rejected(self) -> None:
        self._accept(make_anchor())
        other_commit = bytes.fromhex("01" + "00" * 31)
        assert_code(
            self,
            ROOT_ANCHOR_CONFLICT,
            accept_root_anchor,
            sign_anchor(make_anchor(revision=2, root_authorization_commit=other_commit)),
            root_pin(),
            state_dir=self.state_dir,
            now=NOW,
        )
        self.assertEqual(
            load_root_anchor_state(self.state_dir).roots[ROOT_ID].root_authorization_commit,
            ROOT_COMMIT,
        )

    def test_different_root_ids_are_independent(self) -> None:
        other_commit = bytes.fromhex("02" + "00" * 31)
        self._accept(make_anchor())
        self._accept(make_anchor(root_id=ROOT_ID_B, root_authorization_commit=other_commit))
        self._accept(make_anchor(revision=2))
        state = load_root_anchor_state(self.state_dir)
        self.assertEqual(state.roots[ROOT_ID].revision, 2)
        self.assertEqual(state.roots[ROOT_ID_B].revision, 1)
        self.assertEqual(state.roots[ROOT_ID_B].root_authorization_commit, other_commit)

    def test_corrupt_state_fails_closed(self) -> None:
        state_path = Path(self.state_dir) / "root_anchor_revision.json"
        state_path.write_text("{not json", encoding="utf-8")
        assert_code(self, ROOT_ANCHOR_STATE_CORRUPT, load_root_anchor_state, self.state_dir)
        assert_code(
            self,
            ROOT_ANCHOR_STATE_CORRUPT,
            accept_root_anchor,
            WIRE,
            root_pin(),
            state_dir=self.state_dir,
            now=NOW,
        )

    def test_duplicate_root_id_in_state_fails_closed(self) -> None:
        state_path = Path(self.state_dir) / "root_anchor_revision.json"
        entry = {
            "revision": 1,
            "digest": DIGEST,
            "root_authorization_commit": ROOT_COMMIT_HEX,
            "accepted_at": NOW,
        }
        duplicated = (
            '{"schema_version":1,"roots":{'
            f'"{ROOT_ID}":{json.dumps(entry, separators=(",", ":"))},'
            f'"{ROOT_ID}":{json.dumps(entry, separators=(",", ":"))}'
            "}}"
        )
        state_path.write_text(duplicated, encoding="utf-8")
        assert_code(self, ROOT_ANCHOR_STATE_CORRUPT, load_root_anchor_state, self.state_dir)

    def test_persist_failure_does_not_report_success(self) -> None:
        self._accept(make_anchor())
        with mock.patch(
            "online_budget.root_authorization_anchor.os.replace", side_effect=OSError("boom")
        ):
            assert_code(
                self,
                ROOT_ANCHOR_STATE_WRITE_FAILED,
                accept_root_anchor,
                sign_anchor(make_anchor(revision=2)),
                root_pin(),
                state_dir=self.state_dir,
                now=NOW,
            )
        self.assertEqual(load_root_anchor_state(self.state_dir).roots[ROOT_ID].revision, 1)


class CeremonyTests(unittest.TestCase):
    def test_experimental_ceremony_uses_rust_native_and_r1cs_vector(self) -> None:
        # This is the experimental fixture ceremony, not a deployment ceremony.
        # The commitment constant is asserted by the Rust test to equal both the
        # Native Poseidon result and the R1CS-constrained PI1.
        anchor = make_anchor(root_authorization_commit=ROOT_COMMIT)
        with tempfile.TemporaryDirectory() as state_dir:
            accept_root_anchor(
                sign_anchor(anchor), root_pin(), state_dir=state_dir, now=NOW
            )
            entry = load_root_anchor_state(state_dir).roots[ROOT_ID]
        self.assertEqual(entry.revision, 1)
        self.assertEqual(entry.root_authorization_commit, ROOT_COMMIT)
        self.assertEqual(root_anchor_digest(encode_anchor_signed_bytes(anchor)), DIGEST)


class ConcurrencyTests(unittest.TestCase):
    def setUp(self) -> None:
        self._directory = tempfile.TemporaryDirectory()
        self.addCleanup(self._directory.cleanup)
        self.state_dir = self._directory.name

    def _seed_initial(self) -> None:
        accept_root_anchor(
            sign_anchor(make_anchor()), root_pin(), state_dir=self.state_dir, now=NOW
        )

    def _run(self, items, worker) -> tuple[dict, dict]:
        barrier = threading.Barrier(len(items))
        outcomes: dict = {}
        unexpected: dict = {}

        def run(name, value) -> None:
            barrier.wait()
            try:
                outcomes[name] = worker(value)
            except RootAuthorizationAnchorError as exc:
                outcomes[name] = exc.code
            except BaseException as exc:  # noqa: BLE001 - surfaced as a test failure
                unexpected[name] = f"{type(exc).__name__}: {exc}"

        threads = {
            name: threading.Thread(target=run, args=(name, value), name=f"t-{name}")
            for name, value in items
        }
        for thread in threads.values():
            thread.start()
        for thread in threads.values():
            thread.join(timeout=30)
        for name, thread in threads.items():
            self.assertFalse(thread.is_alive(), f"thread {name} did not finish")
        self.assertEqual(unexpected, {})
        self.assertEqual(len(outcomes), len(items))
        return outcomes, unexpected

    def test_same_root_concurrent_revisions_never_regress(self) -> None:
        self._seed_initial()
        wires = {
            "r2": sign_anchor(make_anchor(revision=2)),
            "r3": sign_anchor(make_anchor(revision=3)),
        }

        def accept(wire: bytes) -> str:
            accept_root_anchor(
                wire, root_pin(), state_dir=self.state_dir, now=NOW
            )
            return "accepted"

        outcomes, _ = self._run(list(wires.items()), accept)
        self.assertTrue(
            set(outcomes.values()) <= {"accepted", ROOT_ANCHOR_MISMATCH}, outcomes
        )
        self.assertEqual(load_root_anchor_state(self.state_dir).roots[ROOT_ID].revision, 3)

    def test_different_root_ids_do_not_lose_entries(self) -> None:
        other_commit = bytes.fromhex("03" + "00" * 31)
        anchors = {
            "root-a": make_anchor(),
            "root-b": make_anchor(root_id=ROOT_ID_B, root_authorization_commit=other_commit),
        }

        def accept(anchor: RootAuthorizationAnchor) -> str:
            accept_root_anchor(
                sign_anchor(anchor), root_pin(), state_dir=self.state_dir, now=NOW
            )
            return "accepted"

        outcomes, _ = self._run(list(anchors.items()), accept)
        self.assertEqual(set(outcomes.values()), {"accepted"})
        state = load_root_anchor_state(self.state_dir)
        self.assertEqual(set(state.roots), {ROOT_ID, ROOT_ID_B})

    def test_same_root_conflicting_commitments_keep_one_mapping(self) -> None:
        self._seed_initial()
        other_commit = bytes.fromhex("04" + "00" * 31)
        wires = {
            "valid": sign_anchor(make_anchor(revision=2)),
            "conflict": sign_anchor(
                make_anchor(revision=2, root_authorization_commit=other_commit)
            ),
        }

        def accept(wire: bytes) -> str:
            accept_root_anchor(
                wire, root_pin(), state_dir=self.state_dir, now=NOW
            )
            return "accepted"

        outcomes, _ = self._run(list(wires.items()), accept)
        self.assertTrue(
            set(outcomes.values())
            <= {"accepted", ROOT_ANCHOR_MISMATCH, ROOT_ANCHOR_CONFLICT},
            outcomes,
        )
        entry = load_root_anchor_state(self.state_dir).roots[ROOT_ID]
        self.assertEqual(entry.revision, 2)
        self.assertEqual(entry.root_authorization_commit, ROOT_COMMIT)


if __name__ == "__main__":
    unittest.main()
