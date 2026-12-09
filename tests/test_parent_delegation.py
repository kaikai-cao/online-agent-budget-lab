from __future__ import annotations

import dataclasses
import re
import struct
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from online_budget.parent_delegation import (
    DOMAIN,
    FR_MODULUS,
    ParentDelegation,
    ParentDelegationError,
    Scope,
    decode_parent_delegation_wire,
    encode_parent_delegation_wire,
    encode_scope,
    encode_signed_message,
    parent_delegation_digest,
    sign_parent_delegation,
    verify_parent_delegation_wire,
)

# ---------------------------------------------------------------------------
# Hard-coded reference vectors.
#
# These constants were produced by an independent, throw-away encoder that
# packs the documented field order with struct and signs with cryptography.
# The production encoder is deliberately not used to derive them.
# ---------------------------------------------------------------------------

# --8<-- BEGIN VECTORS
PRIVATE_SEED = bytes.fromhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
PUBLIC_KEY_HEX = "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8"

SM_ROLE_HEX = (
    "50325f355f315f504152454e545f44454c45474154494f4e5f563100010000002400000031313131"
    "313131312d313131312d343131312d383131312d3131313131313131313131311000000000112233"
    "445566778899aabbccddeeff2400000032323232323232322d323232322d343232322d383232322d"
    "32323232323232323232323220000000010000000000000000000000000000000000000000000000"
    "00000000000000000d000000706172656e742d6b65792dceb12400000033333333333333332d3333"
    "33332d343333332d383333332d333333333333333333333333200000000200000000000000000000"
    "00000000000000000000000000000000000000000020000000030000000000000000000000000000"
    "00000000000000000000000000000000002400000034343434343434342d343434342d343434342d"
    "383434342d3434343434343434343434342000000004000000000000000000000000000000000000"
    "00000000000000000000000000040000000200000009000000746f6f6c2e726561640a000000746f"
    "6f6c2e777269746502000000080000006275636b65742f61080000006275636b65742f6202000000"
    "050000007265732d31050000007265732d3201020000000500000061646d696e0600000076696577"
    "65720900000064656d6f2e746f6f6c470000007368613235363a6162616261626162616261626162"
    "61626162616261626162616261626162616261626162616261626162616261626162616261626162"
    "61626162616261626162010000000000000001000000000000000100000000000000000000000000"
    "0000e80300000000000000f153650000000000f153650000000010ff53650000000010000000ffee"
    "ddccbbaa998877665544332211000700000065643235353139"
)

SIG_ROLE_HEX = (
    "f4c00a00102431c3437094a4cd00b98a0934c39af735c33f279f8c73940fdf0c5a25a6e94913c5ab"
    "b8a3e02c0953894c7874f8ad73f1ad6fe91340a4a724c305"
)

WIRE_ROLE_HEX = (
    "9902000050325f355f315f504152454e545f44454c45474154494f4e5f5631000100000024000000"
    "31313131313131312d313131312d343131312d383131312d31313131313131313131313110000000"
    "00112233445566778899aabbccddeeff2400000032323232323232322d323232322d343232322d38"
    "3232322d323232323232323232323232200000000100000000000000000000000000000000000000"
    "0000000000000000000000000d000000706172656e742d6b65792dceb12400000033333333333333"
    "332d333333332d343333332d383333332d3333333333333333333333332000000002000000000000"
    "00000000000000000000000000000000000000000000000000200000000300000000000000000000"
    "0000000000000000000000000000000000000000002400000034343434343434342d343434342d34"
    "3434342d383434342d34343434343434343434343420000000040000000000000000000000000000"
    "0000000000000000000000000000000000040000000200000009000000746f6f6c2e726561640a00"
    "0000746f6f6c2e777269746502000000080000006275636b65742f61080000006275636b65742f62"
    "02000000050000007265732d31050000007265732d3201020000000500000061646d696e06000000"
    "7669657765720900000064656d6f2e746f6f6c470000007368613235363a61626162616261626162"
    "61626162616261626162616261626162616261626162616261626162616261626162616261626162"
    "61626162616261626162616261620100000000000000010000000000000001000000000000000000"
    "000000000000e80300000000000000f153650000000000f153650000000010ff5365000000001000"
    "0000ffeeddccbbaa998877665544332211000700000065643235353139f4c00a00102431c3437094"
    "a4cd00b98a0934c39af735c33f279f8c73940fdf0c5a25a6e94913c5abb8a3e02c0953894c7874f8"
    "ad73f1ad6fe91340a4a724c305"
)

DIGEST_ROLE = "e9b25404b8a5ddd7a245e0a37115d15dbaa4bbfbc69a1d5f525f99f6b125702f"

SM_NULL_HEX = (
    "50325f355f315f504152454e545f44454c45474154494f4e5f563100010000002400000031313131"
    "313131312d313131312d343131312d383131312d3131313131313131313131311000000000112233"
    "445566778899aabbccddeeff2400000032323232323232322d323232322d343232322d383232322d"
    "32323232323232323232323220000000010000000000000000000000000000000000000000000000"
    "00000000000000000d000000706172656e742d6b65792dceb12400000033333333333333332d3333"
    "33332d343333332d383333332d333333333333333333333333200000000200000000000000000000"
    "00000000000000000000000000000000000000000020000000030000000000000000000000000000"
    "00000000000000000000000000000000002400000034343434343434342d343434342d343434342d"
    "383434342d3434343434343434343434342000000004000000000000000000000000000000000000"
    "00000000000000000000000000040000000200000009000000746f6f6c2e726561640a000000746f"
    "6f6c2e777269746502000000080000006275636b65742f61080000006275636b65742f6202000000"
    "050000007265732d31050000007265732d32000900000064656d6f2e746f6f6c4700000073686132"
    "35363a61626162616261626162616261626162616261626162616261626162616261626162616261"
    "62616261626162616261626162616261626162616261626162616201000000000000000100000000"
    "00000001000000000000000000000000000000e80300000000000000f153650000000000f1536500"
    "00000010ff53650000000010000000ffeeddccbbaa99887766554433221100070000006564323535"
    "3139"
)

SIG_NULL_HEX = (
    "23f3a11ee90bef790634f362c42a2fe79571c97c02b2309c0ed44fc86b4a3496fbf0d183db05fba2"
    "ca9f2c00d6060075d001da59e1e4a05acea17b2c4fdbcc0d"
)

WIRE_NULL_HEX = (
    "8202000050325f355f315f504152454e545f44454c45474154494f4e5f5631000100000024000000"
    "31313131313131312d313131312d343131312d383131312d31313131313131313131313110000000"
    "00112233445566778899aabbccddeeff2400000032323232323232322d323232322d343232322d38"
    "3232322d323232323232323232323232200000000100000000000000000000000000000000000000"
    "0000000000000000000000000d000000706172656e742d6b65792dceb12400000033333333333333"
    "332d333333332d343333332d383333332d3333333333333333333333332000000002000000000000"
    "00000000000000000000000000000000000000000000000000200000000300000000000000000000"
    "0000000000000000000000000000000000000000002400000034343434343434342d343434342d34"
    "3434342d383434342d34343434343434343434343420000000040000000000000000000000000000"
    "0000000000000000000000000000000000040000000200000009000000746f6f6c2e726561640a00"
    "0000746f6f6c2e777269746502000000080000006275636b65742f61080000006275636b65742f62"
    "02000000050000007265732d31050000007265732d32000900000064656d6f2e746f6f6c47000000"
    "7368613235363a616261626162616261626162616261626162616261626162616261626162616261"
    "62616261626162616261626162616261626162616261626162616261626162010000000000000001"
    "0000000000000001000000000000000000000000000000e80300000000000000f153650000000000"
    "f153650000000010ff53650000000010000000ffeeddccbbaa998877665544332211000700000065"
    "64323535313923f3a11ee90bef790634f362c42a2fe79571c97c02b2309c0ed44fc86b4a3496fbf0"
    "d183db05fba2ca9f2c00d6060075d001da59e1e4a05acea17b2c4fdbcc0d"
)

DIGEST_NULL = "29c5bc733f5f9320c0320e58ad7e874f75a7480030b43f2d2ea1756ff40d5d0d"
# --8<-- END VECTORS

U32 = lambda n: struct.pack("<I", n)  # noqa: E731


def make_scope(role: list[str] | None = None) -> Scope:
    if role is None:
        return Scope(
            op=("tool.read", "tool.write"),
            target=("bucket/a", "bucket/b"),
            resource=("res-1", "res-2"),
            role=None,
        )
    return Scope(
        op=("tool.read", "tool.write"),
        target=("bucket/a", "bucket/b"),
        resource=("res-1", "res-2"),
        role=tuple(role),
    )


def make_envelope(role: list[str] | None = None) -> ParentDelegation:
    role_value: tuple[str, ...] | None
    if role is None:
        role_value = None
    else:
        role_value = tuple(role)
    return ParentDelegation(
        delegation_id="11111111-1111-4111-8111-111111111111",
        delegation_serial="00112233445566778899aabbccddeeff",
        parent_agent_id="22222222-2222-4222-8222-222222222222",
        parent_agent_commitment="01" + "00" * 31,
        parent_key_id="parent-key-\u03b1",
        child_agent_id="33333333-3333-4333-8333-333333333333",
        child_agent_commitment="02" + "00" * 31,
        child_terminal_credential_commitment="03" + "00" * 31,
        root_id="44444444-4444-4444-8444-444444444444",
        root_authorization_commit="04" + "00" * 31,
        scope=make_scope(role if role is not None else None),
        tool_name="demo.tool",
        tool_schema_hash="sha256:" + "ab" * 32,
        policy_version=1,
        path_depth=1,
        max_depth=1,
        remaining_depth=0,
        cost_cap=1000,
        issued_at=1700000000,
        not_before=1700000000,
        expires_at=1700003600,
        credential_nonce="ffeeddccbbaa99887766554433221100",
    )


def private_key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(PRIVATE_SEED)


def public_key():
    return private_key().public_key()


def wire_from(signed_message: bytes, signature: bytes) -> bytes:
    return U32(len(signed_message)) + signed_message + signature


class ParentDelegationPositiveTests(unittest.TestCase):
    def test_reference_signed_message_role(self) -> None:
        self.assertEqual(encode_signed_message(make_envelope(["admin", "viewer"])).hex(), SM_ROLE_HEX)

    def test_reference_public_key(self) -> None:
        raw = public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        self.assertEqual(raw.hex(), PUBLIC_KEY_HEX)

    def test_reference_signature_role(self) -> None:
        signature = sign_parent_delegation(make_envelope(["admin", "viewer"]), private_key())
        self.assertEqual(signature.hex(), SIG_ROLE_HEX)

    def test_reference_wire_role(self) -> None:
        signature = sign_parent_delegation(make_envelope(["admin", "viewer"]), private_key())
        wire = encode_parent_delegation_wire(make_envelope(["admin", "viewer"]), signature)
        self.assertEqual(wire.hex(), WIRE_ROLE_HEX)

    def test_reference_digest_role(self) -> None:
        signed = encode_signed_message(make_envelope(["admin", "viewer"]))
        self.assertEqual(parent_delegation_digest(signed), DIGEST_ROLE)

    def test_verify_reference_wire(self) -> None:
        self.assertTrue(verify_parent_delegation_wire(bytes.fromhex(WIRE_ROLE_HEX), public_key()))

    def test_decode_reference_wire(self) -> None:
        decoded = decode_parent_delegation_wire(bytes.fromhex(WIRE_ROLE_HEX))
        self.assertEqual(decoded.envelope, make_envelope(["admin", "viewer"]))
        self.assertEqual(decoded.signed_message, bytes.fromhex(SM_ROLE_HEX))
        self.assertEqual(decoded.signature, bytes.fromhex(SIG_ROLE_HEX))

    def test_roundtrip_reencodes_identically(self) -> None:
        envelope = make_envelope(["admin", "viewer"])
        signature = bytes.fromhex(SIG_ROLE_HEX)
        wire = encode_parent_delegation_wire(envelope, signature)
        decoded = decode_parent_delegation_wire(wire)
        self.assertEqual(encode_signed_message(decoded.envelope), decoded.signed_message)

    def test_null_role_reference(self) -> None:
        envelope = make_envelope()
        signed = encode_signed_message(envelope)
        self.assertEqual(signed.hex(), SM_NULL_HEX)
        signature = sign_parent_delegation(envelope, private_key())
        self.assertEqual(signature.hex(), SIG_NULL_HEX)
        self.assertEqual(parent_delegation_digest(signed), DIGEST_NULL)
        self.assertTrue(verify_parent_delegation_wire(bytes.fromhex(WIRE_NULL_HEX), public_key()))
        decoded = decode_parent_delegation_wire(wire_from(signed, signature))
        self.assertIsNone(decoded.envelope.scope.role)

    def test_u64_max_boundary(self) -> None:
        envelope = dataclasses.replace(make_envelope(), cost_cap=(1 << 64) - 1, expires_at=(1 << 64) - 1)
        wire = wire_from(encode_signed_message(envelope), bytes.fromhex(SIG_ROLE_HEX))
        decoded = decode_parent_delegation_wire(wire)
        self.assertEqual(decoded.envelope.cost_cap, (1 << 64) - 1)

    def test_zero_u64_boundary(self) -> None:
        envelope = dataclasses.replace(make_envelope(), issued_at=0, not_before=0, cost_cap=1)
        wire = wire_from(encode_signed_message(envelope), bytes.fromhex(SIG_ROLE_HEX))
        self.assertEqual(decode_parent_delegation_wire(wire).envelope.issued_at, 0)

    def test_fr_zero_and_max_boundary(self) -> None:
        for value in ("00" * 32, (FR_MODULUS - 1).to_bytes(32, "big").hex()):
            envelope = dataclasses.replace(make_envelope(), parent_agent_commitment=value)
            signed = encode_signed_message(envelope)
            decoded = decode_parent_delegation_wire(wire_from(signed, bytes.fromhex(SIG_ROLE_HEX)))
            self.assertEqual(decoded.envelope.parent_agent_commitment, value)

    def test_scope_layout_markers(self) -> None:
        with_role = encode_scope(make_scope(["admin", "viewer"]))
        without_role = encode_scope(make_scope())
        self.assertIn(b"\x01" + U32(2) + U32(5) + b"admin", with_role)
        self.assertEqual(without_role[-1:], b"\x00")


class ParentDelegationSignatureAttackTests(unittest.TestCase):
    def _verify_replaced(self, envelope: ParentDelegation) -> bool:
        signed = encode_signed_message(envelope)
        # Keep the original, valid signature: any covered-field change must fail.
        wire = wire_from(signed, bytes.fromhex(SIG_ROLE_HEX))
        return verify_parent_delegation_wire(wire, public_key())

    def test_wrong_public_key(self) -> None:
        other = Ed25519PrivateKey.generate().public_key()
        self.assertFalse(verify_parent_delegation_wire(bytes.fromhex(WIRE_ROLE_HEX), other))

    def test_signature_bit_flip(self) -> None:
        wire = bytearray(bytes.fromhex(WIRE_ROLE_HEX))
        wire[-1] ^= 0x01
        self.assertFalse(verify_parent_delegation_wire(bytes(wire), public_key()))

    def test_covered_fields_reject_original_signature(self) -> None:
        cases = {
            "parent_agent_id": "55555555-5555-4555-8555-555555555555",
            "parent_key_id": "parent-key-b",
            "child_agent_id": "66666666-6666-4666-8666-666666666666",
            "parent_agent_commitment": "05" + "00" * 31,
            "child_agent_commitment": "06" + "00" * 31,
            "child_terminal_credential_commitment": "07" + "00" * 31,
            "root_authorization_commit": "08" + "00" * 31,
            "cost_cap": 1001,
            "expires_at": 1700003601,
            "credential_nonce": "00" * 16,
            "tool_name": "other.tool",
            "tool_schema_hash": "sha256:" + "cd" * 32,
            "delegation_serial": "ffeeddccbbaa99887766554433221100",
            "delegation_id": "77777777-7777-4777-8777-777777777777",
            "root_id": "88888888-8888-4888-8888-888888888888",
            "issued_at": 1700000001,
            "not_before": 1700000001,
        }
        for field_name, value in cases.items():
            with self.subTest(field=field_name):
                self.assertFalse(self._verify_replaced(dataclasses.replace(make_envelope(["admin", "viewer"]), **{field_name: value})))

    def test_scope_replacement_rejects_original_signature(self) -> None:
        scope = Scope(op=("tool.read",), target=("bucket/a", "bucket/b"), resource=("res-1", "res-2"), role=("admin", "viewer"))
        self.assertFalse(self._verify_replaced(dataclasses.replace(make_envelope(["admin", "viewer"]), scope=scope)))


class ParentDelegationDecoderRejectionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.sm = bytes.fromhex(SM_ROLE_HEX)
        self.sig = bytes.fromhex(SIG_ROLE_HEX)
        self.wire = bytes.fromhex(WIRE_ROLE_HEX)

    def assert_rejects(self, wire: bytes) -> None:
        with self.assertRaises(ParentDelegationError):
            decode_parent_delegation_wire(wire)

    def test_trailing_byte(self) -> None:
        self.assert_rejects(self.wire + b"\x00")

    def test_truncated_wire(self) -> None:
        self.assert_rejects(self.wire[:-10])

    def test_length_prefix_too_large(self) -> None:
        self.assert_rejects(U32(len(self.sm) + 10) + self.sm + self.sig)

    def test_short_signature(self) -> None:
        self.assert_rejects(wire_from(self.sm, self.sig[:-1]))

    def test_wrong_domain(self) -> None:
        mutated = bytearray(self.sm)
        mutated[0] = ord("X")
        self.assert_rejects(wire_from(bytes(mutated), self.sig))

    def test_wrong_schema(self) -> None:
        offset = len(DOMAIN) + 1
        mutated = bytearray(self.sm)
        mutated[offset : offset + 4] = U32(2)
        self.assert_rejects(wire_from(bytes(mutated), self.sig))

    def test_invalid_utf8(self) -> None:
        mutated = self.sm.replace(b"demo.tool", b"\xffemo.tool")
        self.assert_rejects(wire_from(mutated, self.sig))

    def test_non_canonical_uuid(self) -> None:
        mutated = self.sm.replace(
            b"22222222-2222-4222-8222-222222222222",
            b"A2222222-2222-4222-8222-222222222222",
        )
        self.assert_rejects(wire_from(mutated, self.sig))

    def test_fr_equal_to_modulus(self) -> None:
        needle = bytes.fromhex("01" + "00" * 31)
        mutated = self.sm.replace(needle, FR_MODULUS.to_bytes(32, "big"), 1)
        self.assert_rejects(wire_from(mutated, self.sig))

    def test_wrong_serial_length(self) -> None:
        needle = U32(16) + bytes.fromhex("00112233445566778899aabbccddeeff")
        mutated = self.sm.replace(needle, U32(15) + needle[4:-1], 1)
        self.assert_rejects(wire_from(mutated, self.sig))

    def test_wrong_nonce_length(self) -> None:
        needle = U32(16) + bytes.fromhex("ffeeddccbbaa99887766554433221100")
        mutated = self.sm.replace(needle, U32(15) + needle[4:-1], 1)
        self.assert_rejects(wire_from(mutated, self.sig))

    def test_scope_unsorted(self) -> None:
        pair = U32(8) + b"bucket/a" + U32(8) + b"bucket/b"
        replacement = U32(8) + b"bucket/b" + U32(8) + b"bucket/a"
        mutated = self.sm.replace(pair, replacement, 1)
        self.assert_rejects(wire_from(mutated, self.sig))

    def test_scope_duplicate(self) -> None:
        mutated = self.sm.replace(b"bucket/b", b"bucket/a", 1)
        self.assert_rejects(wire_from(mutated, self.sig))

    def test_scope_empty_list(self) -> None:
        needle = U32(2) + U32(9) + b"tool.read" + U32(10) + b"tool.write"
        replacement = U32(0) + needle[4:]
        mutated = self.sm.replace(needle, replacement, 1)
        self.assert_rejects(wire_from(mutated, self.sig))

    def test_role_invalid_marker(self) -> None:
        needle = b"\x01" + U32(2) + U32(5) + b"admin" + U32(6) + b"viewer"
        mutated = self.sm.replace(needle, b"\x02" + needle[1:], 1)
        self.assert_rejects(wire_from(mutated, self.sig))

    def test_list_count_over_limit(self) -> None:
        needle = U32(2) + U32(9) + b"tool.read" + U32(10) + b"tool.write"
        mutated = self.sm.replace(needle, U32(1025) + needle[4:], 1)
        self.assert_rejects(wire_from(mutated, self.sig))

    def test_trailing_bytes_inside_signed_message(self) -> None:
        self.assert_rejects(wire_from(self.sm + b"\x00", self.sig))

    def test_non_bytes_wire(self) -> None:
        with self.assertRaises(ParentDelegationError):
            decode_parent_delegation_wire("not-bytes")  # type: ignore[arg-type]


class ParentDelegationModelValidationTests(unittest.TestCase):
    def assert_invalid(self, **overrides) -> None:
        with self.assertRaises(ParentDelegationError):
            dataclasses.replace(make_envelope(), **overrides)

    def test_boolean_integer_rejected(self) -> None:
        self.assert_invalid(cost_cap=True)
        self.assert_invalid(issued_at=False)

    def test_uint64_overflow_rejected(self) -> None:
        self.assert_invalid(cost_cap=1 << 64)
        self.assert_invalid(expires_at=1 << 64)

    def test_negative_integer_rejected(self) -> None:
        self.assert_invalid(not_before=-1)

    def test_float_integer_rejected(self) -> None:
        self.assert_invalid(path_depth=1.0)

    def test_fixed_depth_rejected(self) -> None:
        self.assert_invalid(policy_version=2)
        self.assert_invalid(path_depth=2)
        self.assert_invalid(max_depth=2)
        self.assert_invalid(remaining_depth=1)

    def test_cost_cap_zero_rejected(self) -> None:
        self.assert_invalid(cost_cap=0)

    def test_time_window_rejected(self) -> None:
        self.assert_invalid(issued_at=1700003600)
        self.assert_invalid(not_before=1700004000)

    def test_uuid_case_rejected(self) -> None:
        self.assert_invalid(parent_agent_id="22222222-2222-4222-8222-22222222222A")

    def test_short_uuid_rejected(self) -> None:
        self.assert_invalid(root_id="44444444-4444-4444-8444")

    def test_hex_case_rejected(self) -> None:
        self.assert_invalid(delegation_serial="00112233445566778899AABBCCDDEEFF")
        self.assert_invalid(credential_nonce="FFEEDDCCBBAA99887766554433221100")

    def test_fr_case_and_length_rejected(self) -> None:
        self.assert_invalid(parent_agent_commitment="0A" + "00" * 31)
        self.assert_invalid(root_authorization_commit="00" * 31)

    def test_sha256_rejected(self) -> None:
        self.assert_invalid(tool_schema_hash="sha256:" + "AB" * 32)
        self.assert_invalid(tool_schema_hash="sha256:" + "ab" * 31)

    def test_empty_and_long_strings_rejected(self) -> None:
        self.assert_invalid(parent_key_id="")
        self.assert_invalid(tool_name="x" * 129)

    def test_non_utf8_surrogate_rejected(self) -> None:
        self.assert_invalid(parent_key_id="\ud800")

    def test_scope_type_and_rules(self) -> None:
        self.assert_invalid(scope={"op": ["a"]})
        with self.assertRaises(ParentDelegationError):
            Scope(op=("b", "a"), target=("t",), resource=("r",), role=None)
        with self.assertRaises(ParentDelegationError):
            Scope(op=("a", "a"), target=("t",), resource=("r",), role=None)
        with self.assertRaises(ParentDelegationError):
            Scope(op=(), target=("t",), resource=("r",), role=None)
        with self.assertRaises(ParentDelegationError):
            Scope(op=("a",), target=("t",), resource=("r",), role=())

    def test_scope_item_count_limit(self) -> None:
        with self.assertRaises(ParentDelegationError):
            Scope(op=tuple(f"x{i:04d}" for i in range(1025)), target=("t",), resource=("r",), role=None)

    def test_wrong_field_types(self) -> None:
        self.assert_invalid(delegation_id=b"11111111-1111-4111-8111-111111111111")
        self.assert_invalid(parent_key_id=123)
        self.assert_invalid(tool_schema_hash=None)


class ParentDelegationDigestTests(unittest.TestCase):
    def test_reference_digest(self) -> None:
        self.assertEqual(parent_delegation_digest(bytes.fromhex(SM_ROLE_HEX)), DIGEST_ROLE)

    def test_signature_not_included(self) -> None:
        self.assertEqual(parent_delegation_digest(bytes.fromhex(SM_ROLE_HEX)), DIGEST_ROLE)
        self.assertEqual(parent_delegation_digest(bytes.fromhex(SM_NULL_HEX)), DIGEST_NULL)

    def test_wire_prefix_not_included(self) -> None:
        with self.assertRaises(ParentDelegationError):
            parent_delegation_digest(bytes.fromhex(WIRE_ROLE_HEX))

    def test_modified_message_changes_digest(self) -> None:
        mutated = bytearray(bytes.fromhex(SM_ROLE_HEX))
        mutated[-1] ^= 0x01
        self.assertNotEqual(parent_delegation_digest(bytes(mutated)), DIGEST_ROLE)

    def test_digest_shape(self) -> None:
        value = parent_delegation_digest(bytes.fromhex(SM_ROLE_HEX))
        self.assertTrue(re.fullmatch(r"[0-9a-f]{64}", value))
        self.assertEqual(len(value), 64)

    def test_digest_is_not_fr_commitment(self) -> None:
        value = parent_delegation_digest(bytes.fromhex(SM_ROLE_HEX))
        self.assertNotEqual(value, make_envelope().root_authorization_commit)
        self.assertNotEqual(value, make_envelope().child_terminal_credential_commitment)

    def test_non_bytes_digest_input(self) -> None:
        with self.assertRaises(ParentDelegationError):
            parent_delegation_digest("abc")  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
