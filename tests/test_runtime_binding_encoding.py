"""Tests for binding encoding and cross-language vectors (I1.3-C-IMPL-002)."""

from __future__ import annotations

import unittest

from online_budget.runtime_binding_encoding import (
    FR_LENGTH,
    FR_MODULUS,
    BindingEncodingError,
    c1_le_to_runtime_be,
    expand_message_xmd,
    fr_value_to_runtime_be,
    hash_to_fr,
    runtime_be_to_c1_le,
    runtime_be_to_fr_value,
)

# RFC 9380 Appendix K.1 expand_message_xmd(SHA-256) vectors (DST below).
_RFC_DST = b"QUUX-V01-CS02-with-expander-SHA256-128"

# Project vectors generated from this implementation and independently
# recomputed by the Rust harness (experiments/i1_3_c_binding_vectors).
_VECTORS = (
    {
        "message": b"",
        "dst": b"OA-RT-CALL-v1",
        "uniform": "050a3ab4bc928483bd3619b2aa92239d9d77762d18482476da2400d9c4fc5497"
        "1fac0162954d509a66b336887709fce3",
        "element": 0x43EE2A9836E1C9CFD1E7FEAD15E2FEF0BAA03B33A3101F26C1C463E8C9707486,
        "be": "43ee2a9836e1c9cfd1e7fead15e2fef0baa03b33a3101f26c1c463e8c9707486",
        "le": "867470c9e863c4c1261f10a3333ba0baf0fee215adfee7d1cfc9e136982aee43",
    },
    {
        "message": b"abc",
        "dst": b"OA-RT-CALL-v1",
        "uniform": "ef63562fd123f7e903807673fa2282f5b2a2fcffbeb85a3cfe278841fb2e8fab"
        "5c5b282f2e6e200c2801eca94d6cc854",
        "element": 0x6F7227316EEEBCB2B74F4FE1B930EEA6F479EFB103EB7ABEEF230D59AF7DF495,
        "be": "6f7227316eeebcb2b74f4fe1b930eea6f479efb103eb7abeef230d59af7df495",
        "le": "95f47daf590d23efbe7aeb03b1ef79f4a6ee30b9e14f4fb7b2bcee6e3127726f",
    },
    {
        "message": ("long:" + "x" * 300).encode(),
        "dst": b"OA-RT-ARGUMENTS-v1",
        "uniform": "bf951e13349b5e493de062d1b2d9a7a3e43654dabfa6de8adc94daf5b65c2427"
        "81c92ccac93af97d1344875ad8091dff",
        "element": 0x0111FE477D16018AD992C2BCC2C21949F1257B8641A83661E274230643122075,
        "be": "0111fe477d16018ad992c2bcc2c21949f1257b8641a83661e274230643122075",
        "le": "75201243062374e26136a841867b25f14919c2c2bcc292d98a01167d47fe1101",
    },
)


class ExpandMessageXmdTests(unittest.TestCase):
    def test_matches_rfc9380_vectors(self) -> None:
        cases = {
            b"": "68a985b87eb6b46952128911f2a4412bbc302a9d759667f87f7a21d803f07235",
            b"abc": "d8ccab23b5985ccea865c6c97b6e5b8350e794e603b4b97902f53a8a0d605615",
            b"abcdef0123456789": "eff31487c770a893cfb36f912fbfcbff40d5661771ca4b2cb4eafe524333f5c1",
        }
        for message, expected in cases.items():
            with self.subTest(message=message):
                self.assertEqual(
                    expand_message_xmd(message, _RFC_DST, 32).hex(), expected
                )

    def test_empty_message_project_vector(self) -> None:
        vector = _VECTORS[0]
        self.assertEqual(
            expand_message_xmd(vector["message"], vector["dst"], 48).hex(),
            vector["uniform"],
        )

    def test_long_input(self) -> None:
        vector = _VECTORS[2]
        self.assertEqual(
            expand_message_xmd(vector["message"], vector["dst"], 48).hex(),
            vector["uniform"],
        )

    def test_different_dst_changes_output(self) -> None:
        first = expand_message_xmd(b"payload", b"OA-RT-CALL-v1", 48)
        second = expand_message_xmd(b"payload", b"OA-RT-ARGUMENTS-v1", 48)
        self.assertNotEqual(first, second)

    def test_output_length_is_truncated_exactly(self) -> None:
        for length in (0, 1, 31, 32, 33, 48, 96):
            with self.subTest(length=length):
                self.assertEqual(
                    len(expand_message_xmd(b"abc", _RFC_DST, length)), length
                )

    def test_dst_boundary(self) -> None:
        self.assertEqual(len(expand_message_xmd(b"x", b"a" * 255, 32)), 32)
        with self.assertRaises(BindingEncodingError) as ctx:
            expand_message_xmd(b"x", b"a" * 256, 32)
        self.assertEqual(ctx.exception.code, "DST_TOO_LONG")

    def test_invalid_arguments_rejected(self) -> None:
        with self.assertRaises(BindingEncodingError):
            expand_message_xmd("abc", _RFC_DST, 32)  # type: ignore[arg-type]
        with self.assertRaises(BindingEncodingError):
            expand_message_xmd(b"abc", "dst", 32)  # type: ignore[arg-type]
        with self.assertRaises(BindingEncodingError):
            expand_message_xmd(b"abc", _RFC_DST, 0x10000)


class HashToFrTests(unittest.TestCase):
    def test_project_vectors(self) -> None:
        for vector in _VECTORS:
            with self.subTest(dst=vector["dst"]):
                encoded = hash_to_fr(vector["message"], vector["dst"])
                self.assertEqual(len(encoded), FR_LENGTH)
                self.assertEqual(encoded.hex(), vector["be"])
                self.assertEqual(runtime_be_to_fr_value(encoded), vector["element"])

    def test_output_is_below_modulus(self) -> None:
        for message in (b"", b"a", b"z" * 1000):
            self.assertLess(runtime_be_to_fr_value(hash_to_fr(message, b"OA-RT-CALL-v1")), FR_MODULUS)

    def test_not_plain_sha256_mod_reduction(self) -> None:
        import hashlib

        message, dst = b"abc", b"OA-RT-CALL-v1"
        naive = (
            int.from_bytes(hashlib.sha256(dst + message).digest(), "big") % FR_MODULUS
        ).to_bytes(32, "big")
        self.assertNotEqual(hash_to_fr(message, dst), naive)


class FrEndianTests(unittest.TestCase):
    def test_zero_one_and_max(self) -> None:
        for value in (0, 1, FR_MODULUS - 1):
            with self.subTest(value=value):
                be = fr_value_to_runtime_be(value)
                self.assertEqual(be, value.to_bytes(32, "big"))
                self.assertEqual(runtime_be_to_fr_value(be), value)
                self.assertEqual(runtime_be_to_c1_le(be), value.to_bytes(32, "little"))
                self.assertEqual(c1_le_to_runtime_be(value.to_bytes(32, "little")), be)

    def test_vector_round_trips(self) -> None:
        for vector in _VECTORS:
            be = bytes.fromhex(vector["be"])
            le = bytes.fromhex(vector["le"])
            with self.subTest(dst=vector["dst"]):
                self.assertEqual(c1_le_to_runtime_be(le), be)
                self.assertEqual(runtime_be_to_c1_le(be), le)
                self.assertEqual(c1_le_to_runtime_be(runtime_be_to_c1_le(be)), be)
                self.assertEqual(runtime_be_to_c1_le(c1_le_to_runtime_be(le)), le)

    def test_random_like_value_round_trip(self) -> None:
        value = 0x0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF
        be = fr_value_to_runtime_be(value % FR_MODULUS)
        self.assertEqual(runtime_be_to_fr_value(be), value % FR_MODULUS)

    def test_equal_to_modulus_rejected(self) -> None:
        for encoded in (
            FR_MODULUS.to_bytes(32, "big"),
            FR_MODULUS.to_bytes(32, "little"),
        ):
            with self.subTest(endianness="be" if encoded[0] == 0x73 else "le"):
                with self.assertRaises(BindingEncodingError) as ctx:
                    if encoded[0] == 0x73:
                        runtime_be_to_fr_value(encoded)
                    else:
                        c1_le_to_runtime_be(encoded)
                self.assertEqual(ctx.exception.code, "NON_CANONICAL_FR")

    def test_greater_than_modulus_rejected(self) -> None:
        too_big = (FR_MODULUS + 1).to_bytes(32, "big")
        with self.assertRaises(BindingEncodingError):
            runtime_be_to_fr_value(too_big)
        with self.assertRaises(BindingEncodingError):
            c1_le_to_runtime_be(too_big[::-1])
        with self.assertRaises(BindingEncodingError):
            fr_value_to_runtime_be(FR_MODULUS)

    def test_wrong_length_rejected(self) -> None:
        for encoded in (b"", b"\x00" * 31, b"\x00" * 33):
            with self.subTest(length=len(encoded)):
                with self.assertRaises(BindingEncodingError) as ctx:
                    runtime_be_to_fr_value(encoded)
                self.assertEqual(ctx.exception.code, "INVALID_FR_LENGTH")
                with self.assertRaises(BindingEncodingError):
                    c1_le_to_runtime_be(encoded)


if __name__ == "__main__":
    unittest.main()
