"""Tests for Runtime Agent/Resource commitments (I1.3-C-004-001)."""

from __future__ import annotations

import hashlib
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

import online_budget.runtime_commitments as runtime_commitments  # noqa: E402
from online_budget.runtime_commitments import (  # noqa: E402
    AGENT_COMMIT_DOMAIN,
    FR_LENGTH,
    FR_MODULUS,
    RESOURCE_COMMIT_DOMAIN,
    RESOURCE_ROOT_DST_V2,
    RESOURCE_ROOT_PREIMAGE_V2_LENGTH,
    RESOURCE_ROOT_SCHEMA_VERSION_V2,
    RuntimeCommitmentError,
    resource_root_commit,
    resource_root_commit_v2,
    resource_root_preimage_v2,
    terminal_exec_agent_commit,
    terminal_resource_commit,
)

# Cross-language vectors shared with
# experiments/p2_5_1_b3_3_1_auth_scope_chain/tests/runtime_commitment_vectors.rs.
AGENT_VECTORS = (
    (
        "agent-007",
        "1b63ec70d281be0afc1965a53b3b9f63b257cabaaa7cb3e29680d92463720fed",
    ),
    (
        "agent-\u03b1",
        "4dcd87fb1fea83756e69e17fcbfffccfae929fce7b16075b33c9e3ee1f2218c8",
    ),
)
RESOURCE_VECTORS = (
    (
        "resource://vault/customer-records",
        "484d06795e0b13823d6ef9da1effa5e59eda7780b9ced216e6915b2f8297c5cf",
    ),
    (
        "resource-001",
        "4231d7c1097353491ad2de3945a2a7e6031f2a9415e86175f9ba0f0d93411c47",
    ),
    (
        "resource-r1",
        "07ba6cba457dd8f1db34cbe03caf076b5764cb022fe4c69ed24cbc1c39041389",
    ),
)

# Test-only DST. No production DST is defined or frozen by this module.
TEST_ROOT_DST = b"OA-RT-TEST-RESOURCE-v1"
FR_MODULUS_HEX = (
    "73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001"
)
# Cross-language vectors generated independently with
# experiments/i1_3_c_binding_vectors::hash_to_fr_be (Rust, RFC 9380 XMD).
ROOT_VECTORS = (
    (
        "0" * 63 + "1",
        "25182a277de7bb67e3a3f0185a232c64d7516e5212e773e06bb2e04c7b4c156c",
    ),
    (
        "0" * 63 + "2",
        "3c0820bfec44c89e63f1e0d4b385148fd34072c45c791a34d11db1c8dc40aba0",
    ),
    (
        "73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000000",
        "3679e319a78b234efa0ea61132069c9f58541abf293ffa3f6748659488eebf44",
    ),
)


class RuntimeCommitmentTests(unittest.TestCase):
    def test_agent_fixed_vectors(self) -> None:
        for identifier, expected in AGENT_VECTORS:
            with self.subTest(identifier=identifier):
                self.assertEqual(
                    terminal_exec_agent_commit(identifier).hex(), expected
                )

    def test_resource_fixed_vectors(self) -> None:
        for identifier, expected in RESOURCE_VECTORS:
            with self.subTest(identifier=identifier):
                self.assertEqual(terminal_resource_commit(identifier).hex(), expected)

    def test_domains_are_frozen_and_distinct(self) -> None:
        self.assertEqual(AGENT_COMMIT_DOMAIN, "P2_5_1_AGENT_COMMIT_V1")
        self.assertEqual(RESOURCE_COMMIT_DOMAIN, "P2_5_1_ID_V1")
        self.assertNotEqual(AGENT_COMMIT_DOMAIN, RESOURCE_COMMIT_DOMAIN)
        self.assertNotEqual(
            terminal_exec_agent_commit("shared-id"),
            terminal_resource_commit("shared-id"),
        )

    def test_resource_commit_reuses_r_auth_identifier_domain(self) -> None:
        expected = int.from_bytes(
            hashlib.sha256(b"P2_5_1_ID_V1" + b"\x00" + b"resource-r1").digest(),
            "little",
        ) % FR_MODULUS
        self.assertEqual(
            terminal_resource_commit("resource-r1"),
            expected.to_bytes(FR_LENGTH, "big"),
        )

    def test_repeated_calls_are_stable(self) -> None:
        for identifier, _ in AGENT_VECTORS:
            self.assertEqual(
                terminal_exec_agent_commit(identifier),
                terminal_exec_agent_commit(identifier),
            )
        for identifier, _ in RESOURCE_VECTORS:
            self.assertEqual(
                terminal_resource_commit(identifier),
                terminal_resource_commit(identifier),
            )

    def test_distinct_identifiers_produce_distinct_commitments(self) -> None:
        self.assertNotEqual(
            terminal_exec_agent_commit("agent-007"),
            terminal_exec_agent_commit("agent-008"),
        )
        self.assertNotEqual(
            terminal_resource_commit("resource-001"),
            terminal_resource_commit("resource-002"),
        )

    def test_empty_identifiers_are_rejected(self) -> None:
        for func in (terminal_exec_agent_commit, terminal_resource_commit):
            with self.subTest(func=func.__name__):
                with self.assertRaises(RuntimeCommitmentError):
                    func("")

    def test_non_string_identifiers_are_rejected(self) -> None:
        for func in (terminal_exec_agent_commit, terminal_resource_commit):
            for bad in (None, 123, 1.5, True, b"agent-007", ["agent-007"]):
                with self.subTest(func=func.__name__, value=repr(bad)):
                    with self.assertRaises(RuntimeCommitmentError):
                        func(bad)

    def test_invalid_utf8_identifiers_are_rejected(self) -> None:
        for func in (terminal_exec_agent_commit, terminal_resource_commit):
            for bad in ("\ud800", "agent-\udfff"):
                with self.subTest(func=func.__name__, value=repr(bad)):
                    with self.assertRaises(RuntimeCommitmentError):
                        func(bad)

    def test_outputs_are_canonical_32_byte_big_endian_fr(self) -> None:
        outputs = [terminal_exec_agent_commit(identifier) for identifier, _ in AGENT_VECTORS]
        outputs += [
            terminal_resource_commit(identifier) for identifier, _ in RESOURCE_VECTORS
        ]
        for output in outputs:
            self.assertIsInstance(output, bytes)
            self.assertEqual(len(output), FR_LENGTH)
            value = int.from_bytes(output, "big")
            self.assertLess(value, FR_MODULUS)
            self.assertEqual(value.to_bytes(FR_LENGTH, "big"), output)


class ResourceRootCommitmentTests(unittest.TestCase):
    """RFC 9380 XMD Resource Root commitment primitive (A2 scope only)."""

    def test_rust_cross_language_vectors(self) -> None:
        for root_hex, expected in ROOT_VECTORS:
            with self.subTest(root=root_hex):
                output = resource_root_commit(bytes.fromhex(root_hex), dst=TEST_ROOT_DST)
                self.assertEqual(output.hex(), expected)

    def test_outputs_are_canonical_be_fr(self) -> None:
        for root_hex, _ in ROOT_VECTORS:
            output = resource_root_commit(bytes.fromhex(root_hex), dst=TEST_ROOT_DST)
            self.assertIsInstance(output, bytes)
            self.assertEqual(len(output), FR_LENGTH)
            value = int.from_bytes(output, "big")
            self.assertLess(value, FR_MODULUS)
            self.assertEqual(value.to_bytes(FR_LENGTH, "big"), output)

    def test_deterministic_and_input_sensitive(self) -> None:
        root_a = bytes.fromhex(ROOT_VECTORS[0][0])
        root_b = bytes.fromhex(ROOT_VECTORS[1][0])
        self.assertEqual(
            resource_root_commit(root_a, dst=TEST_ROOT_DST),
            resource_root_commit(root_a, dst=TEST_ROOT_DST),
        )
        self.assertNotEqual(
            resource_root_commit(root_a, dst=TEST_ROOT_DST),
            resource_root_commit(root_b, dst=TEST_ROOT_DST),
        )
        self.assertNotEqual(
            resource_root_commit(root_a, dst=TEST_ROOT_DST),
            resource_root_commit(root_a, dst=b"OA-RT-TEST-RESOURCE-v2"),
        )

    def test_r_minus_one_is_accepted(self) -> None:
        root = bytes.fromhex(ROOT_VECTORS[2][0])
        self.assertEqual(
            resource_root_commit(root, dst=TEST_ROOT_DST).hex(), ROOT_VECTORS[2][1]
        )

    def test_rejects_non_canonical_values(self) -> None:
        for bad_hex in (FR_MODULUS_HEX, FR_MODULUS_HEX[:-1] + "2"):
            with self.subTest(value=bad_hex):
                with self.assertRaises(RuntimeCommitmentError) as raised:
                    resource_root_commit(bytes.fromhex(bad_hex), dst=TEST_ROOT_DST)
                self.assertEqual(raised.exception.code, "NON_CANONICAL_RESOURCE_ROOT")

    def test_rejects_wrong_lengths(self) -> None:
        for bad in (b"\x00" * 31, b"\x00" * 33, b""):
            with self.subTest(length=len(bad)):
                with self.assertRaises(RuntimeCommitmentError) as raised:
                    resource_root_commit(bad, dst=TEST_ROOT_DST)
                self.assertEqual(raised.exception.code, "INVALID_RESOURCE_ROOT_LENGTH")

    def test_rejects_non_bytes_root(self) -> None:
        for bad in (
            None, "0" * 64, 1, 1.5, True, bytearray(32), memoryview(bytes(32)), [0] * 32,
        ):
            with self.subTest(value=repr(bad)):
                with self.assertRaises(RuntimeCommitmentError) as raised:
                    resource_root_commit(bad, dst=TEST_ROOT_DST)  # type: ignore[arg-type]
                self.assertEqual(raised.exception.code, "INVALID_RESOURCE_ROOT_TYPE")

    def test_rejects_invalid_dst(self) -> None:
        root = bytes.fromhex(ROOT_VECTORS[0][0])
        for bad, code in (
            ("OA-RT-TEST-RESOURCE-v1", "INVALID_DST_TYPE"),
            (bytearray(b"dst"), "INVALID_DST_TYPE"),
            (b"", "EMPTY_DST"),
            (b"a" * 256, "DST_TOO_LONG"),
        ):
            with self.subTest(dst=repr(bad)):
                with self.assertRaises(RuntimeCommitmentError) as raised:
                    resource_root_commit(root, dst=bad)  # type: ignore[arg-type]
                self.assertEqual(raised.exception.code, code)

    def test_isolated_from_identifier_commitment(self) -> None:
        root = bytes.fromhex(ROOT_VECTORS[0][0])
        committed = resource_root_commit(root, dst=TEST_ROOT_DST)
        self.assertNotEqual(committed, terminal_resource_commit("resource-001"))
        # The primitive must not depend on the identifier mapping at all.
        with mock.patch.object(
            runtime_commitments,
            "terminal_resource_commit",
            side_effect=AssertionError("identifier mapping must not be called"),
        ):
            self.assertEqual(resource_root_commit(root, dst=TEST_ROOT_DST), committed)
        # No production DST constant is introduced by this module.
        self.assertFalse(hasattr(runtime_commitments, "DST_RESOURCE"))


V2_VECTORS = (
    (
        "all_zero",
        "00" * 32,
        0, 0, 0,
        "010000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
        "0987da6213562b611291966ef7c6a3018529ef77211e5d645eb106c16b5ee03a",
    ),
    (
        "root_one",
        "00" * 31 + "01",
        0, 0, 0,
        "010000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000",
        "20a1ea69f92d5b0d7e9d5b8b71c5d4160ae8775b23a8c7b668f9c0dde9aad7a1",
    ),
    (
        "root_r_minus_one",
        "73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000000",
        0, 0, 0,
        "0173eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000000000000000000000000000000000000000000000000000000",
        "4cd78495979a0b9f236f03b0f79aa4a33d924db8f9e1347a569caac345fb18f5",
    ),
    (
        "mapping_only",
        "00" * 31 + "01",
        1, 0, 0,
        "010000000000000000000000000000000000000000000000000000000000000001000000000000000100000000000000000000000000000000",
        "650c7f4afeeec7f6530a36d6f895bdb2208ae97bc521a10d028e402b6a12c19c",
    ),
    (
        "epoch_only",
        "00" * 31 + "01",
        0, 1, 0,
        "010000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000010000000000000000",
        "456d431cc2f9b534ae34a1a2e833be8731ad25cf600885dc1dd45e98c4ba7b5c",
    ),
    (
        "ledger_only",
        "00" * 31 + "01",
        0, 0, 1,
        "010000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000001",
        "2c4188031e725fc8f71798115dc240a264a7f71602e7ba9cd276bb3270348a18",
    ),
    (
        "all_versions",
        "00" * 31 + "01",
        1, 2, 3,
        "010000000000000000000000000000000000000000000000000000000000000001000000000000000100000000000000020000000000000003",
        "3a1f934e4ba99c6f026918f07a22d7435d93d64034a9af547d618b5454ad4752",
    ),
    (
        "max_versions",
        "00" * 31 + "02",
        (1 << 64) - 1, (1 << 64) - 1, (1 << 64) - 1,
        "010000000000000000000000000000000000000000000000000000000000000002ffffffffffffffffffffffffffffffffffffffffffffffff",
        "5a65f773975481ee221b1456399f5ae6b4ddd2fc567b5e88e0f4ed4a966e43ff",
    ),
)


class ResourceRootCommitmentV2Tests(unittest.TestCase):
    """Frozen 57-byte V2 preimage and RFC 9380 commitment (A3-A1)."""

    def _commit(
        self, root_hex: str, mapping: int, epoch: int, ledger: int
    ) -> tuple[bytes, bytes]:
        root = bytes.fromhex(root_hex)
        preimage = resource_root_preimage_v2(
            root,
            schema_version=RESOURCE_ROOT_SCHEMA_VERSION_V2,
            mapping_version=mapping,
            map_epoch=epoch,
            ledger_state_version=ledger,
        )
        commit = resource_root_commit_v2(
            root,
            schema_version=RESOURCE_ROOT_SCHEMA_VERSION_V2,
            mapping_version=mapping,
            map_epoch=epoch,
            ledger_state_version=ledger,
            dst=RESOURCE_ROOT_DST_V2,
        )
        return preimage, commit

    def test_rust_cross_language_vectors(self) -> None:
        for name, root_hex, mapping, epoch, ledger, pre_hex, out_hex in V2_VECTORS:
            with self.subTest(vector=name):
                preimage, commit = self._commit(root_hex, mapping, epoch, ledger)
                self.assertEqual(preimage.hex(), pre_hex)
                self.assertEqual(commit.hex(), out_hex)
                self.assertEqual(len(preimage), RESOURCE_ROOT_PREIMAGE_V2_LENGTH)
                self.assertEqual(preimage[0], RESOURCE_ROOT_SCHEMA_VERSION_V2)
                self.assertEqual(len(commit), FR_LENGTH)
                self.assertLess(int.from_bytes(commit, "big"), FR_MODULUS)

    def test_deterministic_and_version_sensitive(self) -> None:
        root_hex = "00" * 31 + "01"
        base = self._commit(root_hex, 0, 0, 0)[1]
        self.assertEqual(self._commit(root_hex, 0, 0, 0)[1], base)
        for changed in ((1, 0, 0), (0, 1, 0), (0, 0, 1), (1, 2, 3)):
            self.assertNotEqual(self._commit(root_hex, *changed)[1], base)

    def test_boundary_values_accepted(self) -> None:
        _, zero_root = self._commit("00" * 32, 0, 0, 0)
        _, max_root = self._commit(
            "73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000000", 0, 0, 0
        )
        maximum = (1 << 64) - 1
        _, max_versions = self._commit("00" * 31 + "02", maximum, maximum, maximum)
        for value in (zero_root, max_root, max_versions):
            self.assertEqual(len(value), FR_LENGTH)
            self.assertLess(int.from_bytes(value, "big"), FR_MODULUS)

    def test_schema_version_is_frozen(self) -> None:
        root = bytes.fromhex("00" * 32)
        for bad in (0, 2, True, "1", None, 1.0):
            with self.subTest(schema=repr(bad)):
                with self.assertRaises(RuntimeCommitmentError) as raised:
                    resource_root_commit_v2(
                        root,
                        schema_version=bad,  # type: ignore[arg-type]
                        mapping_version=0,
                        map_epoch=0,
                        ledger_state_version=0,
                        dst=RESOURCE_ROOT_DST_V2,
                    )
                self.assertEqual(
                    raised.exception.code, "UNSUPPORTED_RESOURCE_ROOT_SCHEMA_VERSION"
                )

    def test_rejects_invalid_versions(self) -> None:
        root = bytes.fromhex("00" * 32)
        cases = (
            ("mapping_version", -1, "INVALID_MAPPING_VERSION_RANGE"),
            ("mapping_version", 1 << 64, "INVALID_MAPPING_VERSION_RANGE"),
            ("mapping_version", "1", "INVALID_MAPPING_VERSION_TYPE"),
            ("map_epoch", True, "INVALID_MAP_EPOCH_TYPE"),
            ("ledger_state_version", 1.5, "INVALID_LEDGER_STATE_VERSION_TYPE"),
        )
        for field, value, code in cases:
            kwargs = {
                "mapping_version": 0,
                "map_epoch": 0,
                "ledger_state_version": 0,
            }
            kwargs[field] = value
            with self.subTest(field=field, value=repr(value)):
                with self.assertRaises(RuntimeCommitmentError) as raised:
                    resource_root_commit_v2(
                        root,
                        schema_version=1,
                        dst=RESOURCE_ROOT_DST_V2,
                        **kwargs,  # type: ignore[arg-type]
                    )
                self.assertEqual(raised.exception.code, code)

    def test_rejects_bad_root(self) -> None:
        for bad, code in (
            (b"\x00" * 31, "INVALID_RESOURCE_ROOT_LENGTH"),
            (b"\x00" * 33, "INVALID_RESOURCE_ROOT_LENGTH"),
            ("00" * 32, "INVALID_RESOURCE_ROOT_TYPE"),
            (bytearray(32), "INVALID_RESOURCE_ROOT_TYPE"),
            (bytes.fromhex(FR_MODULUS_HEX), "NON_CANONICAL_RESOURCE_ROOT"),
        ):
            with self.subTest(root=repr(bad)[:40]):
                with self.assertRaises(RuntimeCommitmentError) as raised:
                    resource_root_commit_v2(
                        bad,  # type: ignore[arg-type]
                        schema_version=1,
                        mapping_version=0,
                        map_epoch=0,
                        ledger_state_version=0,
                        dst=RESOURCE_ROOT_DST_V2,
                    )
                self.assertEqual(raised.exception.code, code)

    def test_rejects_bad_dst(self) -> None:
        root = bytes.fromhex("00" * 32)
        for bad, code in (
            ("OA-RT-RESOURCE-v1", "INVALID_DST_TYPE"),
            (bytearray(b"dst"), "INVALID_DST_TYPE"),
            (b"", "EMPTY_DST"),
            (b"a" * 256, "DST_TOO_LONG"),
        ):
            with self.subTest(dst=repr(bad)[:40]):
                with self.assertRaises(RuntimeCommitmentError) as raised:
                    resource_root_commit_v2(
                        root,
                        schema_version=1,
                        mapping_version=0,
                        map_epoch=0,
                        ledger_state_version=0,
                        dst=bad,  # type: ignore[arg-type]
                    )
                self.assertEqual(raised.exception.code, code)

    def test_rejects_extra_fields(self) -> None:
        with self.assertRaises(TypeError):
            resource_root_commit_v2(
                bytes(32),
                schema_version=1,
                mapping_version=0,
                map_epoch=0,
                ledger_state_version=0,
                dst=RESOURCE_ROOT_DST_V2,
                extra_field=b"x",  # type: ignore[call-arg]
            )

    def test_a2_api_and_identifier_commitment_unchanged(self) -> None:
        # A2 must not secretly route through V2.
        with mock.patch.object(
            runtime_commitments,
            "resource_root_preimage_v2",
            side_effect=AssertionError("A2 must not call V2"),
        ):
            for root_hex, expected in ROOT_VECTORS:
                self.assertEqual(
                    resource_root_commit(bytes.fromhex(root_hex), dst=TEST_ROOT_DST).hex(),
                    expected,
                )
        _, v2_commit = self._commit("00" * 31 + "01", 0, 0, 0)
        self.assertNotEqual(v2_commit, terminal_resource_commit("resource-001"))
        self.assertNotEqual(v2_commit, resource_root_commit(bytes(32), dst=TEST_ROOT_DST))


if __name__ == "__main__":
    unittest.main()