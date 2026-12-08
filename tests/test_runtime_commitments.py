"""Tests for Runtime Agent/Resource commitments (I1.3-C-004-001)."""

from __future__ import annotations

import hashlib
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from online_budget.runtime_commitments import (  # noqa: E402
    AGENT_COMMIT_DOMAIN,
    FR_LENGTH,
    FR_MODULUS,
    RESOURCE_COMMIT_DOMAIN,
    RuntimeCommitmentError,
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


if __name__ == "__main__":
    unittest.main()
