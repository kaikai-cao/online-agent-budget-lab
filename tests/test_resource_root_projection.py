"""Tests for the O9 Resource Root projection receiver (I1.3-C-004-004-A1).

Two categories:

1. Receiver-logic tests use a *fake child process* that emits fixed CLI
   responses. These test only the Python receiver (parsing, LE->BE, fail-closed,
   inert result semantics). They do NOT claim a real trust chain passed — that is
   covered by the Rust e2e tests which spawn the real CLI with a real signed
   config. The Python result object itself is data, not a proof.

2. Cross-language vectors are LE hex strings emitted by the real C1
   `CanonicalFr::to_canonical_le_bytes()` codec (see Rust example
   `emit_le_vectors`); the expected BE is the same codec's Display. The Python
   receiver must map LE -> BE byte-for-byte identically.
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from online_budget.resource_root_projection import (
    PROJECTION_PROTOCOL_VERSION,
    ProjectionBridgeConfig,
    ResourceRootProjectionResult,
    ResourceRootProjectionError,
    RootProjectionRejected,
    RootProjectionUnavailable,
    project_resource_root,
)
from online_budget.runtime_binding_encoding import FR_LENGTH, FR_MODULUS

# Cross-language vectors produced by the real C1 CanonicalFr codec.
# le_hex = to_canonical_le_bytes() emitted verbatim as hex (raw LE byte order).
# be_hex = the same value in Runtime big-endian (c1_le_to_runtime_be output).
C1_LE_VECTORS = (
    (
        "zero",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000000",
    ),
    (
        "one",
        "0100000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000001",
    ),
    (
        "v12345",
        "3930000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000003039",
    ),
    (
        "r_minus_one",
        "00000000fffffffffe5bfeff02a4bd5305d8a10908d83933487d9d2953a7ed73",
        "73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000000",
    ),
)


class FakeCompleted:
    def __init__(self, returncode: int, stdout: bytes, stderr: bytes = b"") -> None:
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


def make_config() -> ProjectionBridgeConfig:
    return ProjectionBridgeConfig(
        cli_command=("fake-cli",),
        config_dir="C:/trusted/config",
        state_dir="C:/trusted/state",
        signer_pubkey_env="TEST_SIGNER_PUBKEY",
    )


def ok_payload(
    le_hex: str,
    mapping_version: int = 0,
    map_epoch: int = 0,
    ledger_state_version: int = 0,
) -> bytes:
    return json.dumps(
        {
            "protocol_version": PROJECTION_PROTOCOL_VERSION,
            "outcome": "OK",
            "failure_code": None,
            "resource_edge_root_le": le_hex,
            "mapping_version": mapping_version,
            "map_epoch": map_epoch,
            "ledger_state_version": ledger_state_version,
        }
    ).encode("utf-8")


class CrossLanguageVectorTests(unittest.TestCase):
    def test_c1_le_maps_to_runtime_be_byte_for_byte(self) -> None:
        for name, le_hex, expected_be in C1_LE_VECTORS:
            with self.subTest(vector=name):
                cfg = make_config()
                with mock.patch(
                    "online_budget.resource_root_projection.subprocess.run",
                    return_value=FakeCompleted(
                        0, ok_payload(le_hex, mapping_version=3, map_epoch=7, ledger_state_version=9)
                    ),
                ):
                    out = project_resource_root(
                        "root-1", cfg, env={"TEST_SIGNER_PUBKEY": "ab" * 32}
                    )
                self.assertEqual(len(out.resource_edge_root_be), FR_LENGTH)
                self.assertEqual(out.resource_edge_root_be.hex(), expected_be)
                self.assertLess(int.from_bytes(out.resource_edge_root_be, "big"), FR_MODULUS)
                self.assertEqual(
                    (out.mapping_version, out.map_epoch, out.ledger_state_version),
                    (3, 7, 9),
                )


class ReceiverFailClosedTests(unittest.TestCase):
    def test_root_untrusted_raises_rejected_without_projection(self) -> None:
        payload = json.dumps(
            {
                "protocol_version": PROJECTION_PROTOCOL_VERSION,
                "outcome": "ROOT_UNTRUSTED",
                "failure_code": "RootTrust(UnknownRootId)",
                "resource_edge_root_le": None,
            }
        ).encode("utf-8")
        cfg = make_config()
        with mock.patch(
            "online_budget.resource_root_projection.subprocess.run",
            return_value=FakeCompleted(0, payload),
        ):
            with self.assertRaises(RootProjectionRejected) as ctx:
                project_resource_root("root-1", cfg, env={"TEST_SIGNER_PUBKEY": "ab" * 32})
        self.assertEqual(ctx.exception.failure_code, "RootTrust(UnknownRootId)")

    def test_process_failure_never_yields_projection(self) -> None:
        cfg = make_config()
        with mock.patch(
            "online_budget.resource_root_projection.subprocess.run",
            return_value=FakeCompleted(1, b"", b"process failure"),
        ):
            with self.assertRaises(RootProjectionUnavailable):
                project_resource_root("root-1", cfg, env={"TEST_SIGNER_PUBKEY": "ab" * 32})

    def test_missing_signer_key_fails_closed(self) -> None:
        cfg = make_config()
        with self.assertRaises(RootProjectionUnavailable):
            project_resource_root("root-1", cfg, env={})

    def test_empty_root_id_rejected(self) -> None:
        cfg = make_config()
        with self.assertRaises(ResourceRootProjectionError):
            project_resource_root("", cfg, env={"TEST_SIGNER_PUBKEY": "ab" * 32})

    def test_wrong_length_le_rejected(self) -> None:
        cfg = make_config()
        with mock.patch(
            "online_budget.resource_root_projection.subprocess.run",
            return_value=FakeCompleted(0, ok_payload("00" * 31)),
        ):
            with self.assertRaises(RootProjectionUnavailable):
                project_resource_root("root-1", cfg, env={"TEST_SIGNER_PUBKEY": "ab" * 32})

    def test_non_canonical_fr_rejected(self) -> None:
        # 32-byte LE encoding of a value >= r must be rejected.
        # r itself in LE: 01000000ffff...7ed7 (increment of r-1).
        le_hex = "01000000fffffffffe5bfeff02a4bd5305d8a10908d83933487d9d2953a7ed7"
        cfg = make_config()
        with mock.patch(
            "online_budget.resource_root_projection.subprocess.run",
            return_value=FakeCompleted(0, ok_payload(le_hex)),
        ):
            with self.assertRaises(ResourceRootProjectionError):
                project_resource_root("root-1", cfg, env={"TEST_SIGNER_PUBKEY": "ab" * 32})

    def test_ok_result_carrying_failure_code_rejected(self) -> None:
        payload = json.dumps(
            {
                "protocol_version": PROJECTION_PROTOCOL_VERSION,
                "outcome": "OK",
                "failure_code": "RootTrust(Something)",
                "resource_edge_root_le": C1_LE_VECTORS[0][1],
            }
        ).encode("utf-8")
        cfg = make_config()
        with mock.patch(
            "online_budget.resource_root_projection.subprocess.run",
            return_value=FakeCompleted(0, payload),
        ):
            with self.assertRaises(RootProjectionUnavailable):
                project_resource_root("root-1", cfg, env={"TEST_SIGNER_PUBKEY": "ab" * 32})

    def test_untrusted_result_carrying_root_rejected(self) -> None:
        payload = json.dumps(
            {
                "protocol_version": PROJECTION_PROTOCOL_VERSION,
                "outcome": "ROOT_UNTRUSTED",
                "failure_code": "RootTrust(X)",
                "resource_edge_root_le": C1_LE_VECTORS[0][1],
            }
        ).encode("utf-8")
        cfg = make_config()
        with mock.patch(
            "online_budget.resource_root_projection.subprocess.run",
            return_value=FakeCompleted(0, payload),
        ):
            with self.assertRaises(RootProjectionUnavailable):
                project_resource_root("root-1", cfg, env={"TEST_SIGNER_PUBKEY": "ab" * 32})

    def test_protocol_version_mismatch_rejected(self) -> None:
        payload = json.dumps(
            {
                "protocol_version": "999",
                "outcome": "OK",
                "resource_edge_root_le": C1_LE_VECTORS[0][1],
            }
        ).encode("utf-8")
        cfg = make_config()
        with mock.patch(
            "online_budget.resource_root_projection.subprocess.run",
            return_value=FakeCompleted(0, payload),
        ):
            with self.assertRaises(RootProjectionUnavailable):
                project_resource_root("root-1", cfg, env={"TEST_SIGNER_PUBKEY": "ab" * 32})

    def test_missing_or_invalid_versions_fail_closed(self) -> None:
        cfg = make_config()
        base = {
            "protocol_version": PROJECTION_PROTOCOL_VERSION,
            "outcome": "OK",
            "failure_code": None,
            "resource_edge_root_le": C1_LE_VECTORS[0][1],
            "mapping_version": 0,
            "map_epoch": 0,
            "ledger_state_version": 0,
        }
        cases = []
        missing = dict(base)
        del missing["map_epoch"]
        cases.append(missing)
        for field, bad in (
            ("mapping_version", "3"),
            ("map_epoch", True),
            ("ledger_state_version", -1),
            ("ledger_state_version", 1 << 64),
        ):
            case = dict(base)
            case[field] = bad
            cases.append(case)
        for case in cases:
            with self.subTest(case=case):
                with mock.patch(
                    "online_budget.resource_root_projection.subprocess.run",
                    return_value=FakeCompleted(0, json.dumps(case).encode("utf-8")),
                ):
                    with self.assertRaises(RootProjectionUnavailable):
                        project_resource_root(
                            "root-1", cfg, env={"TEST_SIGNER_PUBKEY": "ab" * 32}
                        )

    def test_fabricated_values_cannot_bypass_real_cli_projection(self) -> None:
        # A fabricated result object carries no authority. The public entry
        # point accepts neither a result object as ``root_id`` nor one as a
        # bridge config, and it never spawns the CLI for such input.
        fabricated = ResourceRootProjectionResult(
            root_id="root-1",
            resource_edge_root_be=bytes(FR_LENGTH),
            mapping_version=0,
            map_epoch=0,
            ledger_state_version=0,
        )
        cfg = make_config()
        with mock.patch("online_budget.resource_root_projection.subprocess.run") as run:
            with self.assertRaises(ResourceRootProjectionError):
                project_resource_root(
                    fabricated, cfg, env={"TEST_SIGNER_PUBKEY": "ab" * 32}  # type: ignore[arg-type]
                )
            with self.assertRaises(ResourceRootProjectionError):
                project_resource_root(
                    "root-1", fabricated, env={"TEST_SIGNER_PUBKEY": "ab" * 32}  # type: ignore[arg-type]
                )
            with self.assertRaises(ResourceRootProjectionError):
                project_resource_root(
                    "root-1",
                    {"verified": True, "resource_edge_root_be": "00" * FR_LENGTH},
                    env={"TEST_SIGNER_PUBKEY": "ab" * 32},
                )  # type: ignore[arg-type]
            run.assert_not_called()

    def test_result_type_is_inert_data_without_trust_markers(self) -> None:
        # The result type is a plain carrier: no token, no verified flag and no
        # factory that could be mistaken for a verification API.
        for marker in ("verified", "_token", "_ISSUER", "from_bytes", "from_dict", "from_raw"):
            self.assertFalse(
                hasattr(ResourceRootProjectionResult, marker),
                f"unexpected trust marker or factory: {marker}",
            )
        fabricated = ResourceRootProjectionResult("root-1", bytes(FR_LENGTH), 0, 0, 0)
        self.assertEqual(fabricated.root_id, "root-1")
        self.assertEqual(fabricated.resource_edge_root_be, bytes(FR_LENGTH))


if __name__ == "__main__":
    unittest.main()
