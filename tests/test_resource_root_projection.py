"""Tests for the O9 Resource Root projection receiver (I1.3-C-004-004-A1).

Two categories:

1. Receiver-logic tests use a *fake child process* that emits fixed CLI
   responses. These test only the Python receiver (parsing, LE->BE, fail-closed,
   anti-forgery). They do NOT claim a real trust chain passed — that is covered
   by the Rust e2e tests which spawn the real CLI with a real signed config.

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
    ResourceRootProjectionError,
    RootProjectionRejected,
    RootProjectionUnavailable,
    VerifiedResourceRootProjection,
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


def ok_payload(le_hex: str) -> bytes:
    return json.dumps(
        {
            "protocol_version": PROJECTION_PROTOCOL_VERSION,
            "outcome": "OK",
            "failure_code": None,
            "resource_edge_root_le": le_hex,
        }
    ).encode("utf-8")


class CrossLanguageVectorTests(unittest.TestCase):
    def test_c1_le_maps_to_runtime_be_byte_for_byte(self) -> None:
        for name, le_hex, expected_be in C1_LE_VECTORS:
            with self.subTest(vector=name):
                cfg = make_config()
                with mock.patch(
                    "online_budget.resource_root_projection.subprocess.run",
                    return_value=FakeCompleted(0, ok_payload(le_hex)),
                ):
                    out = project_resource_root(
                        "root-1", cfg, env={"TEST_SIGNER_PUBKEY": "ab" * 32}
                    )
                self.assertEqual(len(out.resource_edge_root_be), FR_LENGTH)
                self.assertEqual(out.resource_edge_root_be.hex(), expected_be)
                self.assertLess(int.from_bytes(out.resource_edge_root_be, "big"), FR_MODULUS)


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

    def test_forged_dict_cannot_mark_verified(self) -> None:
        # A plain dict / `verified=true` marker cannot be passed as a trusted
        # bridge config; `project_resource_root` rejects anything that is not a
        # server-owned ProjectionBridgeConfig, and there is no public
        # from_dict/from_bytes constructor on the result type.
        forged = {
            "verified": True,
            "resource_edge_root_be": C1_LE_VECTORS[0][2],
        }
        with self.assertRaises(ResourceRootProjectionError):
            project_resource_root("root-1", forged, env={})  # type: ignore[arg-type]
        # The only issuer is the module-private token; the result type exposes
        # no classmethod/factory that accepts caller-supplied bytes.
        for factory in ("from_bytes", "from_dict", "from_raw", "verified"):
            self.assertFalse(
                hasattr(VerifiedResourceRootProjection, factory),
                f"unexpected public factory: {factory}",
            )


if __name__ == "__main__":
    unittest.main()
