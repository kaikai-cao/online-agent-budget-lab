#!/usr/bin/env python3
"""PAPER-M1.2-F1 runtime-aligned real-proof fixture end-to-end check.

This test is opt-in because it performs two Cargo invocations (the ignored
fixture exporter and the official CLI build):

    $env:P2_5_1_RUNTIME_FIXTURE_E2E = "1"
    python -m unittest tests.test_web_real_proof_cli_e2e -v

It verifies, against real Groth16 proofs:

1. the exported O2 / R_auth / B3.18 proofs are present and non-empty;
2. the four terminal public inputs equal the Python Runtime commitments byte
   for byte in the Runtime canonical big-endian Fr encoding;
3. the CLI wire strings are the canonical little-endian encoding of those same
   field values (this is the adapter wire codec, not a public-input edit);
4. the Root ID and VK Set ID equal the trusted fixture configuration;
5. the official Rust CLI independently returns ``VALID`` for the new fixture.

The test is deliberately read-only with respect to production code: it never
modifies the circuits, the public-input layout, the TrustAdapter, the CLI wire
protocol or the Python Runtime Gate.
"""
from __future__ import annotations

import base64
import json
import os
import subprocess
import sys
import tempfile
import unittest
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for entry in (ROOT, ROOT / "src"):
    if str(entry) not in sys.path:
        sys.path.insert(0, str(entry))

from online_budget.agent_runtime import (  # noqa: E402
    RuntimeProofGate,
    terminal_arguments_commit,
    terminal_exec_agent_commit,
    terminal_resource_commit,
)
from online_budget.tool_binding import arguments_digest  # noqa: E402
from web.proof_cli import ProofCliConfig, ProofCliRunner  # noqa: E402

ENABLE_ENV = "P2_5_1_RUNTIME_FIXTURE_E2E"
MANIFEST = ROOT / "experiments" / "p2_5_1_web_proof_adapter" / "Cargo.toml"
BIN_NAME = "p2-5-1-proof-verify-cli"
EXPORT_TEST = "export_runtime_aligned_fixture"

# Trusted configuration exported by `common_config::default_config()`.
TRUSTED_ROOT_ID = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
TRUSTED_VK_SET_ID = "vk-main-rauth17-v1"

SUBJECT_ID = "agent-m12-runtime"
RESOURCE_ID = "resource-m12-runtime"
ARGUMENTS = {"invoice_id": "INV-M12"}
REQUESTED_COST = 1

PROOF_FIELDS = ("o2_proof", "r_auth_proof", "b318_proof")
TERMINAL_FIELDS = (
    "terminal_arguments_commit",
    "terminal_exec_agent_commit",
    "terminal_resource_commit",
    "terminal_requested_cost",
)


def _runtime_commitments() -> dict[str, bytes]:
    return {
        "terminal_arguments_commit": terminal_arguments_commit(
            arguments_digest(ARGUMENTS)
        ),
        "terminal_exec_agent_commit": terminal_exec_agent_commit(SUBJECT_ID),
        "terminal_resource_commit": terminal_resource_commit(RESOURCE_ID),
        "terminal_requested_cost": REQUESTED_COST.to_bytes(32, "big"),
    }


def _run_cargo(label: str, args: list[str], env: dict[str, str] | None = None) -> str:
    proc = subprocess.run(
        ["cargo", *args],
        cwd=str(ROOT),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    if proc.returncode != 0:
        raise AssertionError(
            f"{label} failed with exit {proc.returncode}\n"
            f"--- stdout ---\n{proc.stdout[-4000:]}\n"
            f"--- stderr ---\n{proc.stderr[-4000:]}"
        )
    return proc.stdout


def _exporter_command() -> list[str]:
    return [
        "test",
        "--manifest-path",
        str(MANIFEST),
        "--test",
        "runtime_aligned_fixture_export",
        "--",
        "--ignored",
        "--exact",
        EXPORT_TEST,
    ]


def _snapshot(root: Path) -> list[tuple[str, bytes | None]]:
    """Recursively snapshot relative paths, directory markers and file bytes."""

    entries: list[tuple[str, bytes | None]] = []
    for path in sorted(root.rglob("*")):
        relative = path.relative_to(root).as_posix()
        entries.append((relative, path.read_bytes() if path.is_file() else None))
    return entries


class _RecordingProofCli:
    """Verifier adapter that records what the Gate hands to the real CLI."""

    def __init__(self, runner: ProofCliRunner) -> None:
        self._runner = runner
        self.payloads: list[dict] = []
        self.results: list[object] = []

    def verify(self, payload, request_id):
        self.payloads.append(payload)
        result = self._runner.verify(payload, request_id)
        self.results.append(result)
        return result


@unittest.skipUnless(
    os.environ.get(ENABLE_ENV) == "1",
    f"set {ENABLE_ENV}=1 to build and verify the real runtime-aligned fixture",
)
class RuntimeAlignedRealProofFixtureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.temp_root = Path(tempfile.mkdtemp(prefix="p2-5-1-f1-fixture-"))
        metadata = _run_cargo(
            "cargo-metadata",
            [
                "metadata",
                "--no-deps",
                "--format-version",
                "1",
                "--manifest-path",
                str(MANIFEST),
            ],
        )
        cls.target_dir = Path(json.loads(metadata)["target_directory"])

        fixture_env = dict(os.environ)
        fixture_env["P2_5_1_RUNTIME_FIXTURE_DIR"] = str(cls.temp_root)
        _run_cargo("fixture-export", _exporter_command(), env=fixture_env)

        cls.request = json.loads(
            (cls.temp_root / "request.json").read_text(encoding="utf-8")
        )
        cls.bindings = json.loads(
            (cls.temp_root / "runtime_bindings.json").read_text(encoding="utf-8")
        )
        cls.config_dir = cls.temp_root / "config"
        cls.signer_hex = (
            (cls.temp_root / "signer_public_key_hex.txt")
            .read_text(encoding="ascii")
            .strip()
        )

    def test_exported_proofs_are_present_and_non_empty(self) -> None:
        self.assertTrue((self.config_dir / "manifest.json").is_file())
        for name in ("o2.bin", "r_auth.bin", "b318.bin"):
            vk_path = self.config_dir / "vk" / name
            self.assertTrue(vk_path.is_file(), f"missing VK {vk_path}")
            self.assertGreater(vk_path.stat().st_size, 0)
        for field in PROOF_FIELDS:
            raw = base64.b64decode(self.request[field], validate=True)
            self.assertTrue(raw, f"{field} must not be empty")

    def test_runtime_terminal_bindings_match_byte_for_byte(self) -> None:
        expected = _runtime_commitments()
        for field in TERMINAL_FIELDS:
            self.assertEqual(
                self.bindings[field],
                expected[field].hex(),
                f"{field} must equal the Python Runtime commitment exactly",
            )

    def test_wire_fields_encode_the_same_field_values(self) -> None:
        expected = _runtime_commitments()
        wire_inputs = self.request["r_auth_public_inputs"]
        for field in TERMINAL_FIELDS:
            wire = bytes.fromhex(wire_inputs[field])
            # The official CLI wire codec is canonical little-endian; the
            # exposed Runtime commitments are canonical big-endian. The same
            # field value must therefore appear byte-reversed on the wire.
            self.assertEqual(
                wire,
                expected[field][::-1],
                f"{field} wire bytes must be the little-endian form of the "
                "Python Runtime commitment",
            )

    def test_root_and_vk_set_match_trusted_configuration(self) -> None:
        self.assertEqual(self.request["resource_edge_root_id"], TRUSTED_ROOT_ID)
        self.assertEqual(self.request["vk_set_id"], TRUSTED_VK_SET_ID)
        self.assertEqual(self.bindings["resource_edge_root_id"], TRUSTED_ROOT_ID)
        self.assertEqual(self.bindings["vk_set_id"], TRUSTED_VK_SET_ID)
        self.assertEqual(self.bindings["subject_id"], SUBJECT_ID)
        self.assertEqual(self.bindings["resource_id"], RESOURCE_ID)
        self.assertEqual(self.bindings["requested_cost"], REQUESTED_COST)
        # The signed config manifest must expose the same pinned identities.
        envelope = json.loads(
            (self.config_dir / "manifest.json").read_text(encoding="utf-8")
        )
        payload = json.loads(base64.b64decode(envelope["payload_b64"]))
        self.assertEqual(payload["vk_sets"][0]["id"], TRUSTED_VK_SET_ID)
        self.assertEqual(payload["root_records"][0]["id"], TRUSTED_ROOT_ID)

    def _cli_runner(self) -> ProofCliRunner:
        _run_cargo(
            "cli-build",
            ["build", "--manifest-path", str(MANIFEST), "--bin", BIN_NAME],
        )
        suffix = ".exe" if os.name == "nt" else ""
        executable = self.target_dir / "debug" / f"{BIN_NAME}{suffix}"
        self.assertTrue(executable.is_file(), f"CLI binary not found: {executable}")
        state_dir = self.temp_root / "state"
        state_dir.mkdir(parents=True, exist_ok=True)
        return ProofCliRunner(
            ProofCliConfig(
                executable=executable,
                config_dir=self.config_dir,
                state_dir=state_dir,
                signer_public_key_hex=self.signer_hex,
            )
        )

    def test_official_rust_cli_returns_valid(self) -> None:
        result = self._cli_runner().verify(self.request, str(uuid.uuid4()))
        self.assertEqual(result.outcome, "VALID")

    def test_gate_accepts_real_wire_bundle_and_cli_returns_valid(self) -> None:
        """PAPER-M1.2-A: Gate normalizes only for comparison.

        The same real bundle is accepted by the Gate and by the official CLI,
        and the CLI receives the original canonical little-endian payload.
        """

        recorder = _RecordingProofCli(self._cli_runner())
        gate = RuntimeProofGate(
            verifier=recorder,
            resource_id=RESOURCE_ID,
            requested_cost=REQUESTED_COST,
            vk_set_id=TRUSTED_VK_SET_ID,
            trusted_root_id=TRUSTED_ROOT_ID,
        )
        gate.enforce(
            payload=self.request,
            request_id=str(uuid.uuid4()),
            subject_id=SUBJECT_ID,
            arguments_digest=arguments_digest(ARGUMENTS),
        )
        self.assertEqual(len(recorder.payloads), 1)
        self.assertEqual(recorder.payloads[0], self.request)
        self.assertEqual(
            recorder.payloads[0]["r_auth_public_inputs"],
            self.request["r_auth_public_inputs"],
        )
        self.assertEqual(recorder.results[0].outcome, "VALID")

    # --- PAPER-M1.2-F1-R1: overwrite protection -------------------------------

    def test_export_creates_missing_target_directory(self) -> None:
        # The class-level export above already covers an existing empty
        # directory; this case covers a target whose parents do not exist.
        target = self.temp_root / "fresh" / "nested" / "fixture"
        self.assertFalse(target.exists())
        env = dict(os.environ)
        env["P2_5_1_RUNTIME_FIXTURE_DIR"] = str(target)
        _run_cargo("fixture-export-missing-dir", _exporter_command(), env=env)
        for name in ("request.json", "runtime_bindings.json", "signer_public_key_hex.txt"):
            self.assertTrue((target / name).is_file(), f"missing {name}")
        self.assertTrue((target / "config" / "manifest.json").is_file())
        for name in ("o2.bin", "r_auth.bin", "b318.bin"):
            self.assertTrue((target / "config" / "vk" / name).is_file())
        exported = json.loads((target / "request.json").read_text(encoding="utf-8"))
        for field in PROOF_FIELDS:
            self.assertTrue(base64.b64decode(exported[field], validate=True))

    def test_export_rejects_pre_existing_files_without_changes(self) -> None:
        scenarios = {
            "request.json": b'{"request": "keep"}\n',
            "runtime_bindings.json": b'{"bindings": "keep"}\n',
            "config/vk/o2.bin": b"vk-keep",
            "config/manifest.json": b'{"manifest": "keep"}\n',
        }
        for name, payload in scenarios.items():
            with self.subTest(preexisting=name):
                target = self.temp_root / "reject" / name.replace("/", "_")
                target.mkdir(parents=True)
                preexisting = target / name
                preexisting.parent.mkdir(parents=True, exist_ok=True)
                preexisting.write_bytes(payload)
                before = _snapshot(target)
                env = dict(os.environ)
                env["P2_5_1_RUNTIME_FIXTURE_DIR"] = str(target)
                proc = subprocess.run(
                    ["cargo", *_exporter_command()],
                    cwd=str(ROOT),
                    env=env,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                self.assertNotEqual(
                    proc.returncode, 0, "exporter must fail on a non-empty target"
                )
                self.assertIn("not empty", proc.stdout + proc.stderr)
                # No write happened: same entries, same bytes, no new files.
                self.assertEqual(_snapshot(target), before)
                self.assertEqual(preexisting.read_bytes(), payload)


if __name__ == "__main__":
    unittest.main()
