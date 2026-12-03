"""Protocol unit tests for the Rust Proof CLI subprocess adapter.

These tests use a controllable fake child process. They verify the Python
protocol/process boundary only; they do not execute the Rust binary and do not
claim any cryptographic verification.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
import uuid
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from web.proof_cli import (  # noqa: E402
    ENV_MANIFEST_SIGNER_PUBKEY_HEX,
    ENV_REQUEST_ID,
    MAX_CLI_STDIN_BYTES,
    MAX_CLI_STDOUT_BYTES,
    ProofCliConfig,
    ProofCliConfigError,
    ProofCliInputError,
    ProofCliInputTooLarge,
    ProofCliOutputTooLarge,
    ProofCliProcessError,
    ProofCliProtocolError,
    ProofCliResult,
    ProofCliRunner,
    ProofCliTimeout,
)


class FakeProcess:
    def __init__(self, returncode: int, *, timeout: bool = False) -> None:
        self.returncode = -1 if timeout else returncode
        self._timeout_once = timeout
        self.killed = False
        self.wait_calls = 0
        self.argv: list[str] | None = None
        self.env: dict[str, str] | None = None
        self.shell: bool | None = None
        self.stdin_bytes: bytes | None = None

    def wait(self, timeout: float | None = None) -> int:
        self.wait_calls += 1
        if self._timeout_once:
            self._timeout_once = False
            raise subprocess.TimeoutExpired(self.argv or ["cli"], timeout or 0)
        return self.returncode

    def kill(self) -> None:
        self.killed = True
        self.returncode = -9


class FakeLauncher:
    def __init__(
        self,
        *,
        stdout: bytes = b"",
        stderr: bytes = b"",
        returncode: int = 0,
        timeout: bool = False,
    ) -> None:
        self.stdout = stdout
        self.stderr = stderr
        self.returncode = returncode
        self.timeout = timeout
        self.calls = 0
        self.process: FakeProcess | None = None

    def __call__(
        self,
        argv: list[str],
        env: dict[str, str],
        stdin_file,
        stdout_file,
        stderr_file,
        *,
        shell: bool,
    ) -> FakeProcess:
        self.calls += 1
        stdin_bytes = stdin_file.read()
        stdout_file.write(self.stdout)
        stdout_file.flush()
        stderr_file.write(self.stderr)
        stderr_file.flush()
        process = FakeProcess(self.returncode, timeout=self.timeout)
        process.argv = list(argv)
        process.env = dict(env)
        process.shell = shell
        process.stdin_bytes = stdin_bytes
        self.process = process
        return process


class ProofCliAdapterTests(unittest.TestCase):
    def setUp(self) -> None:
        temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(temp_dir.cleanup)
        root = Path(temp_dir.name)

        self.executable = root / "p2-5-1-proof-verify-cli"
        self.executable.write_bytes(b"")
        self.config_dir = root / "config"
        self.config_dir.mkdir()
        self.state_dir = root / "state"
        self.state_dir.mkdir()
        self.signer = "ab" * 32
        self.config = ProofCliConfig(
            self.executable,
            self.config_dir,
            self.state_dir,
            self.signer,
        )

        self.request_id = str(uuid.uuid4())
        self.authorization_request_id = str(uuid.uuid4())
        self.request = {
            "authorization_request_id": self.authorization_request_id,
            "vk_set_id": "vk-set-1",
            "resource_edge_root_id": str(uuid.uuid4()),
        }

    def response(self, outcome: str = "VALID", **overrides) -> dict:
        payload = {
            "protocol_version": "1",
            "request_id": self.request_id,
            "outcome": outcome,
            "authorization_request_id": self.authorization_request_id,
        }
        payload.update(overrides)
        return payload

    def launcher(self, response: dict | None = None, **kwargs) -> FakeLauncher:
        stdout = b"" if response is None else json.dumps(response).encode("utf-8")
        return FakeLauncher(stdout=stdout, **kwargs)

    def run_response(self, response: dict, **kwargs) -> ProofCliResult:
        launcher = self.launcher(response, **kwargs)
        runner = ProofCliRunner(self.config, launcher=launcher)
        return runner.verify(self.request, self.request_id)

    def test_valid_result(self) -> None:
        result = self.run_response(self.response("VALID"))
        self.assertEqual(result.status, "VALID")
        self.assertEqual(result.outcome, "VALID")
        self.assertEqual(result.request_id, self.request_id)
        self.assertEqual(result.authorization_request_id, self.authorization_request_id)

    def test_proof_invalid_result(self) -> None:
        result = self.run_response(
            self.response("PROOF_INVALID", failure_code="ProofVerification(Groth16)")
        )
        self.assertEqual(result.status, "PROOF_INVALID")
        self.assertEqual(result.outcome, "PROOF_INVALID")
        self.assertNotIn("failure_code", result.public_dict())

    def test_root_untrusted_result(self) -> None:
        result = self.run_response(
            self.response("ROOT_UNTRUSTED", failure_code="RootTrust(StaleMapEpoch)")
        )
        self.assertEqual(result.status, "ROOT_UNTRUSTED")
        self.assertEqual(result.outcome, "ROOT_UNTRUSTED")
        self.assertNotEqual(result.outcome, "PROOF_INVALID")

    def test_wire_error_not_folded_into_proof_invalid(self) -> None:
        result = self.run_response(
            self.response("WIRE_ERROR", failure_code="Wire(MalformedRequest)")
        )
        self.assertEqual(result.status, "WIRE_ERROR")
        self.assertEqual(result.outcome, "WIRE_ERROR")
        self.assertNotEqual(result.outcome, "PROOF_INVALID")

    def test_unknown_vk_set_not_folded_into_proof_invalid(self) -> None:
        result = self.run_response(self.response("UNKNOWN_VK_SET"))
        self.assertEqual(result.outcome, "UNKNOWN_VK_SET")
        self.assertNotEqual(result.outcome, "PROOF_INVALID")

    def test_nonzero_exit_code_is_process_failure(self) -> None:
        launcher = self.launcher(None, returncode=7)
        runner = ProofCliRunner(self.config, launcher=launcher)
        with self.assertRaises(ProofCliProcessError) as caught:
            runner.verify(self.request, self.request_id)
        self.assertEqual(caught.exception.status, "CLI_NONZERO_EXIT")
        self.assertEqual(caught.exception.returncode, 7)

    def test_nonzero_exit_with_json_stdout_still_process_failure(self) -> None:
        launcher = self.launcher(self.response("VALID"), returncode=3)
        runner = ProofCliRunner(self.config, launcher=launcher)
        with self.assertRaises(ProofCliProcessError):
            runner.verify(self.request, self.request_id)

    def test_invalid_json_is_protocol_error(self) -> None:
        launcher = FakeLauncher(stdout=b"not-json")
        runner = ProofCliRunner(self.config, launcher=launcher)
        with self.assertRaises(ProofCliProtocolError):
            runner.verify(self.request, self.request_id)

    def test_multiple_json_objects_is_protocol_error(self) -> None:
        first = json.dumps(self.response("VALID")).encode("utf-8")
        second = json.dumps(self.response("VALID")).encode("utf-8")
        launcher = FakeLauncher(stdout=first + b"\n" + second)
        runner = ProofCliRunner(self.config, launcher=launcher)
        with self.assertRaises(ProofCliProtocolError):
            runner.verify(self.request, self.request_id)

    def test_protocol_version_mismatch(self) -> None:
        response = self.response("VALID", protocol_version="2")
        launcher = self.launcher(response)
        runner = ProofCliRunner(self.config, launcher=launcher)
        with self.assertRaises(ProofCliProtocolError):
            runner.verify(self.request, self.request_id)

    def test_request_id_mismatch(self) -> None:
        response = self.response("VALID", request_id=str(uuid.uuid4()))
        launcher = self.launcher(response)
        runner = ProofCliRunner(self.config, launcher=launcher)
        with self.assertRaises(ProofCliProtocolError):
            runner.verify(self.request, self.request_id)

    def test_authorization_request_id_mismatch(self) -> None:
        response = self.response(
            "VALID", authorization_request_id=str(uuid.uuid4())
        )
        launcher = self.launcher(response)
        runner = ProofCliRunner(self.config, launcher=launcher)
        with self.assertRaises(ProofCliProtocolError):
            runner.verify(self.request, self.request_id)

    def test_timeout_kills_and_reaps_process(self) -> None:
        launcher = self.launcher(self.response("VALID"), timeout=True)
        runner = ProofCliRunner(self.config, launcher=launcher)
        with self.assertRaises(ProofCliTimeout) as caught:
            runner.verify(self.request, self.request_id)
        self.assertEqual(caught.exception.status, "CLI_TIMEOUT")
        self.assertIsNotNone(launcher.process)
        assert launcher.process is not None
        self.assertTrue(launcher.process.killed)
        self.assertGreaterEqual(launcher.process.wait_calls, 2)

    def test_stdin_over_limit_is_rejected_before_spawn(self) -> None:
        launcher = self.launcher(self.response("VALID"))
        runner = ProofCliRunner(self.config, launcher=launcher)
        oversized = dict(self.request)
        oversized["blob"] = "x" * (MAX_CLI_STDIN_BYTES + 1)
        with self.assertRaises(ProofCliInputTooLarge):
            runner.verify(oversized, self.request_id)
        self.assertEqual(launcher.calls, 0)

    def test_stdout_over_limit_is_rejected_before_reading(self) -> None:
        launcher = FakeLauncher(stdout=b"x" * (MAX_CLI_STDOUT_BYTES + 1))
        runner = ProofCliRunner(self.config, launcher=launcher)
        with self.assertRaises(ProofCliOutputTooLarge):
            runner.verify(self.request, self.request_id)

    def test_relative_paths_are_rejected(self) -> None:
        with self.assertRaises(ProofCliConfigError):
            ProofCliConfig(
                Path("cli"), self.config_dir, self.state_dir, self.signer
            )
        with self.assertRaises(ProofCliConfigError):
            ProofCliConfig(
                self.executable, Path("config"), self.state_dir, self.signer
            )
        with self.assertRaises(ProofCliConfigError):
            ProofCliConfig(
                self.executable, self.config_dir, Path("state"), self.signer
            )

    def test_signer_key_format_is_rejected(self) -> None:
        for bad_key in ("AB" * 32, "ab" * 31, "ab" * 32 + "cd"):
            with self.subTest(bad_key=bad_key):
                with self.assertRaises(ProofCliConfigError):
                    ProofCliConfig(
                        self.executable, self.config_dir, self.state_dir, bad_key
                    )

    def test_shell_injection_characters_are_not_interpreted(self) -> None:
        launcher = self.launcher(self.response("VALID"))
        runner = ProofCliRunner(self.config, launcher=launcher)
        request = dict(self.request)
        request["note"] = '"; echo PWNED_SHELL_INJECTION '
        result = runner.verify(request, self.request_id)
        self.assertEqual(result.outcome, "VALID")
        self.assertIsNotNone(launcher.process)
        assert launcher.process is not None
        self.assertEqual(
            launcher.process.argv,
            [
                str(self.executable),
                "--config-dir",
                str(self.config_dir),
                "--state-dir",
                str(self.state_dir),
            ],
        )
        self.assertIs(launcher.process.shell, False)
        self.assertNotIn("PWNED_SHELL_INJECTION", " ".join(launcher.process.argv or []))

    def test_stderr_is_not_in_public_result(self) -> None:
        result = self.run_response(
            self.response("VALID"), stderr=b"STDERR_SECRET_DIAGNOSTIC"
        )
        public = result.public_dict()
        self.assertNotIn("stderr", public)
        self.assertNotIn("STDERR_SECRET_DIAGNOSTIC", str(public))

    def test_proof_bytes_do_not_leak_into_errors_or_public_result(self) -> None:
        marker = "LEAK_MARKER_PROOF_BYTES_9f3a"
        request = dict(self.request)
        request["proof"] = marker
        response = self.response("VALID", request_id=str(uuid.uuid4()))
        launcher = self.launcher(response, stderr=marker.encode("utf-8"))
        runner = ProofCliRunner(self.config, launcher=launcher)
        with self.assertRaises(ProofCliProtocolError) as caught:
            runner.verify(request, self.request_id)
        self.assertNotIn(marker, str(caught.exception))
        self.assertIsNone(caught.exception.__cause__)

    def test_environment_is_allowlisted(self) -> None:
        launcher = self.launcher(self.response("VALID"))
        runner = ProofCliRunner(self.config, launcher=launcher)
        with mock.patch.dict(
            os.environ,
            {
                "PATH": "/allowed/path",
                "SystemRoot": "C:\\Windows",
                "TEMP": "C:\\Temp",
                "SECRET_GATEWAY_TOKEN": "must-not-reach-cli",
            },
            clear=True,
        ):
            runner.verify(self.request, self.request_id)
        self.assertIsNotNone(launcher.process)
        assert launcher.process is not None
        env = launcher.process.env or {}
        self.assertEqual(env.get("PATH"), "/allowed/path")
        self.assertEqual(env.get(ENV_REQUEST_ID), self.request_id)
        self.assertEqual(env.get(ENV_MANIFEST_SIGNER_PUBKEY_HEX), self.signer)
        self.assertNotIn("SECRET_GATEWAY_TOKEN", env)

    def test_request_id_is_not_embedded_in_cryptographic_request(self) -> None:
        launcher = self.launcher(self.response("VALID"))
        runner = ProofCliRunner(self.config, launcher=launcher)
        request = dict(self.request)
        request["request_id"] = self.request_id
        with self.assertRaises(ProofCliInputError):
            runner.verify(request, self.request_id)
        self.assertEqual(launcher.calls, 0)


if __name__ == "__main__":
    unittest.main()
