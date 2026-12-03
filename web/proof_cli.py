"""Rust Proof Verification CLI subprocess adapter.

This module is deliberately independent of the HTTP layer. It starts one CLI
process per verification request, keeps business outcomes separate from process
failures, and never returns Rust diagnostics to an API caller.

Size and timeout constants mirror the frozen Rust constants in
``experiments/p2_5_1_web_proof_adapter/src/limits.rs`` and the protocol version
in ``.../src/cli.rs``. They are repeated here only as numeric Python values;
no Rust source is modified and no conflicting limit is introduced.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import tempfile
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, BinaryIO, Mapping, Protocol

# Mirrors Rust limits.rs: MAX_CLI_STDIN_BYTES / MAX_CLI_STDOUT_BYTES /
# CLI_TOTAL_TIMEOUT_SECS, and cli.rs: CLI_PROTOCOL_VERSION.
MAX_CLI_STDIN_BYTES = 8 * 1024 * 1024
MAX_CLI_STDOUT_BYTES = 1024 * 1024
CLI_TOTAL_TIMEOUT_SECS = 30
CLI_PROTOCOL_VERSION = "1"

ENV_MANIFEST_SIGNER_PUBKEY_HEX = "P2_5_1_MANIFEST_SIGNER_PUBKEY_HEX"
ENV_REQUEST_ID = "P2_5_1_REQUEST_ID"

# Windows needs these to locate the loader, crypto/RNG facilities and temp
# files. No other Gateway environment variable is inherited.
_ENV_ALLOWLIST = ("PATH", "SystemRoot", "WINDIR", "TEMP", "TMP")

_SIGNER_RE = re.compile(r"[0-9a-f]{64}\Z")
_SEMANTIC_OUTCOMES = frozenset(
    {"VALID", "PROOF_INVALID", "ROOT_UNTRUSTED", "WIRE_ERROR", "UNKNOWN_VK_SET"}
)


class ProofCliError(Exception):
    """Base class for adapter, process and protocol failures."""

    status = "CLI_FAILURE"


class ProofCliConfigError(ProofCliError):
    status = "CLI_CONFIG_INVALID"


class ProofCliInputError(ProofCliError):
    status = "CLI_INPUT_INVALID"


class ProofCliInputTooLarge(ProofCliInputError):
    status = "CLI_INPUT_TOO_LARGE"


class ProofCliStartError(ProofCliError):
    status = "CLI_START_FAILED"


class ProofCliTimeout(ProofCliError):
    status = "CLI_TIMEOUT"


class ProofCliProcessError(ProofCliError):
    status = "CLI_NONZERO_EXIT"

    def __init__(self, returncode: int) -> None:
        super().__init__(f"CLI process exited with status {returncode}")
        self.returncode = returncode


class ProofCliOutputError(ProofCliError):
    status = "CLI_OUTPUT_ERROR"


class ProofCliOutputTooLarge(ProofCliOutputError):
    status = "CLI_OUTPUT_TOO_LARGE"


class ProofCliProtocolError(ProofCliOutputError):
    status = "CLI_PROTOCOL_ERROR"


@dataclass(frozen=True)
class ProofCliConfig:
    """Server-side immutable configuration; request data cannot override it."""

    executable: Path
    config_dir: Path
    state_dir: Path
    signer_public_key_hex: str

    def __post_init__(self) -> None:
        object.__setattr__(self, "executable", Path(self.executable))
        object.__setattr__(self, "config_dir", Path(self.config_dir))
        object.__setattr__(self, "state_dir", Path(self.state_dir))

        if not self.executable.is_absolute() or not self.executable.is_file():
            raise ProofCliConfigError("CLI executable must be an absolute path to a file")
        if not self.config_dir.is_absolute() or not self.config_dir.is_dir():
            raise ProofCliConfigError("trusted config directory must be an absolute directory")
        if not self.state_dir.is_absolute() or not self.state_dir.is_dir():
            raise ProofCliConfigError("state directory must be an absolute directory")
        if not isinstance(self.signer_public_key_hex, str) or not _SIGNER_RE.fullmatch(
            self.signer_public_key_hex
        ):
            raise ProofCliConfigError(
                "manifest signer public key must be 64 lowercase hexadecimal characters"
            )

    @property
    def argv(self) -> list[str]:
        return [
            str(self.executable),
            "--config-dir",
            str(self.config_dir),
            "--state-dir",
            str(self.state_dir),
        ]


@dataclass(frozen=True)
class ProofCliResult:
    """Internal, normalized semantic result.

    ``failure_code`` is internal diagnostics only. ``public_dict()`` is the only
    representation intended for a future HTTP layer and never contains stderr,
    proof bytes, signer material or Rust Debug strings.
    """

    status: str
    outcome: str
    request_id: str
    authorization_request_id: str | None
    failure_code: str | None = None

    def public_dict(self) -> dict[str, Any]:
        return {
            "request_id": self.request_id,
            "authorization_request_id": self.authorization_request_id,
            "status": self.status,
            "outcome": self.outcome,
        }


class ProcessHandle(Protocol):
    returncode: int

    def wait(self, timeout: float | None = None) -> int: ...

    def kill(self) -> None: ...


class ProcessLauncher(Protocol):
    def __call__(
        self,
        argv: list[str],
        env: dict[str, str],
        stdin_file: BinaryIO,
        stdout_file: BinaryIO,
        stderr_file: BinaryIO,
        *,
        shell: bool,
    ) -> ProcessHandle: ...


def _default_launcher(
    argv: list[str],
    env: dict[str, str],
    stdin_file: BinaryIO,
    stdout_file: BinaryIO,
    stderr_file: BinaryIO,
    *,
    shell: bool,
) -> ProcessHandle:
    return subprocess.Popen(
        argv,
        env=env,
        stdin=stdin_file,
        stdout=stdout_file,
        stderr=stderr_file,
        shell=shell,
        close_fds=True,
    )


class ProofCliRunner:
    """One CLI process per request, with strict protocol boundaries."""

    def __init__(
        self,
        config: ProofCliConfig,
        *,
        launcher: ProcessLauncher | None = None,
    ) -> None:
        self.config = config
        self._launcher: ProcessLauncher = launcher or _default_launcher

    def _environment(self, request_id: str) -> dict[str, str]:
        env = {name: os.environ[name] for name in _ENV_ALLOWLIST if name in os.environ}
        env[ENV_MANIFEST_SIGNER_PUBKEY_HEX] = self.config.signer_public_key_hex
        env[ENV_REQUEST_ID] = request_id
        return env

    @staticmethod
    def _serialize_request(request_json: Mapping[str, Any] | str | bytes) -> tuple[bytes, dict[str, Any]]:
        if isinstance(request_json, bytes):
            payload = request_json
        elif isinstance(request_json, str):
            payload = request_json.encode("utf-8")
        else:
            payload = json.dumps(
                request_json,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
            ).encode("utf-8")

        if len(payload) > MAX_CLI_STDIN_BYTES:
            raise ProofCliInputTooLarge("serialized CLI request exceeds 8 MiB")

        try:
            parsed = json.loads(payload.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ProofCliInputError("CLI request must be one UTF-8 JSON object") from exc
        if not isinstance(parsed, dict):
            raise ProofCliInputError("CLI request must be a JSON object")
        if "request_id" in parsed:
            raise ProofCliInputError("request_id must not be embedded in the cryptographic request")
        return payload, parsed

    @staticmethod
    def _parse_stdout(stdout_bytes: bytes) -> dict[str, Any]:
        try:
            text = stdout_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ProofCliProtocolError("CLI stdout is not UTF-8") from exc
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ProofCliProtocolError("CLI stdout must contain exactly one JSON object") from exc
        if not isinstance(parsed, dict):
            raise ProofCliProtocolError("CLI stdout must be a JSON object")
        return parsed

    def verify(
        self,
        request_json: Mapping[str, Any] | str | bytes,
        request_id: str,
    ) -> ProofCliResult:
        try:
            uuid.UUID(request_id)
        except (ValueError, TypeError, AttributeError) as exc:
            raise ProofCliInputError("request_id must be a UUID string") from exc

        payload, parsed_request = self._serialize_request(request_json)
        expected_authorization_request_id = parsed_request.get("authorization_request_id")

        env = self._environment(request_id)
        argv = self.config.argv

        try:
            with tempfile.TemporaryFile() as stdin_file, tempfile.TemporaryFile() as stdout_file, tempfile.TemporaryFile() as stderr_file:
                stdin_file.write(payload)
                stdin_file.seek(0)
                started = time.monotonic()
                try:
                    process = self._launcher(
                        argv,
                        env,
                        stdin_file,
                        stdout_file,
                        stderr_file,
                        shell=False,
                    )
                except OSError as exc:
                    raise ProofCliStartError("CLI process could not be started") from exc

                remaining = max(
                    0.0, CLI_TOTAL_TIMEOUT_SECS - (time.monotonic() - started)
                )
                try:
                    process.wait(timeout=remaining)
                except subprocess.TimeoutExpired as exc:
                    process.kill()
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        pass
                    raise ProofCliTimeout(
                        f"CLI process exceeded the {CLI_TOTAL_TIMEOUT_SECS}s total timeout"
                    ) from exc

                if process.returncode != 0:
                    raise ProofCliProcessError(process.returncode)

                stdout_size = os.fstat(stdout_file.fileno()).st_size
                if stdout_size > MAX_CLI_STDOUT_BYTES:
                    raise ProofCliOutputTooLarge("CLI stdout exceeds 1 MiB")
                stdout_file.seek(0)
                stdout_bytes = stdout_file.read(stdout_size)
        except ProofCliError:
            raise

        response = self._parse_stdout(stdout_bytes)
        if response.get("protocol_version") != CLI_PROTOCOL_VERSION:
            raise ProofCliProtocolError("CLI protocol_version is not '1'")
        if response.get("request_id") != request_id:
            raise ProofCliProtocolError("CLI request_id does not match the caller")

        outcome = response.get("outcome")
        if not isinstance(outcome, str) or outcome not in _SEMANTIC_OUTCOMES:
            raise ProofCliProtocolError("CLI outcome is not a recognized semantic outcome")

        if "authorization_request_id" in response:
            returned_authorization = response["authorization_request_id"]
            if not isinstance(returned_authorization, str):
                raise ProofCliProtocolError("CLI authorization_request_id has the wrong type")
            if returned_authorization != expected_authorization_request_id:
                raise ProofCliProtocolError(
                    "CLI authorization_request_id does not match the request"
                )

        failure_code = response.get("failure_code")
        if failure_code is not None and not isinstance(failure_code, str):
            raise ProofCliProtocolError("CLI failure_code has the wrong type")

        return ProofCliResult(
            status=outcome,
            outcome=outcome,
            request_id=request_id,
            authorization_request_id=(
                expected_authorization_request_id
                if isinstance(expected_authorization_request_id, str)
                else None
            ),
            failure_code=failure_code,
        )


__all__ = [
    "CLI_PROTOCOL_VERSION",
    "CLI_TOTAL_TIMEOUT_SECS",
    "ENV_MANIFEST_SIGNER_PUBKEY_HEX",
    "ENV_REQUEST_ID",
    "MAX_CLI_STDIN_BYTES",
    "MAX_CLI_STDOUT_BYTES",
    "ProofCliConfig",
    "ProofCliConfigError",
    "ProofCliError",
    "ProofCliInputError",
    "ProofCliInputTooLarge",
    "ProofCliOutputError",
    "ProofCliOutputTooLarge",
    "ProofCliProcessError",
    "ProofCliProtocolError",
    "ProofCliResult",
    "ProofCliRunner",
    "ProofCliStartError",
    "ProofCliTimeout",
]
