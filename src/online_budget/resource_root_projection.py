"""O9 trusted Resource Root projection receiver (I1.3-C-004-004-A1).

Python side of the Rust -> Runtime projection bridge. It calls the controlled
``p2-5-1-root-projection-cli`` binary, which loads the signed server
configuration, executes the full C.1 trust chain, and returns only the
validated ``resource_edge_root`` as 32-byte canonical little-endian hex.

Trust layering (the layers are deliberately kept distinct):

1. The Rust CLI executes the complete C.1 root trust chain (registry and key
   status/validity, publisher commitment, identity binding, record signature,
   Poseidon root commitment recomputation, freshness and persistent
   anti-rollback). Python never re-implements or replaces that verification.
2. This module only receives the CLI result and checks its structure, protocol
   version, failure code and the frozen C1 LE -> Runtime BE encoding. Any
   fault raises and produces nothing.
3. The returned object is an inert data carrier. It is NOT a cryptographic
   proof, NOT an unforgeable capability, and it carries no verification token
   or ``verified`` marker. Downstream code must not treat its type, its
   presence or any attribute as evidence that C.1 validation happened. The only
   thing that establishes that is the caller having invoked
   :func:`project_resource_root`, which runs the CLI. This module makes no
   claim about in-process resistance to arbitrary code execution.

* The only caller-supplied business value is ``root_id``. The CLI command,
  trusted config directory, state directory and pinned signer public key are
  supplied by the *server* through :class:`ProjectionBridgeConfig`; they are
  never taken from a Web request or an agent argument.
* This module does NOT accept a raw root record, a ``verified=true`` flag, a
  custom type tag, or a caller-provided Root byte string. There is no public
  path that marks such input as trusted.
* It performs no hash-to-field and computes no ``resource_root_commit``. The
  V2 commitment is computed by ``runtime_commitments.resource_root_commit_v2``
  from the returned values; no DST is consumed in this module. The only
  transformation here is the frozen C1 LE -> Runtime BE Fr conversion, with
  canonicality checks.

Fail-closed: any CLI/transport error, malformed response, untrusted outcome,
wrong length, non-canonical Fr or missing input raises a
:class:`ResourceRootProjectionError` and produces no projection.
"""

from __future__ import annotations

import json
import os
import subprocess
from dataclasses import dataclass
from typing import Mapping

from .runtime_binding_encoding import (
    FR_LENGTH,
    c1_le_to_runtime_be,
    runtime_be_to_fr_value,
)

__all__ = [
    "FR_LENGTH",
    "PROJECTION_PROTOCOL_VERSION",
    "ProjectionBridgeConfig",
    "ResourceRootProjectionError",
    "RootProjectionUnavailable",
    "RootProjectionRejected",
    "ResourceRootProjectionResult",
    "project_resource_root",
]

PROJECTION_PROTOCOL_VERSION = "1"

# Canonical env var consumed by the Rust CLI (`limits::ENV_MANIFEST_SIGNER_PUBKEY_HEX`).
# The Python receiver always injects the signer key under this exact name,
# regardless of which env var the server used to hand it to us.
_CLI_SIGNER_PUBKEY_ENV = "P2_5_1_MANIFEST_SIGNER_PUBKEY_HEX"
_ENV_SIGNER_PUBKEY = _CLI_SIGNER_PUBKEY_ENV
_MAX_STDOUT_BYTES = 1024 * 1024


class ResourceRootProjectionError(RuntimeError):
    """Base class for all projection failures (always fail closed)."""


class RootProjectionUnavailable(ResourceRootProjectionError):
    """Transport/protocol fault; projection outcome is uncertain."""


class RootProjectionRejected(ResourceRootProjectionError):
    """Server-side trust chain rejected the root (ROOT_UNTRUSTED)."""

    def __init__(self, failure_code: str) -> None:
        self.failure_code = failure_code
        super().__init__(f"root projection rejected: {failure_code}")


@dataclass(frozen=True)
class ProjectionBridgeConfig:
    """Server-owned configuration for the projection CLI.

    These values come from trusted deployment configuration, not from a caller
    request. The signer public key is injected via ``signer_pubkey_env`` (the
    process environment variable name) so the key value is never passed in an
    argument or a request payload.
    """

    cli_command: tuple[str, ...]
    config_dir: str
    state_dir: str
    signer_pubkey_env: str = _ENV_SIGNER_PUBKEY

    def __post_init__(self) -> None:
        if not self.cli_command:
            raise ResourceRootProjectionError("EMPTY_CLI_COMMAND")
        if not self.config_dir or not self.state_dir:
            raise ResourceRootProjectionError("MISSING_TRUSTED_PATHS")


@dataclass(frozen=True)
class ResourceRootProjectionResult:
    """Plain data carrier for one successful projection CLI round-trip.

    This object is inert data, not a security capability. Only
    :func:`project_resource_root` runs the C.1 validation CLI and checks its
    outcome before constructing this value. The type itself proves nothing: a
    caller already executing arbitrary code in this process can construct an
    equal instance directly. Downstream code must never use this type, a
    ``verified`` flag or any attribute as authorization; it may rely only on
    having called :func:`project_resource_root` and received this value.

    ``resource_edge_root_be`` is the 32-byte big-endian canonical Fr produced
    by the frozen C1 LE -> Runtime BE conversion. The three version fields are
    copied from the same verified C.1 record by the CLI; they are untrusted
    metadata until a commitment binds them, but they are never taken from a
    caller request.
    """

    root_id: str
    resource_edge_root_be: bytes
    mapping_version: int
    map_epoch: int
    ledger_state_version: int


def _decode_le_hex(text: object) -> bytes:
    if not isinstance(text, str) or len(text) != FR_LENGTH * 2:
        raise RootProjectionUnavailable("INVALID_LE_LENGTH")
    try:
        raw = bytes.fromhex(text)
    except ValueError as exc:
        raise RootProjectionUnavailable("INVALID_LE_HEX") from exc
    if len(raw) != FR_LENGTH:
        raise RootProjectionUnavailable("INVALID_LE_LENGTH")
    return raw


_U64_MAX = (1 << 64) - 1


def _require_u64(payload: Mapping[str, object], field: str) -> int:
    if field not in payload:
        raise RootProjectionUnavailable(f"MISSING_{field.upper()}")
    value = payload[field]
    if isinstance(value, bool) or not isinstance(value, int):
        raise RootProjectionUnavailable(f"INVALID_{field.upper()}")
    if not 0 <= value <= _U64_MAX:
        raise RootProjectionUnavailable(f"INVALID_{field.upper()}")
    return value


def project_resource_root(
    root_id: str,
    config: ProjectionBridgeConfig,
    *,
    env: Mapping[str, str] | None = None,
) -> ResourceRootProjectionResult:
    """Project the verified Resource Root for ``root_id``.

    Args:
        root_id: server-validated root identifier; the only business input.
        config: server-owned bridge configuration (CLI command and trusted
            paths). Never derived from a Web request or agent argument.
        env: environment mapping supplying the pinned signer public key.
            Defaults to ``os.environ``.

    Returns:
        A plain :class:`ResourceRootProjectionResult` data carrier with
        32-byte big-endian canonical Fr bytes. The object is not a proof; the
        C.1 validation happened only inside the CLI this function invoked.

    Raises:
        ResourceRootProjectionError: on any untrusted, malformed or failed
            result. No projection is produced.
    """
    if not isinstance(root_id, str) or not root_id:
        raise ResourceRootProjectionError("EMPTY_ROOT_ID")
    if not isinstance(config, ProjectionBridgeConfig):
        raise ResourceRootProjectionError("UNTRUSTED_BRIDGE_CONFIG")

    environ = os.environ if env is None else env
    signer_pubkey = environ.get(config.signer_pubkey_env)
    if not signer_pubkey:
        raise RootProjectionUnavailable("MISSING_SIGNER_PUBKEY")

    request = {
        "protocol_version": PROJECTION_PROTOCOL_VERSION,
        "command": "project_root",
        "root_id": root_id,
    }
    argv = list(config.cli_command) + [
        "--config-dir", config.config_dir,
        "--state-dir", config.state_dir,
    ]
    child_env = dict(environ)
    # Inject under the CLI's canonical name; the server-side source variable
    # (`signer_pubkey_env`) is only where *we* read the key from.
    child_env[_CLI_SIGNER_PUBKEY_ENV] = signer_pubkey

    try:
        completed = subprocess.run(
            argv,
            input=json.dumps(request).encode("utf-8"),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=child_env,
            timeout=30,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RootProjectionUnavailable("CLI_UNAVAILABLE") from exc

    if completed.returncode != 0:
        # A process failure is never a semantic projection result.
        raise RootProjectionUnavailable("CLI_PROCESS_FAILURE")
    if len(completed.stdout) > _MAX_STDOUT_BYTES:
        raise RootProjectionUnavailable("RESPONSE_TOO_LARGE")
    try:
        payload = json.loads(completed.stdout.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RootProjectionUnavailable("INVALID_RESPONSE_JSON") from exc
    if not isinstance(payload, dict):
        raise RootProjectionUnavailable("INVALID_RESPONSE_TYPE")
    if payload.get("protocol_version") != PROJECTION_PROTOCOL_VERSION:
        raise RootProjectionUnavailable("PROTOCOL_VERSION_MISMATCH")

    outcome = payload.get("outcome")
    if outcome == "ROOT_UNTRUSTED":
        code = payload.get("failure_code")
        if not isinstance(code, str) or not code:
            raise RootProjectionUnavailable("MISSING_FAILURE_CODE")
        if payload.get("resource_edge_root_le") is not None:
            raise RootProjectionUnavailable("UNTRUSTED_RESULT_CARRIES_ROOT")
        raise RootProjectionRejected(code)
    if outcome != "OK":
        raise RootProjectionUnavailable("UNKNOWN_OUTCOME")

    le = _decode_le_hex(payload.get("resource_edge_root_le"))
    if payload.get("failure_code") is not None:
        raise RootProjectionUnavailable("OK_RESULT_CARRIES_FAILURE")
    mapping_version = _require_u64(payload, "mapping_version")
    map_epoch = _require_u64(payload, "map_epoch")
    ledger_state_version = _require_u64(payload, "ledger_state_version")
    # Frozen C1 LE -> Runtime BE conversion. This also rejects non-canonical Fr
    # encodings (value >= r) and wrong lengths.
    be = c1_le_to_runtime_be(le)
    if len(be) != FR_LENGTH:
        raise RootProjectionUnavailable("INVALID_BE_LENGTH")
    runtime_be_to_fr_value(be)  # explicit canonicality re-check
    return ResourceRootProjectionResult(
        root_id,
        be,
        mapping_version,
        map_epoch,
        ledger_state_version,
    )
