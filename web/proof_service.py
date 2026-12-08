from __future__ import annotations

import base64
import binascii
import re
import uuid
from pathlib import Path
from typing import Any, Mapping

from .errors import WebError
from .proof_cli import (
    ProofCliConfig,
    ProofCliConfigError,
    ProofCliError,
    ProofCliInputError,
    ProofCliRunner,
    ProofCliTimeout,
)

ENV_PROOF_CLI_EXECUTABLE = "WEB_PROOF_CLI_EXECUTABLE"
ENV_PROOF_CLI_CONFIG_DIR = "WEB_PROOF_CLI_CONFIG_DIR"
ENV_PROOF_CLI_STATE_DIR = "WEB_PROOF_CLI_STATE_DIR"
ENV_PROOF_CLI_SIGNER_PUBKEY_HEX = "WEB_PROOF_CLI_SIGNER_PUBKEY_HEX"


class MalformedProofRequest(WebError):
    code = "MALFORMED_REQUEST"
    http_status = 400


class UnknownVkSet(WebError):
    code = "UNKNOWN_VK_SET"
    http_status = 422


class ProofRuntimeFailure(WebError):
    code = "PROOF_RUNTIME_FAILURE"
    http_status = 500


class ProofRuntimeTimeout(WebError):
    code = "PROOF_RUNTIME_TIMEOUT"
    http_status = 504


_HTTP_200_OUTCOMES = frozenset({"VALID", "PROOF_INVALID", "ROOT_UNTRUSTED"})

_FR_RE = re.compile(r"^[0-9a-f]{64}$")
_U64_RE = re.compile(r"^(0|[1-9][0-9]*)$")
_MAX_U64 = 18446744073709551615

_REQUIRED_TOP = (
    "authorization_request_id",
    "o2_proof",
    "r_auth_proof",
    "b318_proof",
    "o2_public_inputs",
    "r_auth_public_inputs",
    "b318_public_inputs",
    "vk_set_id",
    "resource_edge_root_id",
)
_ALLOWED_TOP = frozenset(_REQUIRED_TOP)

_O2_FIELDS = frozenset(
    {"approval_tag", "request_commit", "policy_version", "op_digest", "nullifier"}
)
_RAUTH_FIELDS = frozenset(
    {
        "root_authorization_commit",
        "terminal_credential_commitment",
        "root_task_commit",
        "subtask_commit",
        "assignment_commit",
        "task_commit",
        "parent_agent_commit",
        "o2_request_commit",
        "o2_policy_version",
        "o2_op_digest",
        "allocation_state_commit",
        "o2_edge_binding_commit",
        "resource_edge_root_commit",
        "terminal_arguments_commit",
        "terminal_requested_cost",
        "terminal_exec_agent_commit",
        "terminal_resource_commit",
    }
)
_B318_FIELDS = frozenset(
    {
        "expected_allocation_state_commit",
        "expected_o2_request_commit",
        "expected_o2_edge_binding_commit",
    }
)
_U64_FIELDS = frozenset({"policy_version", "o2_policy_version"})


def _require_uuid(value: Any, field: str) -> None:
    if not isinstance(value, str) or not value.strip():
        raise MalformedProofRequest(f"{field} must be a UUID string")
    try:
        uuid.UUID(value)
    except (ValueError, TypeError, AttributeError):
        raise MalformedProofRequest(f"{field} must be a valid UUID") from None


def _require_fr(value: Any, field: str) -> None:
    if not isinstance(value, str) or not _FR_RE.fullmatch(value):
        raise MalformedProofRequest(f"{field} must be 64 lowercase hexadecimal characters")


def _require_u64_decimal(value: Any, field: str) -> None:
    if not isinstance(value, str) or not _U64_RE.fullmatch(value):
        raise MalformedProofRequest(f"{field} must be a canonical u64 decimal string")
    if len(value) > 20 or int(value) > _MAX_U64:
        raise MalformedProofRequest(f"{field} is outside the u64 range")


def _require_base64_proof(value: Any, field: str) -> None:
    if not isinstance(value, str) or not value:
        raise MalformedProofRequest(f"{field} must be a non-empty Base64 string")
    try:
        decoded = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        raise MalformedProofRequest(f"{field} must be valid Base64") from None
    if not decoded:
        raise MalformedProofRequest(f"{field} must not decode to empty bytes")


def _require_public_inputs(value: Any, field: str, allowed: frozenset[str]) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise MalformedProofRequest(f"{field} must be an object")
    unknown = set(value) - allowed
    if unknown:
        raise MalformedProofRequest(f"{field} contains unknown fields")
    missing = allowed - set(value)
    if missing:
        raise MalformedProofRequest(f"{field} is missing required fields")
    for key in sorted(allowed):
        item = value[key]
        if key in _U64_FIELDS:
            _require_u64_decimal(item, f"{field}.{key}")
        else:
            _require_fr(item, f"{field}.{key}")
    return value


def validate_proof_verify_request(payload: Any) -> None:
    """Validate request shape before any CLI process is started."""
    if not isinstance(payload, dict):
        raise MalformedProofRequest("request body must be a JSON object")
    unknown = set(payload) - _ALLOWED_TOP
    if unknown:
        raise MalformedProofRequest("proof verify request contains unknown fields")
    missing = _ALLOWED_TOP - set(payload)
    if missing:
        raise MalformedProofRequest("proof verify request is missing required fields")

    _require_uuid(payload["authorization_request_id"], "authorization_request_id")
    _require_uuid(payload["resource_edge_root_id"], "resource_edge_root_id")
    for field in ("o2_proof", "r_auth_proof", "b318_proof"):
        _require_base64_proof(payload[field], field)

    vk_set_id = payload["vk_set_id"]
    if not isinstance(vk_set_id, str) or not vk_set_id.strip() or len(vk_set_id) > 256:
        raise MalformedProofRequest("vk_set_id must be a non-empty string")

    _require_public_inputs(payload["o2_public_inputs"], "o2_public_inputs", _O2_FIELDS)
    _require_public_inputs(payload["r_auth_public_inputs"], "r_auth_public_inputs", _RAUTH_FIELDS)
    _require_public_inputs(payload["b318_public_inputs"], "b318_public_inputs", _B318_FIELDS)


def load_proof_runner_from_env(env: Mapping[str, str], root: Path) -> ProofCliRunner | None:
    """Build one immutable runner at startup; return None when not configured."""
    raw_executable = str(env.get(ENV_PROOF_CLI_EXECUTABLE, "")).strip()
    raw_config_dir = str(env.get(ENV_PROOF_CLI_CONFIG_DIR, "")).strip()
    raw_state_dir = str(env.get(ENV_PROOF_CLI_STATE_DIR, "")).strip()
    raw_signer = str(env.get(ENV_PROOF_CLI_SIGNER_PUBKEY_HEX, "")).strip()
    if not all((raw_executable, raw_config_dir, raw_state_dir, raw_signer)):
        return None

    def resolve(value: str) -> Path:
        path = Path(value)
        return path if path.is_absolute() else root / path

    try:
        config = ProofCliConfig(
            executable=resolve(raw_executable),
            config_dir=resolve(raw_config_dir),
            state_dir=resolve(raw_state_dir),
            signer_public_key_hex=raw_signer,
        )
    except (ProofCliConfigError, OSError, TypeError, ValueError):
        return None
    return ProofCliRunner(config)


def verify_with_runner(runner: Any, payload: Mapping[str, Any], request_id: str) -> dict[str, Any]:
    """Map adapter results and failures to the frozen HTTP contract."""
    try:
        result = runner.verify(payload, request_id)
    except ProofCliInputError:
        raise MalformedProofRequest("proof verify request is malformed") from None
    except ProofCliTimeout:
        raise ProofRuntimeTimeout("proof runtime timed out") from None
    except ProofCliError:
        raise ProofRuntimeFailure("proof runtime failed") from None

    outcome = getattr(result, "outcome", None)
    if outcome in _HTTP_200_OUTCOMES:
        return {
            "request_id": result.request_id,
            "authorization_request_id": result.authorization_request_id,
            "outcome": outcome,
        }
    if outcome == "UNKNOWN_VK_SET":
        raise UnknownVkSet("vk_set_id is not available in the server-pinned registry")
    if outcome == "WIRE_ERROR":
        raise MalformedProofRequest("proof verify request wire format is malformed")
    raise ProofRuntimeFailure("proof runtime returned an unsupported outcome")


__all__ = [
    "ENV_PROOF_CLI_CONFIG_DIR",
    "ENV_PROOF_CLI_EXECUTABLE",
    "ENV_PROOF_CLI_SIGNER_PUBKEY_HEX",
    "ENV_PROOF_CLI_STATE_DIR",
    "MalformedProofRequest",
    "ProofRuntimeFailure",
    "ProofRuntimeTimeout",
    "UnknownVkSet",
    "load_proof_runner_from_env",
    "validate_proof_verify_request",
    "verify_with_runner",
]
