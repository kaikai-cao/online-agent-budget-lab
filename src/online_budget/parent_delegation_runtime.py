"""Runtime ParentDelegation trust configuration and preflight (T4a).

This module deliberately reuses the frozen T1 codec and T2 Registry/Revocation
primitives.  It does not re-implement envelope parsing, Ed25519 verification,
Registry acceptance, revision tracking or revocation storage.  It only adds:

* the deployment-side ``WEB_PARENT_DELEGATION_CONFIG`` trust configuration;
* the ordered Runtime preflight that turns a stored credential into a
  ``VerifiedParentDelegationContext``;
* the host-side scope/cost/tool bindings that v1 enforces outside the circuit.

Every rejection is raised before the Proof CLI, Coordinator budget consumption
or Executor dispatch; callers must not convert a denial into a fallback path.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

from .executor import LocalToolRegistry, ToolExecutionDenied
from .parent_delegation import ParentDelegation, ParentDelegationError
from .parent_registry import (
    AGENT_SUBJECT_MISMATCH,
    MAX_REGISTRY_AGE,
    AgentRecord,
    AuthorityKeyPin,
    KeyRecord,
    ParentKeyRegistry,
    ParentRegistryError,
    RevocationStore,
    accept_parent_key_registry,
    verify_parent_delegation_against_registry,
)
from .runtime_commitments import terminal_exec_agent_commit

__all__ = [
    "ENV_PARENT_DELEGATION_CONFIG",
    "CREDENTIAL_EXPIRED",
    "CREDENTIAL_ISSUED_IN_FUTURE",
    "CREDENTIAL_MISSING",
    "CREDENTIAL_NOT_YET_VALID",
    "CHILD_COMMITMENT_MISMATCH",
    "CHILD_MISMATCH",
    "COST_EXCEEDED",
    "DELEGATION_ID_MISMATCH",
    "PARENT_COMMITMENT_MISMATCH",
    "ROLE_REQUIRED",
    "SCOPE_VIOLATION",
    "TOOL_MISMATCH",
    "TOOL_SCHEMA_MISMATCH",
    "TRUST_CONFIG_MISSING",
    "ParentDelegationDenied",
    "ParentDelegationTrustConfig",
    "ParentDelegationTrustConfigError",
    "VerifiedParentDelegationContext",
    "load_parent_delegation_trust_config",
    "validate_parent_delegation_trust",
    "verify_parent_delegation_runtime",
]

ENV_PARENT_DELEGATION_CONFIG = "WEB_PARENT_DELEGATION_CONFIG"

# Runtime preflight error codes.  Registry/key/revocation codes are reused
# verbatim from T2 (``ParentRegistryError.code``).
TRUST_CONFIG_MISSING = "TRUST_CONFIG_MISSING"
CREDENTIAL_MISSING = "CREDENTIAL_MISSING"
DELEGATION_ID_MISMATCH = "DELEGATION_ID_MISMATCH"
CREDENTIAL_NOT_YET_VALID = "CREDENTIAL_NOT_YET_VALID"
CREDENTIAL_EXPIRED = "CREDENTIAL_EXPIRED"
CREDENTIAL_ISSUED_IN_FUTURE = "CREDENTIAL_ISSUED_IN_FUTURE"
PARENT_COMMITMENT_MISMATCH = "PARENT_COMMITMENT_MISMATCH"
CHILD_MISMATCH = "CHILD_MISMATCH"
CHILD_COMMITMENT_MISMATCH = "CHILD_COMMITMENT_MISMATCH"
SCOPE_VIOLATION = "SCOPE_VIOLATION"
ROLE_REQUIRED = "ROLE_REQUIRED"
COST_EXCEEDED = "COST_EXCEEDED"
TOOL_MISMATCH = "TOOL_MISMATCH"
TOOL_SCHEMA_MISMATCH = "TOOL_SCHEMA_MISMATCH"

_ISSUED_IN_FUTURE_SKEW = 60
_CONFIG_FIELDS = frozenset({"registry_wire_path", "state_dir", "authority_key_pins"})
_PIN_FIELDS = frozenset({"key_id", "public_key_hex", "not_after"})
_MAX_U64 = (1 << 64) - 1


class ParentDelegationTrustConfigError(ValueError):
    """Raised when the deployment trust configuration is invalid."""


class ParentDelegationDenied(ToolExecutionDenied):
    """Fail-closed Runtime rejection carrying a stable, auditable code."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        self.message = message
        super().__init__(f"{code}: {message}")


@dataclass(frozen=True)
class ParentDelegationTrustConfig:
    """Deployment-only trust root for the Parent Key Registry.

    The authority pins are supplied by the operator; they are never read from
    the Registry wire itself, from the HTTP request or from Web Agent CRUD.
    """

    registry_wire_path: Path
    state_dir: Path
    authority_key_pins: tuple[AuthorityKeyPin, ...]


def _config_error(message: str) -> ParentDelegationTrustConfigError:
    return ParentDelegationTrustConfigError(message)


def _require_text(value: object, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise _config_error(f"{field} must be a non-empty string")
    return value


def _require_u64_or_null(value: object, field: str) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        raise _config_error(f"{field} must be a u64 integer or null")
    if value < 0 or value > _MAX_U64:
        raise _config_error(f"{field} must be an unsigned 64-bit integer or null")
    return value


def _require_public_key_hex(value: object, field: str) -> bytes:
    if not isinstance(value, str) or len(value) != 64:
        raise _config_error(f"{field} must be 64 lowercase hexadecimal characters")
    if any(character not in "0123456789abcdef" for character in value):
        raise _config_error(f"{field} must be 64 lowercase hexadecimal characters")
    return bytes.fromhex(value)


def _resolve(base: Path, value: object, field: str) -> Path:
    text = _require_text(value, field)
    path = Path(text)
    return path if path.is_absolute() else base / path


def _parse_pins(value: object) -> tuple[AuthorityKeyPin, ...]:
    if not isinstance(value, list) or not value:
        raise _config_error("authority_key_pins must be a non-empty list")
    pins: list[AuthorityKeyPin] = []
    seen: set[str] = set()
    for index, item in enumerate(value):
        if not isinstance(item, Mapping) or set(item) != _PIN_FIELDS:
            raise _config_error(
                f"authority_key_pins[{index}] must contain exactly "
                "key_id, public_key_hex and not_after"
            )
        key_id = _require_text(item["key_id"], f"authority_key_pins[{index}].key_id")
        if key_id in seen:
            raise _config_error(f"duplicate authority key_id {key_id!r}")
        seen.add(key_id)
        public_key = _require_public_key_hex(
            item["public_key_hex"], f"authority_key_pins[{index}].public_key_hex"
        )
        not_after = _require_u64_or_null(
            item["not_after"], f"authority_key_pins[{index}].not_after"
        )
        pins.append(AuthorityKeyPin(key_id, public_key, not_after))
    return tuple(pins)


def load_parent_delegation_trust_config(
    env: Mapping[str, str], root: Path
) -> ParentDelegationTrustConfig | None:
    """Load ``WEB_PARENT_DELEGATION_CONFIG``; return None when unset.

    Relative paths are anchored at the configuration file directory.  The
    function only parses configuration; call :func:`validate_parent_delegation_trust`
    at startup to verify the Registry signature, freshness, revision and
    revocation state.
    """

    raw = str(env.get(ENV_PARENT_DELEGATION_CONFIG, "")).strip()
    if not raw:
        return None
    config_path = Path(raw)
    if not config_path.is_absolute():
        config_path = root / config_path
    try:
        payload = json.loads(config_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise _config_error(f"cannot read parent delegation config: {exc}") from None
    if not isinstance(payload, Mapping):
        raise _config_error("parent delegation config must be a JSON object")
    if set(payload) != _CONFIG_FIELDS:
        missing = sorted(_CONFIG_FIELDS - set(payload))
        extra = sorted(set(payload) - _CONFIG_FIELDS)
        raise _config_error(
            f"parent delegation config fields are invalid (missing={missing}, extra={extra})"
        )
    base = config_path.parent
    registry_wire_path = _resolve(base, payload["registry_wire_path"], "registry_wire_path")
    state_dir = _resolve(base, payload["state_dir"], "state_dir")
    if not registry_wire_path.is_file():
        raise _config_error("registry_wire_path must reference an existing file")
    if state_dir.exists() and not state_dir.is_dir():
        raise _config_error("state_dir must be a directory")
    return ParentDelegationTrustConfig(
        registry_wire_path=registry_wire_path,
        state_dir=state_dir,
        authority_key_pins=_parse_pins(payload["authority_key_pins"]),
    )


def validate_parent_delegation_trust(
    config: ParentDelegationTrustConfig, *, now: int
) -> ParentKeyRegistry:
    """Re-read the Registry wire and run the frozen T2 acceptance checks.

    Called at startup and again for every delegated authorization so a stale
    Registry object is never reused indefinitely.
    """

    if not isinstance(config, ParentDelegationTrustConfig):
        raise _config_error("config must be ParentDelegationTrustConfig")
    try:
        wire = config.registry_wire_path.read_bytes()
    except OSError as exc:
        raise ParentDelegationDenied(
            "REGISTRY_UNAVAILABLE", f"cannot read the trusted registry wire: {exc}"
        ) from None
    registry = accept_parent_key_registry(
        wire,
        config.authority_key_pins,
        state_dir=config.state_dir,
        now=now,
    )
    # Constructing the store proves the pre-existing revocation database and
    # its integrity digest are intact; it also initializes an empty store.
    RevocationStore(config.state_dir)
    if not (registry.issued_at <= now < registry.valid_until):
        raise ParentDelegationDenied("REGISTRY_STALE", "registry is outside its validity window")
    if now - registry.issued_at > MAX_REGISTRY_AGE:
        raise ParentDelegationDenied("REGISTRY_STALE", "registry exceeds MAX_REGISTRY_AGE")
    return registry


@dataclass(frozen=True)
class VerifiedParentDelegationContext:
    """Cryptographically verified delegation plus trusted identity bindings."""

    verified_envelope: ParentDelegation
    parent_agent_record: AgentRecord
    child_agent_record: AgentRecord
    verified_parent_key: KeyRecord
    trusted_parent_agent_commitment: bytes
    trusted_child_agent_commitment: bytes


def _require_profile(profile: Any) -> tuple[str, str]:
    agent_id = getattr(profile, "agent_id", None)
    subject_id = getattr(profile, "subject_id", None)
    if not isinstance(agent_id, str) or not agent_id:
        raise ParentDelegationDenied("PROFILE_INVALID", "Runtime Profile agent_id is unavailable")
    if not isinstance(subject_id, str) or not subject_id:
        raise ParentDelegationDenied("PROFILE_INVALID", "Runtime Profile subject_id is unavailable")
    return agent_id, subject_id


def _check_scope(envelope: ParentDelegation, task: Mapping[str, Any]) -> None:
    scope = envelope.scope
    for field in ("op", "target", "resource"):
        value = task.get(field)
        if not isinstance(value, str) or value not in getattr(scope, field):
            raise ParentDelegationDenied(
                SCOPE_VIOLATION, f"Task {field} is outside the delegation scope"
            )
    if scope.role is not None:
        role = task.get("role")
        if not isinstance(role, str) or not role:
            raise ParentDelegationDenied(ROLE_REQUIRED, "Task role is required by the delegation")
        if role not in scope.role:
            raise ParentDelegationDenied(SCOPE_VIOLATION, "Task role is outside the delegation scope")


def verify_parent_delegation_runtime(
    *,
    task: Mapping[str, Any],
    delegation_id: str,
    credential_wire: bytes | None,
    runtime_profile: Any,
    trust_config: ParentDelegationTrustConfig | None,
    now: int,
    tool_registry: LocalToolRegistry,
) -> VerifiedParentDelegationContext:
    """Run the ordered T4a preflight and return trusted identity context.

    Order: Registry trust -> envelope parse/lookup/signature/key times/revocation
    (frozen T2) -> delegation self time -> Parent/Child identity -> host-side
    scope/cost/tool bindings.  No Proof CLI, budget or dispatch is involved.
    """

    if trust_config is None:
        raise ParentDelegationDenied(
            TRUST_CONFIG_MISSING, "no Parent Delegation trust configuration is deployed"
        )
    if not isinstance(credential_wire, (bytes, bytearray)) or not credential_wire:
        raise ParentDelegationDenied(
            CREDENTIAL_MISSING, "the delegated Task has no stored credential wire"
        )
    if not isinstance(delegation_id, str) or not delegation_id:
        raise ParentDelegationDenied(DELEGATION_ID_MISMATCH, "delegation_id is unavailable")
    if isinstance(now, bool) or not isinstance(now, int) or now < 0:
        raise ParentDelegationDenied("INVALID_TIME", "runtime time is not a u64")

    # STEP 1: deployment-pinned Registry trust (signature/revision/digest/
    # freshness/revocation-store integrity).
    try:
        registry = validate_parent_delegation_trust(trust_config, now=now)
        revocations = RevocationStore(trust_config.state_dir)
    except ParentDelegationDenied:
        raise
    except ParentRegistryError as exc:
        raise ParentDelegationDenied(exc.code, exc.message) from None
    except (OSError, ValueError) as exc:
        raise ParentDelegationDenied("REGISTRY_INVALID", str(exc)) from None

    # STEPS 2-7: parse the untrusted envelope, compound-key lookup, Parent
    # signature, key validity at issuance and now, then key/serial revocation.
    try:
        envelope = verify_parent_delegation_against_registry(
            bytes(credential_wire), registry, now=now, revocations=revocations
        )
    except ParentRegistryError as exc:
        raise ParentDelegationDenied(exc.code, exc.message) from None
    except ParentDelegationError as exc:
        raise ParentDelegationDenied(exc.code, exc.message) from None

    # Bind the stored Task/Credential association only after the signature has
    # made the envelope fields trustworthy.
    if envelope.delegation_id != delegation_id or task.get("delegation_id") != delegation_id:
        raise ParentDelegationDenied(
            DELEGATION_ID_MISMATCH, "stored credential does not match the Task delegation_id"
        )

    # Delegation self time window.
    if envelope.not_before > now:
        raise ParentDelegationDenied(CREDENTIAL_NOT_YET_VALID, "delegation is not yet valid")
    if now >= envelope.expires_at:
        raise ParentDelegationDenied(CREDENTIAL_EXPIRED, "delegation has expired")
    if envelope.issued_at > now + _ISSUED_IN_FUTURE_SKEW:
        raise ParentDelegationDenied(
            CREDENTIAL_ISSUED_IN_FUTURE, "delegation issued_at exceeds the 60 second skew"
        )

    # STEP 8: Parent identity.
    parent_record = registry.lookup_agent(envelope.parent_agent_id)
    if parent_record.agent_id != envelope.parent_agent_id:
        raise ParentDelegationDenied(CHILD_MISMATCH, "Parent AgentRecord identity mismatch")
    if envelope.parent_agent_commitment != parent_record.agent_commitment.hex():
        raise ParentDelegationDenied(
            PARENT_COMMITMENT_MISMATCH, "delegation parent commitment does not match the Registry"
        )
    parent_key = registry.lookup_key(envelope.parent_agent_id, envelope.parent_key_id)

    # STEP 8: Child identity, including the Registry <-> Runtime Profile map.
    profile_agent_id, profile_subject_id = _require_profile(runtime_profile)
    child_record = registry.lookup_agent(envelope.child_agent_id)
    if task.get("assigned_agent_id") != envelope.child_agent_id:
        raise ParentDelegationDenied(
            CHILD_MISMATCH, "Task assigned_agent_id does not match the delegation child"
        )
    if child_record.agent_id != envelope.child_agent_id:
        raise ParentDelegationDenied(CHILD_MISMATCH, "Child AgentRecord identity mismatch")
    if child_record.agent_id != profile_agent_id:
        raise ParentDelegationDenied(
            CHILD_MISMATCH, "Runtime Profile agent_id does not match the Registry child agent"
        )
    if child_record.zkp_subject_id != profile_subject_id:
        raise ParentDelegationDenied(
            AGENT_SUBJECT_MISMATCH,
            "Runtime Profile subject_id does not match the Registry zkp_subject_id",
        )
    if envelope.child_agent_commitment != child_record.agent_commitment.hex():
        raise ParentDelegationDenied(
            CHILD_COMMITMENT_MISMATCH, "delegation child commitment does not match the Registry"
        )
    if terminal_exec_agent_commit(profile_subject_id) != child_record.agent_commitment:
        raise ParentDelegationDenied(
            AGENT_SUBJECT_MISMATCH,
            "Registry child commitment does not equal AgentCommit(Runtime Profile subject_id)",
        )

    # Host-side delegation scope (v1: frozen string Scope only).
    _check_scope(envelope, task)

    requested_cost = task.get("requested_cost")
    if (
        isinstance(requested_cost, bool)
        or not isinstance(requested_cost, int)
        or requested_cost < 0
        or requested_cost > envelope.cost_cap
    ):
        raise ParentDelegationDenied(COST_EXCEEDED, "Task requested_cost exceeds the delegation cap")

    tool_name = task.get("op")
    if envelope.tool_name != tool_name:
        raise ParentDelegationDenied(TOOL_MISMATCH, "delegation tool_name does not match the Task op")
    if not isinstance(tool_name, str) or not tool_name:
        raise ParentDelegationDenied(TOOL_MISMATCH, "Task op is unavailable")
    if envelope.tool_schema_hash != tool_registry.schema_hash(tool_name):
        raise ParentDelegationDenied(
            TOOL_SCHEMA_MISMATCH, "delegation tool_schema_hash does not match the local tool registry"
        )

    return VerifiedParentDelegationContext(
        verified_envelope=envelope,
        parent_agent_record=parent_record,
        child_agent_record=child_record,
        verified_parent_key=parent_key,
        trusted_parent_agent_commitment=parent_record.agent_commitment,
        trusted_child_agent_commitment=child_record.agent_commitment,
    )
