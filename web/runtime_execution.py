"""Server-side Runtime Profile management and Web execution service.

Profiles are trusted deployment configuration. They are never sourced from the
Web Agent CRUD tables or from an authorization request body. A profile selects
the Gateway/Coordinator endpoints, the Execution Grant issuer, the local
Executor identity and the canonical Resource Root ID used for both the budget
admission and the proof bundle.
"""

from __future__ import annotations

import hashlib
import json
import re
import threading
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping

from .validation import canonical_json_bytes

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from online_budget.adapter import OnlineBudgetExecutionAdapter
from online_budget.agent_runtime import (
    AgentToolRuntime,
    DelegatedAgentIdentity,
    RuntimeAllocationAdmission,
    RuntimeProofGate,
)
from online_budget.client import OnlineBudgetClient
from online_budget.executor import LocalToolRegistry, TrustedToolExecutor
from online_budget.grants import (
    GrantError,
    OnlineLeaseGrant,
    ToolPermission,
    issue_execution_grant_v2,
    validate_online_grant,
)
from online_budget.parent_delegation_runtime import (
    DELEGATION_ID_MISMATCH,
    ParentDelegationDenied,
    ParentDelegationTrustConfig,
    VerifiedParentDelegationContext,
    verify_parent_delegation_runtime,
)

ENV_RUNTIME_PROFILES = "WEB_RUNTIME_PROFILES"

_SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

# Fields of the Execution Grant that are fixed by deployment configuration.
# lease_id comes from the validated Online Lease, subject_id/audience come from
# the trusted Runtime Profile, allowed_tools are built from the Profile and the
# tool schema at issuance time, operation_id is supplied by the caller for the
# current Task, and signature_b64 is produced by the issuing function.
_TEMPLATE_STATIC_FIELDS = {
    "issuer_id",
    "grant_id",
    "context_digest",
    "issued_at",
    "expires_at",
    "quota_limit",
    "nonce",
    "parent_authorization_digest",
    "parent_authorization_nonce",
}

_PROFILE_KEYS = {
    "agent_id",
    "subject_id",
    "executor_id",
    "root_id",
    "scope_id",
    "resource_id",
    "vk_set_id",
    "requested_cost",
    "allowed_tools",
    "coordinator_url",
    "coordinator_id",
    "coordinator_key_id",
    "global_budget_id",
    "gateway_id",
    "gateway_private_key_hex",
    "coordinator_public_key_hex",
    "issuer_public_key_hex",
    "issuer_private_key_hex",
    "executor_private_key_hex",
    "lease_grant",
    "execution_grant",
    "database_dir",
}


class RuntimeProfileError(ValueError):
    """Raised when server-side Runtime Profile configuration is unusable."""


def _hex_key(value: Any, field: str) -> bytes:
    if not isinstance(value, str) or len(value) != 64:
        raise RuntimeProfileError(f"{field} must be a 32-byte lowercase hex key")
    try:
        return bytes.fromhex(value)
    except ValueError:
        raise RuntimeProfileError(f"{field} must be a 32-byte lowercase hex key") from None


def _require_text(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise RuntimeProfileError(f"{field} must be a non-empty string")
    return value


def _require_u64(value: Any, field: str, *, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise RuntimeProfileError(f"{field} must be an integer >= {minimum}")
    if value >= 2**64:
        raise RuntimeProfileError(f"{field} must fit in an unsigned 64-bit integer")
    return value


def _require_sha256(value: Any, field: str) -> str:
    if not isinstance(value, str) or not _SHA256_RE.match(value):
        raise RuntimeProfileError(f"{field} must be a sha256:<64 lowercase hex> digest")
    return value


def _require_hex64(value: Any, field: str) -> str:
    if not isinstance(value, str) or not _HEX64_RE.match(value):
        raise RuntimeProfileError(f"{field} must be a 64-character lowercase hex digest")
    return value


def _raw_public(key: Ed25519PublicKey) -> bytes:
    from cryptography.hazmat.primitives import serialization

    return key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def _validate_execution_grant_template(profile: "RuntimeProfile") -> None:
    template = profile.execution_grant_template
    if set(template) != _TEMPLATE_STATIC_FIELDS:
        missing = sorted(_TEMPLATE_STATIC_FIELDS - set(template))
        extra = sorted(set(template) - _TEMPLATE_STATIC_FIELDS)
        raise RuntimeProfileError(
            "execution_grant template fields are invalid "
            f"(missing={missing}, unexpected={extra})"
        )
    lease = profile.lease
    if _require_text(template["issuer_id"], "execution_grant.issuer_id") != lease.issuer_id:
        raise RuntimeProfileError("execution_grant.issuer_id must equal the lease issuer_id")
    if _require_text(template["grant_id"], "execution_grant.grant_id") != lease.grant_id:
        raise RuntimeProfileError("execution_grant.grant_id must equal the lease grant_id")
    context_digest = _require_sha256(
        template["context_digest"], "execution_grant.context_digest"
    )
    if context_digest != lease.context_digest:
        raise RuntimeProfileError("execution_grant.context_digest must equal the lease context_digest")
    issued_at = _require_u64(template["issued_at"], "execution_grant.issued_at")
    expires_at = _require_u64(template["expires_at"], "execution_grant.expires_at")
    if expires_at <= issued_at:
        raise RuntimeProfileError("execution_grant.expires_at must be after issued_at")
    if issued_at < lease.issued_at or expires_at > lease.expires_at:
        raise RuntimeProfileError(
            "execution_grant validity window must be within the Online Lease Grant window"
        )
    quota_limit = _require_u64(template["quota_limit"], "execution_grant.quota_limit", minimum=1)
    if quota_limit != lease.quota_limit:
        raise RuntimeProfileError("execution_grant.quota_limit must equal the lease quota_limit")
    if _require_text(template["nonce"], "execution_grant.nonce") != lease.nonce:
        raise RuntimeProfileError("execution_grant.nonce must equal the lease nonce")
    _require_hex64(
        template["parent_authorization_digest"],
        "execution_grant.parent_authorization_digest",
    )
    _require_text(
        template["parent_authorization_nonce"],
        "execution_grant.parent_authorization_nonce",
    )
    if _raw_public(profile.issuer_private_key.public_key()) != _raw_public(
        profile.issuer_public_key
    ):
        raise RuntimeProfileError(
            "issuer_private_key_hex does not match issuer_public_key_hex"
        )


@dataclass(frozen=True)
class RuntimeProfile:
    agent_id: str
    subject_id: str
    executor_id: str
    root_id: str
    scope_id: str
    resource_id: str
    vk_set_id: str
    requested_cost: int
    allowed_tools: tuple[str, ...]
    coordinator_url: str
    coordinator_id: str
    coordinator_key_id: str
    global_budget_id: str
    gateway_id: str
    gateway_private_key: Ed25519PrivateKey
    coordinator_public_key: Ed25519PublicKey
    issuer_public_key: Ed25519PublicKey
    issuer_private_key: Ed25519PrivateKey
    executor_private_key: Ed25519PrivateKey
    lease: OnlineLeaseGrant
    execution_grant_template: Mapping[str, Any]
    database_dir: Path

    @classmethod
    def from_dict(cls, value: Mapping[str, Any], *, base_dir: Path) -> "RuntimeProfile":
        if not isinstance(value, Mapping) or set(value) != _PROFILE_KEYS:
            raise RuntimeProfileError("runtime profile fields do not match schema")
        for name in (
            "agent_id", "subject_id", "executor_id", "root_id", "scope_id",
            "resource_id", "vk_set_id", "coordinator_url", "coordinator_id",
            "coordinator_key_id", "global_budget_id", "gateway_id",
        ):
            item = value.get(name)
            if not isinstance(item, str) or not item.strip():
                raise RuntimeProfileError(f"{name} must be a non-empty string")
        cost = value.get("requested_cost")
        if isinstance(cost, bool) or not isinstance(cost, int) or cost <= 0:
            raise RuntimeProfileError("requested_cost must be a positive integer")
        allowed = value.get("allowed_tools")
        if (
            not isinstance(allowed, list)
            or not allowed
            or any(not isinstance(item, str) or not item.strip() for item in allowed)
        ):
            raise RuntimeProfileError("allowed_tools must be a non-empty string list")
        lease_value = value.get("lease_grant")
        if not isinstance(lease_value, Mapping):
            raise RuntimeProfileError("lease_grant must be an object")
        template = value.get("execution_grant")
        if not isinstance(template, Mapping):
            raise RuntimeProfileError("execution_grant must be an object")
        database_dir = Path(str(value["database_dir"]))
        if not database_dir.is_absolute():
            database_dir = base_dir / database_dir
        try:
            lease = OnlineLeaseGrant.from_dict(lease_value)
        except GrantError as exc:
            raise RuntimeProfileError(
                f"invalid Online Lease Grant configuration: {exc}"
            ) from exc
        profile = cls(
            agent_id=str(value["agent_id"]),
            subject_id=str(value["subject_id"]),
            executor_id=str(value["executor_id"]),
            root_id=str(value["root_id"]),
            scope_id=str(value["scope_id"]),
            resource_id=str(value["resource_id"]),
            vk_set_id=str(value["vk_set_id"]),
            requested_cost=cost,
            allowed_tools=tuple(allowed),
            coordinator_url=str(value["coordinator_url"]),
            coordinator_id=str(value["coordinator_id"]),
            coordinator_key_id=str(value["coordinator_key_id"]),
            global_budget_id=str(value["global_budget_id"]),
            gateway_id=str(value["gateway_id"]),
            gateway_private_key=Ed25519PrivateKey.from_private_bytes(
                _hex_key(value["gateway_private_key_hex"], "gateway_private_key_hex")
            ),
            coordinator_public_key=Ed25519PublicKey.from_public_bytes(
                _hex_key(value["coordinator_public_key_hex"], "coordinator_public_key_hex")
            ),
            issuer_public_key=Ed25519PublicKey.from_public_bytes(
                _hex_key(value["issuer_public_key_hex"], "issuer_public_key_hex")
            ),
            issuer_private_key=Ed25519PrivateKey.from_private_bytes(
                _hex_key(value["issuer_private_key_hex"], "issuer_private_key_hex")
            ),
            executor_private_key=Ed25519PrivateKey.from_private_bytes(
                _hex_key(value["executor_private_key_hex"], "executor_private_key_hex")
            ),
            lease=lease,
            execution_grant_template=dict(template),
            database_dir=database_dir,
        )
        try:
            validate_online_grant(profile.lease)
        except GrantError as exc:
            raise RuntimeProfileError(
                f"invalid Online Lease Grant configuration: {exc}"
            ) from exc
        if profile.lease.subject_id != profile.subject_id:
            raise RuntimeProfileError("lease subject_id must equal profile subject_id")
        if profile.lease.coordinator_audience != profile.coordinator_id:
            raise RuntimeProfileError("lease audience must equal coordinator_id")
        if profile.gateway_id not in profile.lease.allowed_gateway_ids:
            raise RuntimeProfileError("gateway_id is not allowed by the Online Lease Grant")
        lease_tools = {permission.tool_name for permission in profile.lease.allowed_tools}
        if not set(profile.allowed_tools).issubset(lease_tools):
            raise RuntimeProfileError("allowed_tools exceed the Online Lease Grant")
        try:
            uuid.UUID(profile.root_id)
        except (ValueError, AttributeError, TypeError):
            raise RuntimeProfileError("root_id must be a UUID") from None
        _validate_execution_grant_template(profile)
        return profile

    def execution_grant(self, operation_id: str, *, registry: LocalToolRegistry) -> dict[str, Any]:
        template = self.execution_grant_template
        permissions = [
            ToolPermission(name, registry.schema_hash(name)) for name in self.allowed_tools
        ]
        return issue_execution_grant_v2(
            self.issuer_private_key,
            issuer_id=str(template["issuer_id"]),
            grant_id=str(template["grant_id"]),
            lease_id=self.lease.lease_id,
            subject_id=self.subject_id,
            audience=self.gateway_id,
            context_digest=str(template["context_digest"]),
            issued_at=int(template["issued_at"]),
            expires_at=int(template["expires_at"]),
            quota_limit=int(template["quota_limit"]),
            nonce=str(template["nonce"]),
            allowed_tools=permissions,
            parent_authorization_digest=str(template["parent_authorization_digest"]),
            parent_authorization_nonce=str(template["parent_authorization_nonce"]),
            operation_id=operation_id,
        )


def load_runtime_profiles(env: Mapping[str, str], root: Path) -> dict[str, RuntimeProfile]:
    """Load profiles keyed by Web Agent ID. Returns {} when not configured."""

    raw = str(env.get(ENV_RUNTIME_PROFILES, "")).strip()
    if not raw:
        return {}
    path = Path(raw)
    if not path.is_absolute():
        path = root / path
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise RuntimeProfileError(f"cannot read runtime profiles: {exc}") from None
    if not isinstance(payload, list):
        raise RuntimeProfileError("runtime profiles file must contain a JSON list")
    profiles: dict[str, RuntimeProfile] = {}
    for item in payload:
        profile = RuntimeProfile.from_dict(item, base_dir=path.parent)
        if profile.agent_id in profiles:
            raise RuntimeProfileError("duplicate runtime profile agent_id")
        profiles[profile.agent_id] = profile
    return profiles


# PAPER-PC-1A-T3: domain-separated payload digest for the Authorization Attempt.
# This is a LOCAL SHA-256, not an Fr and not a ZKP public input.
_PAYLOAD_DIGEST_DOMAIN = b"P2_5_1_WEB_AUTHORIZATION_PAYLOAD_V1\x00"


def authorization_payload_digest(
    *, task: Mapping[str, Any], arguments: Mapping[str, Any],
    proof_bundle: Mapping[str, Any], delegation_id: str | None,
    credential_digest: str | None,
) -> str:
    """Compute the stable, domain-separated digest of one authorization request.

    Covers the Task immutable execution fields, the full arguments and proof
    bundle, and (when present) the delegation id and its credential digest.
    A retry with identical content reproduces the same digest; a different
    payload for the same Task does not. This never relies on the client's
    ``arguments_digest`` alone.
    """
    immutable_fields = (
        "id", "op", "target", "resource", "role", "requested_cost",
        "arguments_digest", "assigned_agent_id", "root_task_commitment",
        "task_commitment", "parent_task_id", "subtask_index",
    )
    task_part = {name: task.get(name) for name in immutable_fields}
    material = canonical_json_bytes({
        "task": task_part,
        "arguments": dict(arguments),
        "proof_bundle": dict(proof_bundle),
        "delegation_id": delegation_id,
        "credential_digest": credential_digest,
    })
    return "sha256:" + hashlib.sha256(_PAYLOAD_DIGEST_DOMAIN + material).hexdigest()


@dataclass(frozen=True)
class PreparedTask:
    """Trusted, locally prepared runtime components for one operation.

    Produced by ``RuntimeExecutionService.prepare_task`` before any Authorization
    Attempt is created. Holds no budget/dispatch side effects.
    """

    profile: RuntimeProfile
    task: dict[str, Any]
    operation_id: str
    execution_grant: dict[str, Any]
    adapter: OnlineBudgetExecutionAdapter
    executor: TrustedToolExecutor
    gate: Any
    delegation_context: VerifiedParentDelegationContext | None = None


class AuthorizationEffectDenied(Exception):
    """Raised from a lifecycle hook when a CAS transition is not permitted."""


class AuthorizationRecoveryError(Exception):
    """Raised when a read-only recovery cannot safely establish budget state."""


class RuntimeExecutionService:
    """Builds one real AgentToolRuntime per profile and executes Web tasks."""

    def __init__(
        self,
        *,
        profiles: Mapping[str, RuntimeProfile],
        verifier: Any,
        parent_delegation_trust: ParentDelegationTrustConfig | None = None,
        clock: Callable[[], int] | None = None,
    ):
        if not callable(getattr(verifier, "verify", None)):
            raise RuntimeProfileError("runtime execution requires the official proof runner")
        if parent_delegation_trust is not None and not isinstance(
            parent_delegation_trust, ParentDelegationTrustConfig
        ):
            raise RuntimeProfileError("parent_delegation_trust has an invalid type")
        self.profiles = dict(profiles)
        self.verifier = verifier
        self.parent_delegation_trust = parent_delegation_trust
        self.clock = clock or (lambda: int(time.time()))
        self.registry = LocalToolRegistry()
        self._clients: dict[str, tuple[Any, OnlineBudgetExecutionAdapter, TrustedToolExecutor]] = {}

    def profile_for(self, agent_id: str) -> RuntimeProfile:
        profile = self.profiles.get(agent_id)
        if profile is None:
            raise RuntimeProfileError("no Runtime Profile is configured for this Agent")
        return profile

    def _components(self, profile: RuntimeProfile):
        cached = self._clients.get(profile.agent_id)
        if cached is not None:
            return cached
        profile.database_dir.mkdir(parents=True, exist_ok=True)
        client = OnlineBudgetClient(
            base_url=profile.coordinator_url,
            gateway_id=profile.gateway_id,
            gateway_private_key=profile.gateway_private_key,
            coordinator_public_key=profile.coordinator_public_key,
            coordinator_id=profile.coordinator_id,
            coordinator_key_id=profile.coordinator_key_id,
            trusted_coordinator_keys={
                profile.coordinator_key_id: profile.coordinator_public_key
            },
            global_budget_id=profile.global_budget_id,
        )
        adapter = OnlineBudgetExecutionAdapter(
            client=client,
            issuer_public_key=profile.issuer_public_key,
            global_budget_id=profile.global_budget_id,
            global_quota_limit=profile.lease.quota_limit,
            coordinator_id=profile.coordinator_id,
            receipt_cache_path=profile.database_dir / f"gateway-{profile.agent_id}.sqlite3",
        )
        executor = TrustedToolExecutor(
            executor_id=profile.executor_id,
            issuer_public_key=profile.issuer_public_key,
            coordinator_public_key=profile.coordinator_public_key,
            executor_private_key=profile.executor_private_key,
            database_path=profile.database_dir / f"executor-{profile.agent_id}.sqlite3",
            registry=self.registry,
        )
        cached = (client, adapter, executor)
        self._clients[profile.agent_id] = cached
        return cached

    def prepare_task(
        self,
        *,
        task: Mapping[str, Any],
        delegation_credential_wire: bytes | None = None,
    ) -> PreparedTask:
        """Validate profile and build local components WITHOUT external effects.

        This stage verifies the Runtime Profile, derives the fixed-operation
        Execution Grant, builds the Adapter/Executor/proof gate and performs
        local preflight checks. It never consumes budget and never dispatches a
        tool. For a delegated Task the caller must provide the exact wire that
        was persisted under ``Task.delegation_id``; a missing credential or
        missing trust configuration is rejected, never downgraded.
        """
        agent_id = task.get("assigned_agent_id")
        profile = self.profile_for(str(agent_id))
        tool_name = task.get("op")
        if tool_name not in profile.allowed_tools:
            raise RuntimeProfileError("task tool is not allowed by the Runtime Profile")
        if task.get("resource") != profile.resource_id:
            raise RuntimeProfileError("task resource does not match the Runtime Profile")
        if task.get("requested_cost") != profile.requested_cost:
            raise RuntimeProfileError("task requested_cost does not match the Runtime Profile")

        delegation_id = task.get("delegation_id")
        delegation_context: VerifiedParentDelegationContext | None = None
        delegated_identity: DelegatedAgentIdentity | None = None
        if delegation_id is not None:
            delegation_context = verify_parent_delegation_runtime(
                task=task,
                delegation_id=str(delegation_id),
                credential_wire=delegation_credential_wire,
                runtime_profile=profile,
                trust_config=self.parent_delegation_trust,
                now=self.clock(),
                tool_registry=self.registry,
            )
            delegated_identity = DelegatedAgentIdentity(
                parent_agent_commitment=delegation_context.trusted_parent_agent_commitment,
                child_agent_commitment=delegation_context.trusted_child_agent_commitment,
                # PI2 target: only the Parent-signed, T1/T2-verified Envelope is
                # trusted here; never the HTTP body, Proof Bundle or Web CRUD.
                child_terminal_credential_commitment=bytes.fromhex(
                    delegation_context.verified_envelope
                    .child_terminal_credential_commitment
                ),
            )
        elif delegation_credential_wire is not None:
            raise ParentDelegationDenied(
                DELEGATION_ID_MISMATCH,
                "a credential wire was supplied for a Task without delegation_id",
            )

        operation_id = str(task["id"])
        execution_grant = profile.execution_grant(operation_id, registry=self.registry)
        _, adapter, executor = self._components(profile)
        gate = RuntimeProofGate(
            verifier=self.verifier,
            resource_id=profile.resource_id,
            requested_cost=profile.requested_cost,
            vk_set_id=profile.vk_set_id,
            trusted_root_id=profile.root_id,
            delegated_identity=delegated_identity,
        )
        return PreparedTask(
            profile=profile, task=dict(task), operation_id=operation_id,
            execution_grant=execution_grant, adapter=adapter, executor=executor, gate=gate,
            delegation_context=delegation_context,
        )

    def bind_lease(self, prepared: PreparedTask) -> None:
        """Perform the initial Lease registration once, for a fresh attempt only."""
        prepared.adapter.bind_lease(prepared.execution_grant, prepared.profile.lease)

    @staticmethod
    def _runtime_for(prepared: PreparedTask, *, lifecycle=None,
                     preverified_budget_receipt=None) -> AgentToolRuntime:
        profile = prepared.profile
        return AgentToolRuntime(
            gateway_adapter=prepared.adapter,
            executor=prepared.executor,
            online_lease_grant=profile.lease,
            execution_grant=prepared.execution_grant,
            executor_id=profile.executor_id,
            allocation_admission=RuntimeAllocationAdmission(
                resource_root_id=profile.root_id,
                scope_id=profile.scope_id,
                amount=profile.requested_cost,
            ),
            proof_gate=prepared.gate,
            lifecycle=lifecycle,
            preverified_budget_receipt=preverified_budget_receipt,
        )

    def execute_prepared(
        self, prepared: PreparedTask, *, arguments: Mapping[str, Any],
        proof_bundle: Mapping[str, Any], lifecycle=None,
        preverified_budget_receipt: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Execute a prepared task. Budget/dispatch hooks fire at real boundaries."""
        runtime = self._runtime_for(
            prepared, lifecycle=lifecycle,
            preverified_budget_receipt=preverified_budget_receipt,
        )
        result = runtime.run_tool_call(
            tool_name=str(prepared.task.get("op")), arguments=arguments,
            proof_bundle=proof_bundle,
            preverified_budget_receipt=preverified_budget_receipt,
        )
        return {
            "operation_id": prepared.operation_id,
            "agent_id": prepared.profile.agent_id,
            "root_id": prepared.profile.root_id,
            "tool_name": prepared.task.get("op"),
            "result": result,
        }

    def lookup_budget_receipt(
        self, prepared: PreparedTask,
    ) -> dict[str, Any] | None:
        """Read-only Coordinator Lookup; never consumes or dispatches.

        Uses the existing ``OnlineBudgetClient.lookup_operation`` which already
        verifies the receipt signature and coordinator/budget/gateway/operation
        binding. Returns the receipt dict on ``found=true`` else None.
        """
        receipt = prepared.adapter.client.lookup_operation(prepared.operation_id)
        return None if receipt is None else receipt.as_dict()

    def lookup_budget_receipt_for_task(
        self, task: Mapping[str, Any],
    ) -> dict[str, Any] | None:
        """Read-only Coordinator Lookup for a persisted Task; no execution authority.

        This is deliberately independent of any ParentDelegation preflight: it
        answers only whether a historical budget effect already happened, so a
        restart can still recover a receipt after the Parent Key expired or was
        revoked. The Runtime Profile comes from the persisted
        ``assigned_agent_id`` and the Coordinator ``operation_id`` is the
        persisted ``Task.id`` (the HTTP body is never consulted).

        It builds no Execution Grant, performs no Proof Gate check, and never
        binds a lease, consumes budget or dispatches a tool. Receipt signature
        and coordinator/budget/gateway/operation binding verification are
        delegated unchanged to ``OnlineBudgetClient.lookup_operation``.
        """
        agent_id = task.get("assigned_agent_id")
        profile = self.profile_for(str(agent_id))
        operation_id = str(task["id"])
        client, _, _ = self._components(profile)
        receipt = client.lookup_operation(operation_id)
        return None if receipt is None else receipt.as_dict()

    def execute_with_preverified_budget_receipt(
        self, prepared: PreparedTask, *, arguments: Mapping[str, Any],
        proof_bundle: Mapping[str, Any], receipt: Mapping[str, Any],
        lifecycle=None,
    ) -> dict[str, Any]:
        """Continue Dispatch using an already-verified receipt, no re-consume."""
        return self.execute_prepared(
            prepared, arguments=arguments, proof_bundle=proof_bundle,
            lifecycle=lifecycle, preverified_budget_receipt=dict(receipt),
        )

    def execute(
        self,
        *,
        task: Mapping[str, Any],
        arguments: Mapping[str, Any],
        proof_bundle: Mapping[str, Any],
    ) -> dict[str, Any]:
        """Backward-compatible one-shot path (no authorization state machine)."""
        prepared = self.prepare_task(task=task)
        self.bind_lease(prepared)
        return self.execute_prepared(prepared, arguments=arguments, proof_bundle=proof_bundle)


__all__ = [
    "ENV_RUNTIME_PROFILES",
    "RuntimeExecutionService",
    "RuntimeProfile",
    "RuntimeProfileError",
    "load_runtime_profiles",
]
