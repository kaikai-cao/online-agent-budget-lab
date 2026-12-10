"""P2.5.2 ParentScope and Delegation envelopes (V1).

These envelopes are separate from the legacy P2.5.1 ``ParentDelegation``
schema. They reuse only the Registry authority pins and Ed25519 utilities.
"""

from __future__ import annotations

import base64
import re
from dataclasses import dataclass
from typing import Any, Mapping, Sequence

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .canonical import canonical_json_bytes
from .p252_commitments import P252Commitments, Slot

_LOWER_HEX_32 = re.compile(r"^[0-9a-f]{32}$")
_U64_MAX = (1 << 64) - 1


class P252EnvelopeError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def _u64(value: Any, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= _U64_MAX:
        raise P252EnvelopeError("INVALID_FIELD", f"{name} must be a u64")
    return value


def _fr(value: Any, name: str) -> int:
    if isinstance(value, str) and value.isdigit():
        value = int(value, 10)
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise P252EnvelopeError("INVALID_FIELD", f"{name} must be a non-negative integer")
    return value


def _hex32(value: Any, name: str) -> str:
    if not isinstance(value, str) or not _LOWER_HEX_32.fullmatch(value):
        raise P252EnvelopeError("INVALID_FIELD", f"{name} must be 32 lowercase hex characters")
    return value


def _b64(value: Any, name: str) -> str:
    if not isinstance(value, str):
        raise P252EnvelopeError("INVALID_FIELD", f"{name} must be base64 text")
    try:
        base64.b64decode(value, validate=True)
    except ValueError as exc:
        raise P252EnvelopeError("INVALID_FIELD", f"{name} is not valid base64") from exc
    return value


def _slots(raw: Any) -> tuple[Slot, Slot, Slot, Slot]:
    if not isinstance(raw, Sequence) or isinstance(raw, (str, bytes)) or len(raw) != 4:
        raise P252EnvelopeError("INVALID_FIELD", "slots must contain exactly four entries")
    slots: list[Slot] = []
    for index, item in enumerate(raw):
        if not isinstance(item, Mapping):
            raise P252EnvelopeError("INVALID_FIELD", f"slot {index} must be an object")
        enabled = item.get("enabled")
        if not isinstance(enabled, bool):
            raise P252EnvelopeError("INVALID_FIELD", f"slot {index}.enabled must be boolean")
        slots.append(
            Slot(
                tool_id=_u64(item.get("tool_id"), f"slot {index}.tool_id"),
                schema_id=_u64(item.get("schema_id"), f"slot {index}.schema_id"),
                enabled=enabled,
            )
        )
    seen_disabled = False
    previous: tuple[int, int] | None = None
    for slot in slots:
        if slot.enabled:
            if seen_disabled:
                raise P252EnvelopeError("SLOT_ORDER", "enabled slot after a disabled slot")
            if previous is not None and (slot.tool_id, slot.schema_id) <= previous:
                raise P252EnvelopeError("SLOT_ORDER", "slots must be strictly increasing")
            previous = (slot.tool_id, slot.schema_id)
        else:
            if slot.tool_id != 0 or slot.schema_id != 0:
                raise P252EnvelopeError("DISABLED_SLOT_NOT_ZERO", "disabled slots must be (0,0,0)")
            seen_disabled = True
    return tuple(slots)  # type: ignore[return-value]


@dataclass(frozen=True)
class ParentScopeEnvelopeV1:
    parent_commit: int
    slots: tuple[Slot, Slot, Slot, Slot]
    parent_quota: int
    valid_from: int
    valid_until: int
    policy_version: int
    scope_nonce: str
    signature: str

    def payload(self) -> dict[str, Any]:
        return {
            "envelope_version": 1,
            "kind": "P252_PARENT_SCOPE_V1",
            "parent_commit": str(self.parent_commit),
            "slots": [
                {"tool_id": s.tool_id, "schema_id": s.schema_id, "enabled": s.enabled}
                for s in self.slots
            ],
            "parent_quota": self.parent_quota,
            "valid_from": self.valid_from,
            "valid_until": self.valid_until,
            "policy_version": self.policy_version,
            "scope_nonce": self.scope_nonce,
        }

    @staticmethod
    def from_dict(value: Mapping[str, Any]) -> "ParentScopeEnvelopeV1":
        if value.get("envelope_version") != 1 or value.get("kind") != "P252_PARENT_SCOPE_V1":
            raise P252EnvelopeError("VERSION_MISMATCH", "unsupported parent scope envelope")
        envelope = ParentScopeEnvelopeV1(
            parent_commit=_fr(value.get("parent_commit"), "parent_commit"),
            slots=_slots(value.get("slots")),
            parent_quota=_u64(value.get("parent_quota"), "parent_quota"),
            valid_from=_u64(value.get("valid_from"), "valid_from"),
            valid_until=_u64(value.get("valid_until"), "valid_until"),
            policy_version=_u64(value.get("policy_version"), "policy_version"),
            scope_nonce=_hex32(value.get("scope_nonce"), "scope_nonce"),
            signature=_b64(value.get("signature"), "signature"),
        )
        if envelope.valid_from >= envelope.valid_until:
            raise P252EnvelopeError("INVALID_VALIDITY", "scope valid_from must precede valid_until")
        return envelope

    def commitment(self, commitments: P252Commitments) -> int:
        nonce = int(self.scope_nonce, 16)
        return commitments.scope_commit_fields(
            self.parent_commit,
            self.slots,
            self.parent_quota,
            self.valid_from,
            self.valid_until,
            self.policy_version,
            nonce,
        )

    def contains(self, tool_id: int, schema_id: int) -> bool:
        return any(
            s.enabled and s.tool_id == tool_id and s.schema_id == schema_id for s in self.slots
        )


@dataclass(frozen=True)
class DelegationEnvelopeV1:
    parent_commit: int
    child_commit: int
    tool_id: int
    schema_id: int
    quota: int
    valid_from: int
    valid_until: int
    policy_version: int
    delegation_nonce: str
    signature: str

    def payload(self) -> dict[str, Any]:
        return {
            "envelope_version": 1,
            "kind": "P252_DELEGATION_V1",
            "parent_commit": str(self.parent_commit),
            "child_commit": str(self.child_commit),
            "tool_id": self.tool_id,
            "schema_id": self.schema_id,
            "quota": self.quota,
            "valid_from": self.valid_from,
            "valid_until": self.valid_until,
            "policy_version": self.policy_version,
            "delegation_nonce": self.delegation_nonce,
        }

    @staticmethod
    def from_dict(value: Mapping[str, Any]) -> "DelegationEnvelopeV1":
        if value.get("envelope_version") != 1 or value.get("kind") != "P252_DELEGATION_V1":
            raise P252EnvelopeError("VERSION_MISMATCH", "unsupported delegation envelope")
        envelope = DelegationEnvelopeV1(
            parent_commit=_fr(value.get("parent_commit"), "parent_commit"),
            child_commit=_fr(value.get("child_commit"), "child_commit"),
            tool_id=_u64(value.get("tool_id"), "tool_id"),
            schema_id=_u64(value.get("schema_id"), "schema_id"),
            quota=_u64(value.get("quota"), "quota"),
            valid_from=_u64(value.get("valid_from"), "valid_from"),
            valid_until=_u64(value.get("valid_until"), "valid_until"),
            policy_version=_u64(value.get("policy_version"), "policy_version"),
            delegation_nonce=_hex32(value.get("delegation_nonce"), "delegation_nonce"),
            signature=_b64(value.get("signature"), "signature"),
        )
        if envelope.valid_from >= envelope.valid_until:
            raise P252EnvelopeError(
                "INVALID_VALIDITY", "delegation valid_from must precede valid_until"
            )
        return envelope

    def commitment(self, commitments: P252Commitments) -> int:
        nonce = int(self.delegation_nonce, 16)
        return commitments.delegation_commit_fields(
            self.parent_commit,
            self.child_commit,
            self.tool_id,
            self.schema_id,
            self.quota,
            self.valid_from,
            self.valid_until,
            self.policy_version,
            nonce,
        )


def verify_envelope_signature(envelope: Any, public_key: bytes) -> None:
    signature = base64.b64decode(envelope.signature, validate=True)
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(
            signature, canonical_json_bytes(envelope.payload())
        )
    except (InvalidSignature, ValueError) as exc:
        raise P252EnvelopeError("SIGNATURE_INVALID", "envelope signature is invalid") from exc
