from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from online_budget.canonical import b64encode, canonical_json_bytes, digest, verify_signature

EVENT_FIELDS = frozenset(
    {
        "event_type", "provider_id", "tenant_id", "client_id", "endpoint_scope",
        "request_ref", "request_digest", "txn", "jti",
        "outcome", "reason_code", "version_before", "version_after", "timestamp",
        "operation", "member_id", "group_id", "result",
    }
)

STATE_CHANGE_SET = "STATE_CHANGE_SET"
DECISION_EVIDENCE = "DECISION_EVIDENCE"


@dataclass(frozen=True)
class ProviderEvent:
    payload: dict[str, Any]
    signature_b64: str

    @property
    def event_digest(self) -> str:
        return digest({"payload": self.payload, "signature_b64": self.signature_b64})

    @property
    def event_type(self) -> str:
        return self.payload["event_type"]

    @property
    def jti(self) -> str:
        return self.payload["jti"]

    @property
    def outcome(self) -> str:
        return self.payload["outcome"]

    def as_dict(self) -> dict[str, Any]:
        return {"payload": dict(self.payload), "signature_b64": self.signature_b64}

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "ProviderEvent":
        if not isinstance(value, Mapping) or set(value) != {"payload", "signature_b64"}:
            raise ValueError("ProviderEvent must contain payload and signature_b64")
        payload = value["payload"]
        if not isinstance(payload, Mapping) or set(payload) != EVENT_FIELDS:
            raise ValueError("ProviderEvent payload field set mismatch")
        if not isinstance(value["signature_b64"], str):
            raise ValueError("ProviderEvent signature_b64 must be a string")
        return cls(dict(payload), value["signature_b64"])


def sign_provider_event(payload: Mapping[str, Any], key: Ed25519PrivateKey) -> ProviderEvent:
    value = dict(payload)
    if set(value) != EVENT_FIELDS:
        raise ValueError("ProviderEvent payload field set mismatch")
    return ProviderEvent(value, b64encode(key.sign(canonical_json_bytes(value))))


def verify_provider_event(event: ProviderEvent | Mapping[str, Any], key: Ed25519PublicKey) -> bool:
    try:
        parsed = event if isinstance(event, ProviderEvent) else ProviderEvent.from_dict(event)
        verify_signature(key, parsed.signature_b64, parsed.payload)
        return True
    except (ValueError, TypeError, KeyError):
        return False
