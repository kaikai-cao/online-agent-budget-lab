from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from online_budget.canonical import b64encode, canonical_json_bytes, digest, verify_signature
from online_budget.e1_encoding import canonical_digest

from .model import ALLOWED_OPERATIONS, APPROVAL_DOMAIN
from .provider_store import ProviderStore, ApprovalStateError

APPROVAL_FIELDS = frozenset(
    {
        "issuer", "agent_id", "provider_id", "tenant_id", "member_id", "group_id",
        "operation", "request_ref", "request_digest", "approval_nonce",
        "policy_version", "issued_at", "expires_at", "status",
    }
)


class ApprovalVerificationError(ValueError):
    pass


@dataclass(frozen=True)
class SignedApproval:
    payload: dict[str, Any]
    signature_b64: str

    @property
    def approval_digest(self) -> str:
        return digest({"payload": self.payload, "signature_b64": self.signature_b64})

    @property
    def approval_nonce(self) -> str:
        return self.payload["approval_nonce"]

    def as_dict(self) -> dict[str, Any]:
        return {"payload": dict(self.payload), "signature_b64": self.signature_b64}

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "SignedApproval":
        if not isinstance(value, Mapping) or set(value) != {"payload", "signature_b64"}:
            raise ValueError("SignedApproval must contain payload and signature_b64")
        if not isinstance(value["payload"], Mapping) or set(value["payload"]) != APPROVAL_FIELDS:
            raise ValueError("SignedApproval payload field set mismatch")
        return cls(dict(value["payload"]), value["signature_b64"])


@dataclass(frozen=True)
class ApprovalContext:
    agent_id: str
    provider_id: str
    tenant_id: str
    member_id: str
    group_id: str
    operation: str
    request_ref: str
    request_digest: str
    policy_version: int


class ApprovalAuthority:
    """Experiment-only approval issuer and verifier; no D10/D11 budget claim."""

    def __init__(self, *, issuer_id: str, signing_key: Ed25519PrivateKey, store: ProviderStore) -> None:
        self.issuer_id = issuer_id
        self._signing_key = signing_key
        self._store = store

    @property
    def verify_key(self):
        return self._signing_key.public_key()

    def issue(self, *, agent_id: str, provider_id: str, tenant_id: str, member_id: str,
              group_id: str, operation: str, request_ref: str, request_digest: str,
              approval_nonce: str, policy_version: int, issued_at: int, expires_at: int) -> SignedApproval:
        if operation not in ALLOWED_OPERATIONS:
            raise ApprovalVerificationError(f"unsupported operation: {operation!r}")
        payload = {
            "issuer": self.issuer_id,
            "agent_id": agent_id,
            "provider_id": provider_id,
            "tenant_id": tenant_id,
            "member_id": member_id,
            "group_id": group_id,
            "operation": operation,
            "request_ref": request_ref,
            "request_digest": request_digest,
            "approval_nonce": approval_nonce,
            "policy_version": policy_version,
            "issued_at": issued_at,
            "expires_at": expires_at,
            "status": "ACTIVE",
        }
        approval = SignedApproval(payload, b64encode(self._signing_key.sign(canonical_json_bytes(payload))))
        self._store.register_approval(approval.as_dict())
        return approval

    def revoke(self, approval_nonce: str) -> None:
        self._store.revoke_approval(self.issuer_id, approval_nonce)

    def approval_digest(self, approval: SignedApproval) -> str:
        return canonical_digest(APPROVAL_DOMAIN, approval.payload)

    def verify_signature_and_context(self, approval: SignedApproval, ctx: ApprovalContext,
                                     *, now: int) -> None:
        """Verify everything carried by the signed approval object itself."""
        try:
            verify_signature(self.verify_key, approval.signature_b64, approval.payload)
        except ValueError as exc:
            raise ApprovalVerificationError("approval signature invalid") from exc
        p = approval.payload
        if set(p) != APPROVAL_FIELDS:
            raise ApprovalVerificationError("approval field set mismatch")
        if p["issuer"] != self.issuer_id:
            raise ApprovalVerificationError("approval issuer mismatch")
        expected = {
            "agent_id": ctx.agent_id,
            "provider_id": ctx.provider_id,
            "tenant_id": ctx.tenant_id,
            "member_id": ctx.member_id,
            "group_id": ctx.group_id,
            "operation": ctx.operation,
            "request_ref": ctx.request_ref,
            "request_digest": ctx.request_digest,
            "policy_version": ctx.policy_version,
        }
        for field, value in expected.items():
            if p[field] != value:
                raise ApprovalVerificationError(f"approval {field} mismatch")
        if not isinstance(p["issued_at"], int) or not isinstance(p["expires_at"], int):
            raise ApprovalVerificationError("approval time fields invalid")
        if p["issued_at"] > now or now >= p["expires_at"]:
            raise ApprovalVerificationError("approval not currently valid")
        if p["status"] != "ACTIVE":
            raise ApprovalVerificationError(f"approval status is {p['status']}")

    def verify(self, approval: SignedApproval, ctx: ApprovalContext, *, now: int) -> None:
        """Full verification for read-only gates; the registry status is checked here."""
        self.verify_signature_and_context(approval, ctx, now=now)
        stored = self._store.get_approval(self.issuer_id, approval.approval_nonce)
        if stored is None:
            raise ApprovalVerificationError("approval not registered")
        if stored["status"] != "ACTIVE":
            raise ApprovalVerificationError(f"approval registry status is {stored['status']}")
        if stored["approval_digest"] != approval.approval_digest:
            raise ApprovalVerificationError("approval registry digest mismatch")


def VerifyApprovalBeforeDispatch(approval: SignedApproval, authority: ApprovalAuthority,
                                 ctx: ApprovalContext, *, now: int,
                                 check_registry: bool = True) -> None:
    """Fail-closed approval gate before any Provider dispatch.

    `check_registry=False` is used only by the command executor, where registry status
    and nonce consumption are deliberately linearized in one ProviderStore transaction.
    """
    if check_registry:
        authority.verify(approval, ctx, now=now)
    else:
        authority.verify_signature_and_context(approval, ctx, now=now)
