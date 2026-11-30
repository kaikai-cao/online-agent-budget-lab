from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any, Mapping

from online_budget.e1_encoding import canonical_digest

REQUEST_DOMAIN = "iam-mutation-request-v1"
COMMAND_BINDING_DOMAIN = "iam-mutation-command-binding-v1"
APPROVAL_DOMAIN = "iam-mutation-approval-v1"

ALLOWED_OPERATIONS = frozenset({"AddMember", "RemoveMember"})


def sha_marker(tag: str) -> str:
    """A valid-format structural digest marker; never a D10/D11 receipt."""
    return "sha256:" + hashlib.sha256(tag.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class MutationRequest:
    provider_id: str
    tenant_id: str
    client_id: str
    endpoint_scope: str
    request_ref: str
    member_id: str
    group_id: str
    operation: str
    if_match: str | None

    def __post_init__(self) -> None:
        for field in (
            "provider_id", "tenant_id", "client_id", "endpoint_scope",
            "request_ref", "member_id", "group_id", "operation",
        ):
            value = getattr(self, field)
            if not isinstance(value, str) or not value:
                raise ValueError(f"{field} must be a non-empty string")
        if self.operation not in ALLOWED_OPERATIONS:
            raise ValueError(f"unsupported operation: {self.operation!r}")
        if self.if_match is not None and (not isinstance(self.if_match, str) or not self.if_match):
            raise ValueError("if_match must be None or a non-empty strong ETag")

    def payload(self) -> dict[str, Any]:
        return {
            "provider_id": self.provider_id,
            "tenant_id": self.tenant_id,
            "client_id": self.client_id,
            "endpoint_scope": self.endpoint_scope,
            "request_ref": self.request_ref,
            "member_id": self.member_id,
            "group_id": self.group_id,
            "operation": self.operation,
            "if_match": self.if_match,
        }

    @property
    def request_digest(self) -> str:
        return canonical_digest(REQUEST_DOMAIN, self.payload())

    def scope_key(self) -> tuple[str, str, str, str]:
        return (self.provider_id, self.tenant_id, self.client_id, self.endpoint_scope)

    def with_if_match(self, if_match: str | None) -> "MutationRequest":
        return MutationRequest(
            provider_id=self.provider_id,
            tenant_id=self.tenant_id,
            client_id=self.client_id,
            endpoint_scope=self.endpoint_scope,
            request_ref=self.request_ref,
            member_id=self.member_id,
            group_id=self.group_id,
            operation=self.operation,
            if_match=if_match,
        )

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> "MutationRequest":
        return cls(**dict(value))
