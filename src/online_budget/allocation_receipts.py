"""Coordinator-signed Allocation Receipt.

This module implements the independent credential selected in B1-4.2 (option B).
It deliberately does not depend on the Coordinator SQLite database or any
Gateway-local cache. Verification uses only the receipt, a trusted key-id to
Ed25519 public-key mapping, and expected binding fields supplied by the caller.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any, Mapping

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .canonical import (
    b64decode,
    b64encode,
    canonical_json_bytes,
    digest,
    is_sha256,
    verify_signature,
)

ALLOCATION_RECEIPT_DOMAIN = "agent-coordinator-allocation-receipt-v1"
ALLOCATION_RECEIPT_VERSION = 1

ALLOCATION_RECEIPT_FIELDS = frozenset(
    {
        "receipt_version",
        "coordinator_id",
        "coordinator_key_id",
        "operation_id",
        "request_digest",
        "budget_receipt_digest",
        "config_snapshot_id",
        "resource_root_id",
        "resource_owner_id",
        "scope_id",
        "amount",
    }
)

_NONEMPTY_STRING_FIELDS = (
    "coordinator_id",
    "coordinator_key_id",
    "operation_id",
    "resource_root_id",
    "resource_owner_id",
    "scope_id",
)
_SHA256_FIELDS = ("request_digest", "budget_receipt_digest", "config_snapshot_id")


class AllocationReceiptVerification(str, Enum):
    """Outcome categories for independent Allocation Receipt verification."""

    VALID = "VALID"
    INVALID = "INVALID"
    INCOMPLETE = "INCOMPLETE"
    UNKNOWN = "UNKNOWN"


@dataclass(frozen=True)
class AllocationReceipt:
    payload: dict[str, Any]
    signature_b64: str

    @property
    def receipt_digest(self) -> str:
        return digest(
            {
                "domain": ALLOCATION_RECEIPT_DOMAIN,
                "payload": self.payload,
                "signature_b64": self.signature_b64,
            }
        )

    def as_dict(self) -> dict[str, Any]:
        return {"payload": dict(self.payload), "signature_b64": self.signature_b64}

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "AllocationReceipt":
        if not isinstance(value, Mapping) or set(value) != {"payload", "signature_b64"}:
            raise ValueError("Allocation Receipt must contain payload and signature_b64")
        if not isinstance(value["payload"], Mapping) or not isinstance(value["signature_b64"], str):
            raise ValueError("Allocation Receipt fields have invalid types")
        return cls(payload=dict(value["payload"]), signature_b64=value["signature_b64"])


@dataclass(frozen=True)
class AllocationAdmissionReceipts:
    """The two Coordinator credentials returned by one Allocation Admission."""

    budget_receipt: Any
    allocation_receipt: AllocationReceipt

    def __iter__(self):
        """Allow call sites to unpack the two credentials in order."""
        yield self.budget_receipt
        yield self.allocation_receipt


def validate_allocation_receipt_payload(payload: Mapping[str, Any]) -> None:
    """Strict structural validation; any ambiguity fails closed."""
    if not isinstance(payload, Mapping) or set(payload) != ALLOCATION_RECEIPT_FIELDS:
        raise ValueError("Allocation Receipt payload has an unexpected field set")
    if payload["receipt_version"] != ALLOCATION_RECEIPT_VERSION or isinstance(
        payload["receipt_version"], bool
    ):
        raise ValueError("Allocation Receipt version is not supported")
    for name in _NONEMPTY_STRING_FIELDS:
        value = payload[name]
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"Allocation Receipt {name} must be a non-empty string")
    for name in _SHA256_FIELDS:
        if not is_sha256(payload[name]):
            raise ValueError(f"Allocation Receipt {name} must be a sha256 digest")
    amount = payload["amount"]
    if isinstance(amount, bool) or not isinstance(amount, int) or amount <= 0:
        raise ValueError("Allocation Receipt amount must be a positive integer")


def sign_allocation_receipt(
    payload: Mapping[str, Any], key: Ed25519PrivateKey
) -> AllocationReceipt:
    """Sign a domain-separated, strictly validated Allocation Receipt payload."""
    validate_allocation_receipt_payload(payload)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("Allocation Receipt must be signed by an Ed25519 private key")
    value = dict(payload)
    message = {"domain": ALLOCATION_RECEIPT_DOMAIN, "payload": value}
    signature = key.sign(canonical_json_bytes(message))
    return AllocationReceipt(value, b64encode(signature))


def verify_allocation_receipt(
    receipt: AllocationReceipt | Mapping[str, Any] | None,
    *,
    trusted_keys: Mapping[str, Ed25519PublicKey] | None,
    expected: Mapping[str, Any] | None = None,
) -> AllocationReceiptVerification:
    """Verify a receipt without any database or cache lookup.

    ``INCOMPLETE`` means a required verification input is absent;
    ``UNKNOWN`` means the key id or trust configuration cannot be resolved;
    ``INVALID`` means the credential, signature or binding is wrong.
    Never returns ``VALID`` for a missing credential or unknown key.
    """
    if receipt is None:
        return AllocationReceiptVerification.INCOMPLETE
    if not isinstance(trusted_keys, Mapping) or not trusted_keys:
        return AllocationReceiptVerification.UNKNOWN
    try:
        parsed = (
            receipt
            if isinstance(receipt, AllocationReceipt)
            else AllocationReceipt.from_dict(receipt)
        )
        p = parsed.payload
        validate_allocation_receipt_payload(p)
        signature = b64decode(parsed.signature_b64)
        if len(signature) != 64:
            return AllocationReceiptVerification.INVALID
        key = trusted_keys.get(p["coordinator_key_id"])
        if not isinstance(key, Ed25519PublicKey):
            return AllocationReceiptVerification.UNKNOWN
        if expected:
            for name, value in expected.items():
                if p.get(name) != value:
                    return AllocationReceiptVerification.INVALID
        verify_signature(
            key,
            parsed.signature_b64,
            {"domain": ALLOCATION_RECEIPT_DOMAIN, "payload": p},
        )
        return AllocationReceiptVerification.VALID
    except (KeyError, TypeError, ValueError):
        return AllocationReceiptVerification.INVALID


__all__ = [
    "ALLOCATION_RECEIPT_DOMAIN",
    "ALLOCATION_RECEIPT_VERSION",
    "ALLOCATION_RECEIPT_FIELDS",
    "AllocationReceipt",
    "AllocationReceiptVerification",
    "AllocationAdmissionReceipts",
    "validate_allocation_receipt_payload",
    "sign_allocation_receipt",
    "verify_allocation_receipt",
]
