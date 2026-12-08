"""Coordinator-signed Reservation Receipt.

A Reservation Receipt is a distinct credential from a Budget Receipt or an
Allocation Receipt: it uses its own signature domain and its own exact field
set. This prevents any of the three credential types from being reinterpreted
as another one. Verification depends only on the receipt, the Coordinator
public key and caller-supplied expected fields; it never reads the database.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .canonical import b64encode, canonical_json_bytes, digest, is_sha256, verify_signature

RESERVATION_RECEIPT_DOMAIN = "agent-coordinator-reservation-receipt-v1"
RESERVATION_RECEIPT_VERSION = 1
RESERVATION_STATES = ("RESERVED", "CONSUMED", "RELEASED")

RESERVATION_RECEIPT_FIELDS = frozenset(
    {
        "receipt_version",
        "coordinator_id",
        "coordinator_key_id",
        "reservation_id",
        "operation_id",
        "gateway_id",
        "lease_id",
        "global_lease_grant_digest",
        "execution_grant_digest",
        "request_digest",
        "amount_or_quota_unit",
        "reservation_state",
        "created_at",
    }
)

_NONEMPTY_STRING_FIELDS = (
    "coordinator_id",
    "coordinator_key_id",
    "reservation_id",
    "operation_id",
    "gateway_id",
    "lease_id",
)
_SHA256_FIELDS = ("global_lease_grant_digest", "execution_grant_digest", "request_digest")


@dataclass(frozen=True)
class ReservationReceipt:
    payload: dict[str, Any]
    signature_b64: str

    @property
    def receipt_digest(self) -> str:
        return digest(
            {
                "domain": RESERVATION_RECEIPT_DOMAIN,
                "payload": self.payload,
                "signature_b64": self.signature_b64,
            }
        )

    def as_dict(self) -> dict[str, Any]:
        return {"payload": dict(self.payload), "signature_b64": self.signature_b64}

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "ReservationReceipt":
        if not isinstance(value, Mapping) or set(value) != {"payload", "signature_b64"}:
            raise ValueError("Reservation Receipt must contain payload and signature_b64")
        if not isinstance(value["payload"], Mapping) or not isinstance(value["signature_b64"], str):
            raise ValueError("Reservation Receipt fields have invalid types")
        return cls(payload=dict(value["payload"]), signature_b64=value["signature_b64"])


@dataclass(frozen=True)
class ReservationCommitResult:
    """The credentials produced when a RESERVED reservation becomes CONSUMED."""

    budget_receipt: Any
    reservation_receipt: ReservationReceipt
    allocation_receipt: Any | None = None

    def __iter__(self):
        yield self.budget_receipt
        yield self.reservation_receipt
        yield self.allocation_receipt


def validate_reservation_receipt_payload(payload: Mapping[str, Any]) -> None:
    """Strict structural validation; any ambiguity fails closed."""
    if not isinstance(payload, Mapping) or set(payload) != RESERVATION_RECEIPT_FIELDS:
        raise ValueError("Reservation Receipt payload has an unexpected field set")
    version = payload["receipt_version"]
    if isinstance(version, bool) or version != RESERVATION_RECEIPT_VERSION:
        raise ValueError("Reservation Receipt version is not supported")
    for name in _NONEMPTY_STRING_FIELDS:
        value = payload[name]
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"Reservation Receipt {name} must be a non-empty string")
    for name in _SHA256_FIELDS:
        if not is_sha256(payload[name]):
            raise ValueError(f"Reservation Receipt {name} must be a sha256 digest")
    if payload["reservation_state"] not in RESERVATION_STATES:
        raise ValueError("Reservation Receipt state is not supported")
    amount = payload["amount_or_quota_unit"]
    if isinstance(amount, bool) or not isinstance(amount, int) or amount <= 0:
        raise ValueError("Reservation Receipt amount_or_quota_unit must be a positive integer")
    created_at = payload["created_at"]
    if isinstance(created_at, bool) or not isinstance(created_at, int) or created_at < 0:
        raise ValueError("Reservation Receipt created_at must be a non-negative integer")


def sign_reservation_receipt(
    payload: Mapping[str, Any], key: Ed25519PrivateKey
) -> ReservationReceipt:
    validate_reservation_receipt_payload(payload)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("Reservation Receipt must be signed by an Ed25519 private key")
    value = dict(payload)
    signature = key.sign(
        canonical_json_bytes({"domain": RESERVATION_RECEIPT_DOMAIN, "payload": value})
    )
    return ReservationReceipt(value, b64encode(signature))


def verify_reservation_receipt(
    receipt: ReservationReceipt | Mapping[str, Any],
    key: Ed25519PublicKey,
    *,
    expected: Mapping[str, Any] | None = None,
) -> bool:
    """Verify domain, structure, signature and any expected binding fields."""
    try:
        parsed = (
            receipt
            if isinstance(receipt, ReservationReceipt)
            else ReservationReceipt.from_dict(receipt)
        )
        p = parsed.payload
        validate_reservation_receipt_payload(p)
        if expected:
            for name, value in expected.items():
                if p.get(name) != value:
                    return False
        verify_signature(
            key,
            parsed.signature_b64,
            {"domain": RESERVATION_RECEIPT_DOMAIN, "payload": p},
        )
        return True
    except (KeyError, TypeError, ValueError):
        return False


__all__ = [
    "RESERVATION_RECEIPT_DOMAIN",
    "RESERVATION_RECEIPT_VERSION",
    "RESERVATION_RECEIPT_FIELDS",
    "RESERVATION_STATES",
    "ReservationReceipt",
    "ReservationCommitResult",
    "validate_reservation_receipt_payload",
    "sign_reservation_receipt",
    "verify_reservation_receipt",
]
