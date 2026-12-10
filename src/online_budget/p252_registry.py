"""P2.5.2 RegistryRecordV1 and Authority trust.

The Authority signature is an endorsement of the mapping
``parent_commit <-> parent_public_key``. ``key_digest`` is computed by the
Runtime from the public key; it is not a mathematical equality with
``parent_commit``.
"""

from __future__ import annotations

import base64
import hashlib
from dataclasses import dataclass
from typing import Any, Iterable, Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .canonical import canonical_json_bytes
from .parent_registry import AuthorityKeyPin


class P252RegistryError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class RegistryRecordV1:
    parent_commit: int
    parent_public_key: bytes
    key_digest: str
    valid_from: int
    valid_until: int
    status: str
    authority_key_id: str
    signature: str

    def payload(self) -> dict[str, Any]:
        return {
            "record_version": 1,
            "parent_commit": str(self.parent_commit),
            "parent_public_key": base64.b64encode(self.parent_public_key).decode("ascii"),
            "key_digest": self.key_digest,
            "valid_from": self.valid_from,
            "valid_until": self.valid_until,
            "status": self.status,
            "authority_key_id": self.authority_key_id,
        }

    @staticmethod
    def from_dict(value: Mapping[str, Any]) -> "RegistryRecordV1":
        if value.get("record_version") != 1:
            raise P252RegistryError("VERSION_MISMATCH", "unsupported registry record version")
        try:
            public_key = base64.b64decode(value["parent_public_key"], validate=True)
        except (KeyError, TypeError, ValueError) as exc:
            raise P252RegistryError("INVALID_FIELD", "parent_public_key is invalid") from exc
        if len(public_key) != 32:
            raise P252RegistryError("INVALID_FIELD", "parent_public_key must be 32 bytes")
        try:
            parent_commit = int(value["parent_commit"], 10)
            valid_from = int(value["valid_from"])
            valid_until = int(value["valid_until"])
        except (KeyError, TypeError, ValueError) as exc:
            raise P252RegistryError("INVALID_FIELD", "registry integer field is invalid") from exc
        return RegistryRecordV1(
            parent_commit=parent_commit,
            parent_public_key=public_key,
            key_digest=value.get("key_digest", ""),
            valid_from=valid_from,
            valid_until=valid_until,
            status=value.get("status", ""),
            authority_key_id=value.get("authority_key_id", ""),
            signature=value.get("signature", ""),
        )


def key_digest(public_key: bytes) -> str:
    return "sha256:" + hashlib.sha256(public_key).hexdigest()


def verify_registry_record(
    record: RegistryRecordV1,
    authority_pins: Iterable[AuthorityKeyPin],
    *,
    now: int,
) -> Ed25519PublicKey:
    matches = [pin for pin in authority_pins if pin.key_id == record.authority_key_id]
    if not matches:
        raise P252RegistryError("AUTHORITY_KEY_UNKNOWN", "authority key is not pinned")
    if len(matches) > 1:
        raise P252RegistryError("AUTHORITY_KEY_AMBIGUOUS", "authority key is pinned twice")
    pin = matches[0]
    if pin.not_after is not None and now >= pin.not_after:
        raise P252RegistryError("AUTHORITY_KEY_EXPIRED", "authority pin has expired")
    if key_digest(record.parent_public_key) != record.key_digest:
        raise P252RegistryError("KEY_DIGEST_MISMATCH", "key_digest does not match public key")
    if record.status != "ACTIVE":
        raise P252RegistryError("REGISTRY_STATUS_INVALID", "registry record is not ACTIVE")
    if not (record.valid_from <= now < record.valid_until):
        raise P252RegistryError("REGISTRY_NOT_VALID", "registry record is outside its validity")
    try:
        signature = base64.b64decode(record.signature, validate=True)
        pin_key = Ed25519PublicKey.from_public_bytes(pin.public_key)
        pin_key.verify(signature, canonical_json_bytes(record.payload()))
    except (InvalidSignature, ValueError) as exc:
        raise P252RegistryError("REGISTRY_SIGNATURE_INVALID", "registry signature is invalid") from exc
    return Ed25519PublicKey.from_public_bytes(record.parent_public_key)
