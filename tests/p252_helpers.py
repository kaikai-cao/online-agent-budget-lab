from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from online_budget.canonical import canonical_json_bytes
from online_budget.p252_admission import AdmissionRequest
from online_budget.p252_commitments import P252Commitments, P252Witness
from online_budget.p252_credential import CredentialEnvelopeV1, CredentialIssuerPin
from online_budget.p252_envelope import DelegationEnvelopeV1, ParentScopeEnvelopeV1
from online_budget.p252_registry import RegistryRecordV1
from online_budget.parent_registry import AuthorityKeyPin

ROOT = Path(__file__).resolve().parents[1]
TESTDATA = ROOT / "experiments" / "p3_a_runtime_proof_admission" / "testdata"
CLI_CANDIDATES = [
    ROOT / "experiments" / "p3_a_runtime_proof_admission" / "target" / "release"
    / "p3-a-runtime-proof-admission.exe",
    ROOT / "experiments" / "p3_a_runtime_proof_admission" / "target" / "release"
    / "p3-a-runtime-proof-admission",
]
W = P252Witness.valid()
C = P252Commitments()


def cli_path() -> Path:
    for candidate in CLI_CANDIDATES:
        if candidate.is_file():
            return candidate
    raise AssertionError("P3-A Rust adapter is not built; run cargo build --release first")


def b64(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def public_bytes(private: Ed25519PrivateKey) -> bytes:
    from cryptography.hazmat.primitives import serialization

    return private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def sign(payload: dict[str, Any], private: Ed25519PrivateKey) -> str:
    return b64(private.sign(canonical_json_bytes(payload)))


def parent_commit() -> int:
    return C.parent_commit(W)


def child_commit() -> int:
    return C.identity_commit(W)


def attribute_commit() -> int:
    return C.attribute_commit(W)


def holder_commit() -> int:
    return C.holder_commit(W)


def make_registry(
    authority: Ed25519PrivateKey,
    parent_public: bytes,
    *,
    authority_key_id: str = "authority-1",
    parent_commit_value: int | None = None,
    valid_from: int = 1_800_000_000,
    valid_until: int = 1_900_000_000,
    status: str = "ACTIVE",
    key_digest_value: str | None = None,
) -> tuple[RegistryRecordV1, AuthorityKeyPin]:
    import hashlib

    payload = {
        "record_version": 1,
        "parent_commit": str(parent_commit() if parent_commit_value is None else parent_commit_value),
        "parent_public_key": b64(parent_public),
        "key_digest": "sha256:" + hashlib.sha256(parent_public).hexdigest()
        if key_digest_value is None
        else key_digest_value,
        "valid_from": valid_from,
        "valid_until": valid_until,
        "status": status,
        "authority_key_id": authority_key_id,
    }
    record = RegistryRecordV1.from_dict({**payload, "signature": sign(payload, authority)})
    pin = AuthorityKeyPin(key_id=authority_key_id, public_key=public_bytes(authority))
    return record, pin


def make_scope(
    parent: Ed25519PrivateKey,
    *,
    parent_commit_value: int | None = None,
    valid_from: int = 1_800_000_000,
    valid_until: int = 1_900_000_000,
    policy_version: int = 1,
    slots: list[dict[str, Any]] | None = None,
) -> ParentScopeEnvelopeV1:
    if slots is None:
        slots = [
            {"tool_id": 7, "schema_id": 9, "enabled": True},
            {"tool_id": 0, "schema_id": 0, "enabled": False},
            {"tool_id": 0, "schema_id": 0, "enabled": False},
            {"tool_id": 0, "schema_id": 0, "enabled": False},
        ]
    payload = {
        "envelope_version": 1,
        "kind": "P252_PARENT_SCOPE_V1",
        "parent_commit": str(parent_commit() if parent_commit_value is None else parent_commit_value),
        "slots": slots,
        "parent_quota": 1000,
        "valid_from": valid_from,
        "valid_until": valid_until,
        "policy_version": policy_version,
        "scope_nonce": f"{W.scope_nonce:032x}",
    }
    return ParentScopeEnvelopeV1.from_dict({**payload, "signature": sign(payload, parent)})


def make_delegation(
    parent: Ed25519PrivateKey,
    *,
    parent_commit_value: int | None = None,
    child_commit_value: int | None = None,
    tool_id: int = 7,
    schema_id: int = 9,
    quota: int = 500,
    valid_from: int = 1_800_000_100,
    valid_until: int = 1_850_000_000,
    policy_version: int = 1,
) -> DelegationEnvelopeV1:
    payload = {
        "envelope_version": 1,
        "kind": "P252_DELEGATION_V1",
        "parent_commit": str(parent_commit() if parent_commit_value is None else parent_commit_value),
        "child_commit": str(child_commit() if child_commit_value is None else child_commit_value),
        "tool_id": tool_id,
        "schema_id": schema_id,
        "quota": quota,
        "valid_from": valid_from,
        "valid_until": valid_until,
        "policy_version": policy_version,
        "delegation_nonce": f"{W.delegation.nonce:032x}",
    }
    return DelegationEnvelopeV1.from_dict({**payload, "signature": sign(payload, parent)})


def make_credential(
    issuer: Ed25519PrivateKey,
    *,
    issuer_id: str = "issuer-1",
    issuer_key_id: str = "issuer-key-1",
    child_commit_value: int | None = None,
    holder_commit_value: int | None = None,
    attribute_commit_value: int | None = None,
    attribute_fields: int = 4,
    policy_version: int = 1,
    valid_from: int = 1_800_000_000,
    valid_until: int = 1_890_000_000,
) -> tuple[CredentialEnvelopeV1, CredentialIssuerPin]:
    payload = {
        "credential_version": 1,
        "issuer_id": issuer_id,
        "issuer_key_id": issuer_key_id,
        "child_commit": str(child_commit() if child_commit_value is None else child_commit_value),
        "holder_commit": str(holder_commit() if holder_commit_value is None else holder_commit_value),
        "attribute_fields": attribute_fields,
        "attribute_commit": str(attribute_commit() if attribute_commit_value is None else attribute_commit_value),
        "policy_version": policy_version,
        "valid_from": valid_from,
        "valid_until": valid_until,
        "credential_nonce": f"{W.credential.nonce:032x}",
    }
    credential = CredentialEnvelopeV1.from_dict({**payload, "signature": sign(payload, issuer)})
    pin = CredentialIssuerPin(issuer_id, issuer_key_id, public_bytes(issuer))
    return credential, pin


def load_public_inputs() -> tuple[int, ...]:
    value = json.loads((TESTDATA / "public_inputs.json").read_text(encoding="utf-8"))
    return tuple(int(item) for item in value["public_inputs"])


def load_proof() -> bytes:
    return (TESTDATA / "valid_proof.bin").read_bytes()


def make_request(**overrides: Any) -> AdmissionRequest:
    values: dict[str, Any] = {
        "operation_id": f"{W.operation_tag:032x}",
        "tool_id": W.delegation.tool_id,
        "schema_id": W.delegation.schema_id,
        "args": W.args,
        "cost": W.cost,
        "policy_version": W.policy_version,
        "proof_now": W.now,
        "proof": load_proof(),
        "public_inputs": load_public_inputs(),
    }
    values.update(overrides)
    return AdmissionRequest(**values)
