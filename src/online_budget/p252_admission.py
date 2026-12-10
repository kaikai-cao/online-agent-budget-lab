"""P3-A Runtime proof admission.

This module decides whether an authorization request may enter execution.
It never dispatches a tool and never stores execution state.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from typing import Iterable, Sequence

from .admission_clock import AdmissionClock, AdmissionClockError, check_freshness
from .p252_commitments import P252Commitments, tag_scalar
from .p252_credential import (
    CredentialEnvelopeV1,
    CredentialIssuerPin,
    CredentialRevocationStore,
    P252CredentialError,
    verify_credential_signature,
)
from .p252_envelope import (
    DelegationEnvelopeV1,
    P252EnvelopeError,
    ParentScopeEnvelopeV1,
    verify_envelope_signature,
)
from .p252_registry import P252RegistryError, RegistryRecordV1, verify_registry_record
from .p252_verifier import ProofVerifierError, RustGroth16Verifier
from .parent_registry import AuthorityKeyPin

_OPERATION_ID = re.compile(r"^[0-9a-f]{32}$")


class P252AdmissionError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class AdmissionRequest:
    operation_id: str
    tool_id: int
    schema_id: int
    args: tuple[int, int, int, int, int]
    cost: int
    policy_version: int
    proof_now: int
    proof: bytes
    public_inputs: tuple[int, ...]


@dataclass(frozen=True)
class AdmissionResult:
    accepted: bool
    rejection_code: str | None
    operation_id: str
    invocation_commit: int | None
    nullifier: int | None
    proof_digest: str
    verified_at: int | None
    policy_version: int


def _in_window(now: int, valid_from: int, valid_until: int) -> bool:
    return valid_from <= now < valid_until


def _require(condition: bool, code: str, message: str) -> None:
    if not condition:
        raise P252AdmissionError(code, message)


U64_MAX = (1 << 64) - 1


def _u64(value: object, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= U64_MAX:
        raise P252AdmissionError("INVALID_FIELD", f"{name} must be an unsigned 64-bit integer")
    return value


def admit_authorization(
    request: AdmissionRequest,
    *,
    registry_record: RegistryRecordV1,
    authority_pins: Iterable[AuthorityKeyPin],
    scope: ParentScopeEnvelopeV1,
    delegation: DelegationEnvelopeV1,
    credential: CredentialEnvelopeV1,
    issuer_pins: Iterable[CredentialIssuerPin],
    revocations: CredentialRevocationStore,
    clock: AdmissionClock,
    verifier: RustGroth16Verifier,
    commitments: P252Commitments | None = None,
) -> AdmissionResult:
    c = commitments or P252Commitments()
    proof_digest = "sha256:" + hashlib.sha256(request.proof).hexdigest()

    # 1. Structure and version.
    if not isinstance(request.operation_id, str) or not _OPERATION_ID.fullmatch(request.operation_id):
        raise P252AdmissionError("OPERATION_ID_INVALID", "operation_id must be 32 lowercase hex")
    if len(request.public_inputs) != 9:
        raise P252AdmissionError("PUBLIC_INPUT_COUNT", "exactly nine public inputs are required")
    if len(request.args) != 5:
        raise P252AdmissionError("INVALID_ARGUMENTS", "exactly five invocation arguments are required")
    for index, value in enumerate(request.args):
        _u64(value, f"args[{index}]")
    _u64(request.cost, "cost")
    _u64(request.policy_version, "policy_version")
    _u64(request.proof_now, "proof_now")
    _u64(request.tool_id, "tool_id")
    _u64(request.schema_id, "schema_id")
    for index, value in enumerate(request.public_inputs[:8]):
        if (
            isinstance(value, bool)
            or not isinstance(value, int)
            or not 0 <= value < c.p
        ):
            raise P252AdmissionError(
                "INVALID_FIELD", f"public input {index} must be a canonical field element"
            )

    # 2-3. Registry trust and validity.
    try:
        parent_public_key = verify_registry_record(
            registry_record, authority_pins, now=clock.current()
        )
    except P252RegistryError as exc:
        raise P252AdmissionError(exc.code, exc.message) from exc

    # 4-7. Credential issuer trust, signature, validity and revocation.
    try:
        verify_credential_signature(credential, issuer_pins)
    except P252CredentialError as exc:
        raise P252AdmissionError(exc.code, exc.message) from exc
    try:
        if revocations.is_revoked(
            credential.issuer_id, credential.issuer_key_id, credential.credential_nonce
        ):
            raise P252AdmissionError("CREDENTIAL_REVOKED", "credential has been revoked")
    except P252CredentialError as exc:
        raise P252AdmissionError(exc.code, exc.message) from exc

    # 8-9. Parent signatures.
    try:
        verify_envelope_signature(scope, _raw_public_key(parent_public_key))
        verify_envelope_signature(delegation, _raw_public_key(parent_public_key))
    except P252EnvelopeError as exc:
        raise P252AdmissionError(exc.code, exc.message) from exc

    # 10-11. Cross-object consistency and anchors.
    _require(
        scope.parent_commit == registry_record.parent_commit == delegation.parent_commit,
        "PARENT_ANCHOR_MISMATCH",
        "parent_commit is inconsistent across registry and envelopes",
    )
    _require(
        delegation.child_commit == credential.child_commit,
        "CHILD_ANCHOR_MISMATCH",
        "child_commit is inconsistent between delegation and credential",
    )
    _require(
        request.tool_id == delegation.tool_id and request.schema_id == delegation.schema_id,
        "TOOL_SCHEMA_MISMATCH",
        "request tool/schema does not match the delegation",
    )
    _require(
        scope.contains(request.tool_id, request.schema_id),
        "TOOL_NOT_IN_SCOPE",
        "request tool/schema is not enabled in the parent scope",
    )
    _require(
        delegation.quota <= scope.parent_quota,
        "QUOTA_EXCEEDS_PARENT",
        "delegation quota exceeds the parent quota",
    )
    _require(request.cost <= delegation.quota, "COST_EXCEEDS_QUOTA", "invocation cost exceeds quota")
    _require(
        scope.valid_from <= delegation.valid_from and delegation.valid_until <= scope.valid_until,
        "DELEGATION_VALIDITY_OUTSIDE_SCOPE",
        "delegation validity is outside the parent scope",
    )
    _require(
        scope.policy_version
        == delegation.policy_version
        == credential.policy_version
        == request.policy_version,
        "POLICY_MISMATCH",
        "policy versions are inconsistent",
    )

    # 11b. Early absolute-time window check before any expensive work.
    current = clock.current()
    try:
        clock.check_rollback(current)
    except AdmissionClockError as exc:
        raise P252AdmissionError(exc.code, exc.message) from exc
    _require(
        _in_window(current, scope.valid_from, scope.valid_until),
        "SCOPE_NOT_ACTIVE",
        "parent scope is not active at admission time",
    )
    _require(
        _in_window(current, delegation.valid_from, delegation.valid_until),
        "DELEGATION_NOT_ACTIVE",
        "delegation is not active at admission time",
    )
    _require(
        _in_window(current, credential.valid_from, credential.valid_until),
        "CREDENTIAL_NOT_ACTIVE",
        "credential is not active at admission time",
    )

    # 12-15. Recompute the four composite commitments.
    scope_commit = scope.commitment(c)
    delegation_commit = delegation.commitment(c)
    credential_commit = credential.commitment(c)
    invocation_commit = c.invocation_commit_fields(
        request.tool_id,
        request.schema_id,
        request.args,
        request.cost,
        int(request.operation_id, 16),
        delegation_commit,
    )

    # 16. Compare the eight host-recomputable inputs; PI8 stays proof-bound.
    expected = {
        0: registry_record.parent_commit,
        1: credential.child_commit,
        2: scope_commit,
        3: delegation_commit,
        4: credential_commit,
        5: invocation_commit,
        6: request.policy_version,
        7: request.proof_now,
    }
    for index, value in expected.items():
        _require(
            request.public_inputs[index] == value,
            "PUBLIC_INPUT_MISMATCH",
            f"public input {index} does not match the recomputed value",
        )

    # 17. PI8 format only. Runtime must not recompute the nullifier.
    nullifier = request.public_inputs[8]
    _require(
        isinstance(nullifier, int) and 0 <= nullifier < c.p,
        "NULLIFIER_INVALID",
        "nullifier is not a canonical field element",
    )

    # 18. Absolute time, freshness and rollback.
    current = clock.current()
    try:
        clock.check_rollback(current)
    except AdmissionClockError as exc:
        raise P252AdmissionError(exc.code, exc.message) from exc
    for now in (current, request.proof_now):
        _require(
            _in_window(now, scope.valid_from, scope.valid_until),
            "SCOPE_NOT_ACTIVE",
            "parent scope is not active at admission time",
        )
        _require(
            _in_window(now, delegation.valid_from, delegation.valid_until),
            "DELEGATION_NOT_ACTIVE",
            "delegation is not active at admission time",
        )
        _require(
            _in_window(now, credential.valid_from, credential.valid_until),
            "CREDENTIAL_NOT_ACTIVE",
            "credential is not active at admission time",
        )
    try:
        check_freshness(request.proof_now, current)
    except AdmissionClockError as exc:
        raise P252AdmissionError(exc.code, exc.message) from exc

    # 19. Real Groth16 verification.
    try:
        verifier.verify(request.public_inputs, request.proof)
    except ProofVerifierError as exc:
        raise P252AdmissionError(exc.code, exc.message) from exc

    # 20. Re-check time after the expensive step, then record progress.
    current_after = clock.current()
    try:
        clock.check_rollback(current_after)
        check_freshness(request.proof_now, current_after)
        clock.record(current_after)
    except AdmissionClockError as exc:
        raise P252AdmissionError(exc.code, exc.message) from exc

    return AdmissionResult(
        accepted=True,
        rejection_code=None,
        operation_id=request.operation_id,
        invocation_commit=invocation_commit,
        nullifier=nullifier,
        proof_digest=proof_digest,
        verified_at=current_after,
        policy_version=request.policy_version,
    )


def _raw_public_key(key: object) -> bytes:
    from cryptography.hazmat.primitives import serialization

    return key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
