"""E1.9-B / B1-4.5 -- unified RESULT validation (service write + recovery read).

This module owns the single validation implementation used by BOTH the Journal
Service append path and the client recovery/replay path.  It reuses frozen
primitives: Execution Receipt v1/v2/v3 verification, Allocation Receipt
verification, and the frozen D_E construction from e1_runtime.

Envelope v1 (four fields, domain e1-result-envelope-v1) keeps the E1.9-B
behaviour, including the frozen rule that the Journal Service accepts only
Receipt v2 on that path.  Envelope v2 (eight fields, domain
e1-result-envelope-v2) is required for Receipt v3 and carries the original
Coordinator-signed Allocation Receipt plus the D_E evidence.

Trust is NEVER established from the receipt itself: snapshot / coordinator /
key-id are only lookup keys into the deployment-enrolled trust snapshots.
Any unresolved value, missing evidence, bad signature or binding mismatch
rejects with a stable error code.  This is not an execution-truth oracle.
"""

from __future__ import annotations

from typing import Any, Mapping

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from . import execution_receipts as er
from . import journal as jmod
from .allocation_receipts import (
    AllocationReceipt,
    AllocationReceiptVerification,
    verify_allocation_receipt,
)
from .canonical import digest, is_sha256
from .e1_runtime import compute_cross_layer_admission_digest
from .journal_service_config import allocation_keys_for


class ReceiptValidationError(ValueError):
    """A RESULT failed validation; the caller must reject append/recovery."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def _receipt_payload(receipt: Any) -> Mapping[str, Any]:
    if isinstance(receipt, er.ExecutionReceipt):
        return receipt.payload
    if isinstance(receipt, Mapping):
        payload = receipt.get("payload")
        signature = receipt.get("signature_b64")
        if not isinstance(payload, Mapping) or not isinstance(signature, str):
            raise ReceiptValidationError("RECEIPT_SHAPE", "execution_receipt must contain payload and signature_b64")
        return payload
    raise ReceiptValidationError("RECEIPT_SHAPE", "execution_receipt must be an object")


def _validate_allocation_evidence(
    *,
    envelope: Mapping[str, Any],
    receipt_payload: Mapping[str, Any],
    trust_snapshots: Mapping[str, Any] | None,
) -> None:
    """Verify the Allocation Receipt and its binding to Execution Receipt v3."""
    allocation = envelope.get("allocation_receipt")
    if allocation is None:
        raise ReceiptValidationError("ALLOCATION_RECEIPT_MISSING", "RESULT envelope v2 has no Allocation Receipt")
    cross_layer = envelope.get("cross_layer_digest")
    metering = envelope.get("metering_quote_digest")
    if not is_sha256(cross_layer) or not is_sha256(metering):
        raise ReceiptValidationError("ALLOCATION_EVIDENCE_FORMAT", "cross_layer_digest / metering_quote_digest must be sha256")

    try:
        parsed = AllocationReceipt.from_dict(allocation)
    except (TypeError, ValueError) as exc:
        raise ReceiptValidationError("ALLOCATION_RECEIPT_SHAPE", f"Allocation Receipt shape is invalid: {exc}") from exc
    p = parsed.payload

    # D_E must be RECOMPUTED from signed Execution Receipt fields plus the
    # separately persisted metering quote; it is never taken from the
    # envelope cross_layer_digest or the Allocation Receipt request_digest.
    try:
        computed_d_e = compute_cross_layer_admission_digest(
            binding_digest=receipt_payload["binding_digest"],
            executor_authorization_digest=receipt_payload["executor_authorization_digest"],
            metering_quote_digest=metering,
        )
    except Exception as exc:  # noqa: BLE001 - frozen helper raises E1FailClosed
        raise ReceiptValidationError("D_E_COMPUTE_FAILED", f"cannot recompute D_E: {exc}") from exc
    if computed_d_e != cross_layer:
        raise ReceiptValidationError("CROSS_LAYER_DIGEST_MISMATCH", "D_E does not match envelope cross_layer_digest")
    if computed_d_e != p.get("request_digest"):
        raise ReceiptValidationError("REQUEST_DIGEST_MISMATCH", "D_E does not match Allocation Receipt request_digest")

    if parsed.receipt_digest != receipt_payload.get("allocation_receipt_digest"):
        raise ReceiptValidationError(
            "ALLOCATION_RECEIPT_DIGEST_MISMATCH",
            "Allocation Receipt digest != Execution Receipt v3 allocation_receipt_digest",
        )
    if p.get("operation_id") != receipt_payload.get("operation_id"):
        raise ReceiptValidationError("ALLOCATION_OPERATION_ID_MISMATCH", "Allocation Receipt operation_id mismatch")
    if p.get("budget_receipt_digest") != receipt_payload.get("budget_receipt_digest"):
        raise ReceiptValidationError("BUDGET_RECEIPT_DIGEST_MISMATCH", "Allocation budget_receipt_digest mismatch")

    snapshot_id = p.get("config_snapshot_id")
    coordinator_id = p.get("coordinator_id")
    snapshot = trust_snapshots.get(snapshot_id) if isinstance(trust_snapshots, Mapping) else None
    if not isinstance(snapshot, Mapping):
        raise ReceiptValidationError("ALLOCATION_SNAPSHOT_UNKNOWN", "config_snapshot_id is not enrolled")
    trusted_keys = allocation_keys_for(trust_snapshots, snapshot_id, coordinator_id)
    if trusted_keys is None:
        raise ReceiptValidationError("ALLOCATION_COORDINATOR_UNKNOWN", "coordinator_id is not enrolled for this snapshot")
    key_id = p.get("coordinator_key_id")
    if key_id not in trusted_keys:
        raise ReceiptValidationError("ALLOCATION_KEY_ID_UNKNOWN", "coordinator_key_id is not enrolled for this snapshot")

    # The three identity fields below come from deployment configuration keys
    # used for the lookup above; they do not create trust from the receipt.
    expected = {
        "coordinator_id": coordinator_id,
        "coordinator_key_id": key_id,
        "config_snapshot_id": snapshot_id,
        "operation_id": receipt_payload["operation_id"],
        "request_digest": computed_d_e,
        "budget_receipt_digest": receipt_payload["budget_receipt_digest"],
    }
    status = verify_allocation_receipt(parsed, trusted_keys=trusted_keys, expected=expected)
    if status is AllocationReceiptVerification.VALID:
        return
    codes = {
        AllocationReceiptVerification.INVALID: "ALLOCATION_INVALID",
        AllocationReceiptVerification.INCOMPLETE: "ALLOCATION_INCOMPLETE",
        AllocationReceiptVerification.UNKNOWN: "ALLOCATION_KEY_UNKNOWN",
    }
    raise ReceiptValidationError(
        codes.get(status, "ALLOCATION_INVALID"),
        f"Allocation Receipt verification failed: {status.value}",
    )


def validate_result_receipt(
    *,
    receipt: Any,
    envelope: Mapping[str, Any],
    intent_executor_id: str,
    intent_binding_digest: str,
    executor_public_key: Ed25519PublicKey,
    allocation_trust_snapshots: Mapping[str, Any] | None = None,
) -> None:
    """Validate envelope + Execution Receipt (+ Allocation evidence).

    ``intent_*`` values come from the signed INTENT entry (or the signed
    Journal entry on recovery), never from the client.  Raises
    ``ReceiptValidationError`` on any failure.
    """
    payload = _receipt_payload(receipt)

    if "receipt_version" not in payload:
        raise ReceiptValidationError("RECEIPT_VERSION_MISSING", "receipt_version is missing")
    version = payload["receipt_version"]
    if isinstance(version, bool) or not isinstance(version, int) or version not in (2, 3):
        raise ReceiptValidationError(
            "RECEIPT_VERSION_UNSUPPORTED",
            f"only receipt_version 2 or 3 is accepted (got {version!r})",
        )
    wanted_fields = er.RECEIPT_FIELDS_V2 if version == 2 else er.RECEIPT_FIELDS_V3
    if set(payload) != wanted_fields:
        raise ReceiptValidationError("RECEIPT_FIELDS", f"receipt v{version} field set does not match frozen fields")

    result = payload.get("result")
    expected_result_digest = digest({"domain": "agent-tool-result-v1", "result": result})
    if payload.get("result_digest") != expected_result_digest:
        raise ReceiptValidationError("RESULT_DIGEST_MISMATCH", "result_digest does not match frozen recomputation")

    try:
        envelope_version = jmod.result_envelope_version(envelope)
    except jmod.JournalError as exc:
        raise ReceiptValidationError("ENVELOPE_FIELDS", str(exc)) from exc
    expected_envelope_version = 1 if version == 2 else 2
    if envelope_version != expected_envelope_version:
        raise ReceiptValidationError(
            "ENVELOPE_VERSION_MISMATCH",
            f"receipt v{version} requires RESULT envelope v{expected_envelope_version}",
        )
    if not is_sha256(envelope.get("binding_digest")):
        raise ReceiptValidationError("BINDING_DIGEST_FORMAT", "RESULT envelope binding_digest is not sha256")

    envelope_result = envelope.get("result")
    if payload.get("result") != envelope_result:
        raise ReceiptValidationError("RESULT_ENVELOPE_MISMATCH", "Receipt result != RESULT envelope result")
    expected_envelope_digest = digest({"domain": "agent-tool-result-v1", "result": envelope_result})
    if payload.get("result_digest") != expected_envelope_digest:
        raise ReceiptValidationError(
            "ENVELOPE_RESULT_DIGEST_MISMATCH",
            "Receipt result_digest does not match digest of RESULT envelope result",
        )

    if payload.get("executor_id") != intent_executor_id:
        raise ReceiptValidationError("EXECUTOR_ID_MISMATCH", "Receipt executor_id != INTENT executor_id")
    if payload.get("operation_id") != envelope.get("operation_id"):
        raise ReceiptValidationError("OPERATION_ID_MISMATCH", "Receipt operation_id != RESULT envelope operation_id")
    if payload.get("binding_digest") != envelope.get("binding_digest"):
        raise ReceiptValidationError("BINDING_DIGEST_MISMATCH", "Receipt binding_digest != RESULT envelope binding_digest")
    if envelope.get("binding_digest") != intent_binding_digest:
        raise ReceiptValidationError("INTENT_BINDING_MISMATCH", "RESULT envelope binding_digest != INTENT binding_digest")

    try:
        ok = er.verify_execution_receipt(
            receipt,
            executor_public_key,
            expected={
                "executor_id": intent_executor_id,
                "operation_id": envelope["operation_id"],
                "binding_digest": envelope["binding_digest"],
            },
        )
    except Exception as exc:  # noqa: BLE001 - verifier raises ValueError on bad sig
        raise ReceiptValidationError("RECEIPT_SIGNATURE", "Receipt signature verification raised an error") from exc
    if not ok:
        raise ReceiptValidationError("RECEIPT_SIGNATURE", "Receipt signature verification failed")

    if version == 3:
        _validate_allocation_evidence(
            envelope=envelope,
            receipt_payload=payload,
            trust_snapshots=allocation_trust_snapshots,
        )


__all__ = ["ReceiptValidationError", "validate_result_receipt"]
