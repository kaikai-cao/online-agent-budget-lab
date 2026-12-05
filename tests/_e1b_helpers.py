"""Test helpers for E1.9-B tests: build valid Receipt v2 and service configs."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Mapping

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from online_budget.allocation_receipts import sign_allocation_receipt
from online_budget.canonical import b64encode, digest, public_key_bytes
from online_budget.execution_receipts import RECEIPT_FIELDS_V2, sign_execution_receipt
from online_budget.journal_service_config import ServiceConfig


def sha(value: str) -> str:
    return "sha256:" + value * 64


def receipt_v2(
    *,
    executor_id: str,
    operation_id: str,
    binding_digest: str,
    result: Any,
    key: Ed25519PrivateKey,
    version: int = 2,
    **overrides: Any,
) -> dict[str, Any]:
    """Build a valid v2 ExecutionReceipt dict (or tamper via overrides/version)."""
    payload: dict[str, Any] = {
        "receipt_version": version,
        "executor_id": executor_id,
        "coordinator_id": "coord-1",
        "global_budget_id": "gb-1",
        "gateway_id": "gw-1",
        "lease_id": "lease-1",
        "operation_id": operation_id,
        "binding_digest": binding_digest,
        "budget_receipt_digest": sha("b"),
        "tool_name": "local.echo",
        "tool_schema_hash": sha("t"),
        "arguments_digest": sha("g"),
        "status": "SUCCEEDED",
        "result_digest": digest({"domain": "agent-tool-result-v1", "result": result}),
        "result": result,
        "completed_at": 1_800_000_000,
        "executor_authorization_digest": sha("e"),
    }
    payload.update(overrides)
    receipt = sign_execution_receipt(payload, key)
    return receipt.as_dict()


def receipt_v3(
    *, executor_id: str, operation_id: str, binding_digest: str, result: Any,
    key: Ed25519PrivateKey, allocation_receipt_digest: str,
    executor_authorization_digest: str | None = None,
    budget_receipt_digest: str | None = None,
    status: str = "SUCCEEDED",
) -> dict[str, Any]:
    """Build a valid v3 ExecutionReceipt dict (original signed object)."""
    overrides: dict[str, Any] = {
        "allocation_receipt_digest": allocation_receipt_digest,
        "status": status,
    }
    if executor_authorization_digest is not None:
        overrides["executor_authorization_digest"] = executor_authorization_digest
    if budget_receipt_digest is not None:
        overrides["budget_receipt_digest"] = budget_receipt_digest
    return receipt_v2(
        executor_id=executor_id, operation_id=operation_id,
        binding_digest=binding_digest, result=result, key=key, version=3, **overrides
    )


def allocation_receipt_dict(
    *, coordinator_id: str, coordinator_key_id: str, operation_id: str,
    request_digest: str, budget_receipt_digest: str, config_snapshot_id: str,
    key: Ed25519PrivateKey, amount: int = 7,
    resource_root_id: str = "root-1", resource_owner_id: str = "owner-1",
    scope_id: str = "scope-1",
) -> dict[str, Any]:
    """Build a Coordinator-signed Allocation Receipt forJournal v2 tests."""
    payload = {
        "receipt_version": 1,
        "coordinator_id": coordinator_id,
        "coordinator_key_id": coordinator_key_id,
        "operation_id": operation_id,
        "request_digest": request_digest,
        "budget_receipt_digest": budget_receipt_digest,
        "config_snapshot_id": config_snapshot_id,
        "resource_root_id": resource_root_id,
        "resource_owner_id": resource_owner_id,
        "scope_id": scope_id,
        "amount": amount,
    }
    return sign_allocation_receipt(payload, key).as_dict()


def content_snapshot_id(
    *, coordinator_id: str, key_id: str, key: Ed25519PrivateKey,
) -> str:
    """B1-4.6-C2-D-R1: compute the content-addressed snapshot id for a one-key
    raw trust snapshot, so test fixtures satisfy the frozen binding contract.
    """
    from online_budget.allocation_snapshot import snapshot_id_from_parts

    return snapshot_id_from_parts(
        coordinator_id=coordinator_id,
        key_id=key_id,
        key_b64=b64encode(public_key_bytes(key.public_key())),
    )


def allocation_trust_raw(
    *, snapshot_id: str, coordinator_id: str, key_id: str,
    key: Ed25519PrivateKey,
) -> dict[str, Any]:
    """Raw deployment trust mapping accepted by ServiceConfig.from_dict."""
    return {
        snapshot_id: {
            "allowed_coordinators": {
                coordinator_id: {
                    "trusted_keys": {
                        key_id: b64encode(public_key_bytes(key.public_key()))
                    }
                }
            }
        }
    }


def make_binding_payload(
    *, operation_id: str, executor_id: str = "exec-c", tool_name: str = "local.echo"
) -> tuple[dict[str, Any], str]:
    """Build a VALID 14-field ToolCallBinding.payload() and its true digest.

    E1.9-C.1 C4 re-derives request identity from this payload (never from a
    caller claim), so integration tests need a genuine binding payload rather
    than a bare operation_id.  Returns ``(payload, binding_digest)``.
    """
    from online_budget.tool_binding import ToolCallBinding

    binding = ToolCallBinding(
        version=1,
        operation_id=operation_id,
        gateway_id="gw-1",
        coordinator_id="coord-1",
        global_budget_id="gb-1",
        lease_id="lease-1",
        global_lease_grant_digest=sha("a"),
        execution_grant_digest=sha("b"),
        context_digest=sha("c"),
        tool_name=tool_name,
        tool_schema_hash=sha("d"),
        arguments_digest=sha("e"),
        canonicalization_version="python-canonical-json-v1",
        executor_id=executor_id,
    )
    binding.validate()
    return binding.payload(), binding.binding_digest


def result_envelope(
    *, operation_id: str, binding_digest: str, result: Any, receipt: Mapping[str, Any]
) -> dict[str, Any]:
    return {
        "operation_id": operation_id,
        "binding_digest": binding_digest,
        "result": result,
        "execution_receipt": dict(receipt),
    }


def result_envelope_v2(
    *, operation_id: str, binding_digest: str, result: Any, receipt: Mapping[str, Any],
    allocation_receipt: Mapping[str, Any], cross_layer_digest: str,
    metering_quote_digest: str, envelope_version: int = 2,
) -> dict[str, Any]:
    return {
        "envelope_version": envelope_version,
        "operation_id": operation_id,
        "binding_digest": binding_digest,
        "result": result,
        "execution_receipt": dict(receipt),
        "allocation_receipt": dict(allocation_receipt),
        "cross_layer_digest": cross_layer_digest,
        "metering_quote_digest": metering_quote_digest,
    }


def make_config(
    *,
    base_dir: str | Path,
    journal_key: Ed25519PrivateKey,
    executor_key: Ed25519PrivateKey,
    executor_id: str = "exec-A",
    # R-A2: SID is the sole mapping primary key.  The default SID matches
    # simulated_caller()'s default SID so unit tests exercise the real lookup.
    os_identity: str = "S-1-5-99-TEST",
    pipe_name: str = "e1b-test-pipe",
    allowed_sid: str | None = None,
    allocation_trust_snapshots: Mapping[str, Any] | None = None,
) -> tuple[ServiceConfig, dict[str, Any]]:
    """Create a ServiceConfig and return (config, raw_dict)."""
    from online_budget.canonical import public_key_bytes, private_key_bytes

    journal_sign_b64 = b64encode(private_key_bytes(journal_key))
    journal_verify_b64 = b64encode(public_key_bytes(journal_key.public_key()))
    exec_pub_b64 = b64encode(public_key_bytes(executor_key.public_key()))
    raw = {
        "pipe_name": pipe_name,
        "journal_db_path": str(Path(base_dir) / "journal.sqlite3"),
        "idempotency_db_path": str(Path(base_dir) / "idem.sqlite3"),
        "journal_signing_key_b64": journal_sign_b64,
        "journal_verify_key_b64": journal_verify_b64,
        "allowed_client_sids": [allowed_sid or "S-1-5-32-544"],
        "os_identity_to_executor_ids": {os_identity: [executor_id]},
        "executor_public_keys": {executor_id: exec_pub_b64},
    }
    if allocation_trust_snapshots is not None:
        raw["allocation_trust_snapshots"] = dict(allocation_trust_snapshots)
    return ServiceConfig.from_dict(raw, base_dir=base_dir), raw


def write_service_config_json(path: str | Path, raw: Mapping[str, Any]) -> None:
    """Persist a raw service config dict to JSON for the standalone process."""
    Path(path).write_text(json.dumps(dict(raw), ensure_ascii=False), encoding="utf-8")


def simulated_caller(account: str, *, sid: str = "S-1-5-99-TEST") -> Any:
    from online_budget.journal_identity import CallerIdentity

    return CallerIdentity(
        sid=sid, account=account, via="TEST_SIMULATED", is_os_backed=False
    )


def make_identity_binding(
    executor_id: str, *, sid: str = "S-1-5-99-TEST", os_backed: bool = True
) -> Any:
    """R-A2: UNIT-TEST local identity binding with an injected SID.

    This is NOT a real Windows OS identity test.  Production uses
    ``ExecutorIdentityBinding`` with its default process-token provider.
    """
    from online_budget.journal_identity import (
        CallerIdentity, ExecutorIdentityBinding, StaticIdentityProvider,
    )

    # R1.1: explicit TEST seam.  This binding is NOT a production boundary;
    # its provider can return is_os_backed=True but is a StaticIdentityProvider,
    # which a production-bound binding would reject by exact-type + source tag.
    return ExecutorIdentityBinding.for_testing(
        {sid: executor_id},
        identity_provider=StaticIdentityProvider(
            CallerIdentity(
                sid=sid, account="TESTHOST\\exec_acct",
                via="TEST_SIMULATED_LOCAL", is_os_backed=os_backed,
            )
        ),
        require_os_backed=os_backed,
    )
