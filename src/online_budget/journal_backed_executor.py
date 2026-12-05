"""E1.9-C orchestration layer: bind the independent Journal Service to the
existing Executor execution chain (C1 IPC / C2 ordering / C3 recovery).

E1.9-C.1 authoritative-ordering correction (baseline 309e465):
  * A1 write lock is now on the REAL ExecutionStore DB via
    ``ExecutionStore.write_transaction()`` -- NOT on a separate sync DB.  The
    BEGIN IMMEDIATE spans dedup / Journal query / G2 / INTENT / dispatch /
    RESULT / local commit.  The E1CLocalState cursor tables are created in the
    SAME DB file, so the single transaction covers them too (C2).
  * Journal RESULT is appended via a ``before_store_commit`` callback that runs
    INSIDE execute_e1's local transaction -- AFTER the original Receipt is
    signed, BEFORE the local row is inserted/committed.  Thus RESULT is always
    authoritative before the ExecutionStore commit (C1).  Local commit failure
    leaves a recoverable RESULT; retry restores the ORIGINAL receipt.
  * G2 LOCAL_STATE_BEHIND is no longer a no-op: it replays seq-by-seq with
    prev_digest / checkpoint / INTENT-RESULT validation and recovers original
    receipts, with NO dispatch until caught up (C3).
  * Request identity (operation_id + binding_digest) is re-derived from the
    pending binding PAYLOAD and cross-checked before any INTENT (C4).

Design boundaries (E0 §9 — do not weaken):
  * The four pre-dispatch gates, dispatch, Receipt signing and one-shot
    capability inside ``TrustedToolExecutor.execute_e1()`` are UNCHANGED.  Only
    optional keyword arguments (``store_con`` / ``before_store_commit``) were
    added to thread the A1 connection and the RESULT callback through; no gate,
    credential format or signature protocol was altered.
  * Recovery returns the ORIGINAL signed Receipt.  It verifies signature +
    binding + envelope digest and NEVER re-signs (E0 §9.2 constraint 6).
  * Cross-store atomicity between the Journal and the ExecutionStore is NOT
    claimed: a RESULT-then-local-commit failure is a Saga window (E1.9 §2.4).
  * No G1b / exactly-once / execution-truth claims.  Journal is a trusted
    recorder, not an execution-proof oracle (E0 §7-8).
"""

from __future__ import annotations

from contextlib import contextmanager
import copy
import json
from pathlib import Path
import sqlite3
from typing import Any, Callable, Mapping
from types import MappingProxyType
import dataclasses

from . import execution_receipts as er
from . import journal as jmod
from .allocation_receipts import AllocationReceipt, validate_allocation_receipt_payload
from .canonical import canonical_json_bytes, is_sha256
from .e1_encoding import canonical_digest
from .e1_runtime import compute_cross_layer_admission_digest
from .executor_authorization import (
    ExecutorAuthorization,
    ExecutorAuthorizationError,
    verify_executor_authorization,
)
from .journal_client import JournalClient, JournalClientError
from .journal_identity import ExecutorIdentityBinding, ExecutorIdentityBindingError
from .journal_receipt_validator import ReceiptValidationError, validate_result_receipt
from .allocation_snapshot import (
    AllocationSnapshotError,
    validate_allocation_trust_snapshots,
)
from .metering import MeteringAttestation, compute_metering_quote_digest

# Domain tag is the actually frozen one (journal.py DOMAIN_RESULT_ENVELOPE).
RESULT_ENVELOPE_DOMAIN = "e1-result-envelope-v1"


class E1CFailClosed(RuntimeError):
    """Any condition that must stop execution without dispatch."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


class E1CStateDiverged(E1CFailClosed):
    def __init__(self, message: str) -> None:
        super().__init__("LOCAL_STATE_DIVERGED", message)


class E1CRollbackSuspected(E1CFailClosed):
    def __init__(self, message: str) -> None:
        super().__init__("ROLLBACK_SUSPECTED", message)


class E1CIntegrityFailure(E1CFailClosed):
    def __init__(self, message: str) -> None:
        super().__init__("JOURNAL_INTEGRITY_FAILURE", message)


class E1CReceiptInvalid(E1CFailClosed):
    def __init__(self, message: str) -> None:
        super().__init__("RECOVERED_RECEIPT_INVALID", message)


# ---------------------------------------------------------------------------
# Local sync state (separate DB; frozen ExecutionStore untouched)
# ---------------------------------------------------------------------------


class E1CLocalState:
    """Durable local sync state for E1.9-C.

    Tables:
      e1c_status(operation_id PK, binding_digest, result_json, receipt_json,
                 last_applied_seq, last_checkpoint_digest)
      e1c_meta(k PK, v) -- stores global last_applied_seq / last_checkpoint_digest.
    """

    def __init__(self, database_path: str | Path) -> None:
        self.path = Path(database_path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._db() as con:
            con.execute(
                "CREATE TABLE IF NOT EXISTS e1c_status ("
                "operation_id TEXT PRIMARY KEY, binding_digest TEXT NOT NULL, "
                "result_json TEXT NOT NULL, receipt_json TEXT NOT NULL, "
                "last_applied_seq INTEGER NOT NULL, last_checkpoint_digest TEXT NOT NULL)"
            )
            con.execute("CREATE TABLE IF NOT EXISTS e1c_meta (k TEXT PRIMARY KEY, v TEXT NOT NULL)")

    def _connect(self):
        con = sqlite3.connect(self.path, timeout=30.0, isolation_level=None)
        con.row_factory = sqlite3.Row
        con.execute("PRAGMA busy_timeout=30000")
        con.execute("PRAGMA synchronous=FULL")
        return con

    @contextmanager
    def _db(self):
        con = self._connect()
        try:
            yield con
        finally:
            if con.in_transaction:
                con.rollback()
            con.close()

    @contextmanager
    def write_lock(self):
        """A1: BEGIN IMMEDIATE held until commit/rollback, covering dispatch."""
        with self._db() as con:
            con.execute("BEGIN IMMEDIATE")
            try:
                yield con
            except BaseException:
                con.rollback()
                raise
            else:
                con.commit()

    # -- per-operation status ---------------------------------------------------
    def get_status(self, con, operation_id: str) -> dict[str, Any] | None:
        row = con.execute("SELECT * FROM e1c_status WHERE operation_id=?", (operation_id,)).fetchone()
        if row is None:
            return None
        return {
            "operation_id": row["operation_id"],
            "binding_digest": row["binding_digest"],
            "result": json.loads(row["result_json"]),
            "receipt": json.loads(row["receipt_json"]),
            "last_applied_seq": int(row["last_applied_seq"]),
            "last_checkpoint_digest": row["last_checkpoint_digest"],
        }

    def put_status(self, con, *, operation_id: str, binding_digest: str, result: Any,
                   receipt: Mapping[str, Any], last_applied_seq: int,
                   last_checkpoint_digest: str) -> None:
        existing = self.get_status(con, operation_id)
        receipt_json = canonical_json_bytes(dict(receipt)).decode("utf-8")
        result_json = canonical_json_bytes(result).decode("utf-8")
        if existing is not None:
            # C1-D: compare result as well as binding_digest/receipt.  canonical
            # re-serialization makes the comparison insensitive to key order but
            # sensitive to any real value change.  Any parse failure fails closed.
            try:
                existing_result_bytes = canonical_json_bytes(existing["result"])
                new_result_bytes = canonical_json_bytes(result)
                receipt_equal = existing["receipt"] == dict(receipt)
            except (TypeError, ValueError) as exc:
                raise E1CFailClosed(
                    "LOCAL_STATE_CONFLICT",
                    f"existing state result/receipt is not canonicalizable: {exc}",
                ) from exc
            if (existing["binding_digest"] != binding_digest
                    or existing_result_bytes != new_result_bytes
                    or not receipt_equal):
                raise E1CFailClosed(
                    "LOCAL_STATE_CONFLICT",
                    "operation_id already bound to a different result/receipt",
                )
            return
        con.execute(
            "INSERT INTO e1c_status(operation_id,binding_digest,result_json,receipt_json,"
            "last_applied_seq,last_checkpoint_digest) VALUES(?,?,?,?,?,?)",
            (operation_id, binding_digest, result_json, receipt_json,
             last_applied_seq, last_checkpoint_digest),
        )

    # -- global sync cursor -----------------------------------------------------
    def get_sync(self, con) -> dict[str, Any]:
        rows = {r["k"]: r["v"] for r in con.execute("SELECT k,v FROM e1c_meta").fetchall()}
        seq = int(rows.get("last_applied_seq", "0"))
        digest = rows.get("last_checkpoint_digest", "")
        return {"last_applied_seq": seq, "last_checkpoint_digest": digest}

    def set_sync(self, con, *, last_applied_seq: int, last_checkpoint_digest: str) -> None:
        # C1-D / P-06: the cursor is monotone and a given seq has an immutable
        # checkpoint digest.  A stale seq or a rewritten digest of an already
        # applied seq fails closed BEFORE any write; the caller's write_transaction
        # then rolls back the whole operation.
        #
        # C2-C1-R1: distinguish the TRUE initial state from an already-applied
        # state whose checkpoint digest is missing.  Only seq==0 with an empty
        # digest is a virgin state.  C2-C1-R1-R2: the virgin same-seq binding
        # exception is REMOVED -- no production path binds a digest at seq==0;
        # the real first binding is always via seq-forward (0 -> >=1).  A virgin
        # seq==0 may only stay empty at the same seq; a non-empty same-seq digest
        # fails closed.  For an already-applied seq>0, an empty digest is NOT
        # evidence that no digest was ever bound, so it cannot authorize a
        # same-seq (re)binding: that fails closed and preserves the scene.
        current = self.get_sync(con)
        if last_applied_seq < current["last_applied_seq"]:
            raise E1CFailClosed(
                "CURSOR_REGRESSION",
                f"last_applied_seq would move backwards ({current['last_applied_seq']} -> {last_applied_seq})",
            )
        if last_applied_seq == current["last_applied_seq"]:
            current_digest = current["last_checkpoint_digest"]
            if current_digest:
                # State C: a non-empty digest is already bound to this seq and
                # is immutable; identical value stays idempotent.
                if last_checkpoint_digest != current_digest:
                    raise E1CFailClosed(
                        "CHECKPOINT_DIGEST_CONFLICT",
                        "checkpoint digest of an already applied seq cannot change",
                    )
            elif last_applied_seq > 0:
                # State B: already-applied seq with a missing digest.  A missing
                # digest must not become permission to (re)bind at the same seq,
                # regardless of whether the incoming digest is empty or not.
                raise E1CFailClosed(
                    "CHECKPOINT_DIGEST_CONFLICT",
                    "checkpoint digest is missing for an already applied seq; "
                    "same-seq binding is not permitted",
                )
            elif last_checkpoint_digest:
                # State A (R1-R2): a virgin seq==0 with an empty digest may only
                # stay empty at the same seq.  Binding a non-empty digest here
                # fails closed; first binding happens via seq-forward instead.
                raise E1CFailClosed(
                    "CHECKPOINT_DIGEST_CONFLICT",
                    "virgin seq==0 digest cannot be bound at the same seq",
                )
            # seq==0, empty current digest, empty incoming digest: idempotent.
        con.execute(
            "INSERT INTO e1c_meta(k,v) VALUES('last_applied_seq',?) "
            "ON CONFLICT(k) DO UPDATE SET v=excluded.v",
            (str(last_applied_seq),),
        )
        con.execute(
            "INSERT INTO e1c_meta(k,v) VALUES('last_checkpoint_digest',?) "
            "ON CONFLICT(k) DO UPDATE SET v=excluded.v",
            (last_checkpoint_digest,),
        )


# ---------------------------------------------------------------------------
# G2 three-state judgement (E1.8 §7.4)
# ---------------------------------------------------------------------------


def judge_g2_state(client: JournalClient, local_seq: int, local_digest: str) -> str:
    """Return LOCAL_STATE_BEHIND / LOCAL_STATE_DIVERGED / ROLLBACK_SUSPECTED / OK.

    Comparison object = the historical checkpoint at ``local_seq`` vs the
    authoritative checkpoint at the SAME seq (NOT the latest head).  E1.8 §7.4.
    """
    if local_seq == 0:
        return "OK"  # virgin local state; nothing to compare
    try:
        head = client.get_head()
    except JournalClientError as exc:
        if exc.code == "EMPTY_JOURNAL":
            # Journal has no head but local claims applied seq>0: loss/rollback
            # of authoritative history -> cannot confirm -> fail closed.
            return "ROLLBACK_SUSPECTED"
        raise
    head_seq = int(head["seq"])
    if local_seq > head_seq:
        # Local cursor ahead of authority: no same-seq evidence to compare.
        return "ROLLBACK_SUSPECTED"
    cp = client.get_checkpoint(seq=local_seq)
    if cp is None:
        # Authority has no checkpoint at the local seq -> cannot verify prefix.
        return "ROLLBACK_SUSPECTED"
    auth_digest = cp.get("checkpoint_digest")
    if not isinstance(auth_digest, str):
        return "ROLLBACK_SUSPECTED"
    if auth_digest != local_digest:
        return "LOCAL_STATE_DIVERGED"
    if local_seq < head_seq:
        return "LOCAL_STATE_BEHIND"
    return "OK"


# ---------------------------------------------------------------------------
# Recovery: return the ORIGINAL receipt, never rebuild (E0 §9.2 / E1.8 §5.2)
# ---------------------------------------------------------------------------


def recover_result_from_entry(
    *, entry: Mapping[str, Any], operation_id: str, binding_digest: str,
    executor_public_key, expect_result: Any | None = None,
    allocation_trust_snapshots: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Validate a signed RESULT entry and extract (result, original_receipt).

    Checks: entry phase, operation_id, envelope digest recomputation, receipt
    signature + field bindings, B-F1 result<->receipt binding.  Returns the
    original receipt object verbatim.
    """
    if entry.get("phase") != "RESULT":
        raise E1CReceiptInvalid("entry is not a RESULT entry")
    if entry.get("operation_id") != operation_id:
        raise E1CReceiptInvalid("entry operation_id mismatch")
    env = entry.get("envelope")
    if not isinstance(env, Mapping):
        raise E1CReceiptInvalid("RESULT entry has no envelope")
    try:
        jmod.result_envelope_version(env)
    except jmod.JournalError as exc:
        raise E1CReceiptInvalid(f"RESULT envelope shape/version invalid: {exc}") from exc
    if env.get("operation_id") != operation_id:
        raise E1CReceiptInvalid("envelope operation_id mismatch")
    if env.get("binding_digest") != binding_digest:
        raise E1CReceiptInvalid("envelope binding_digest mismatch")
    # Recompute the envelope digest with the domain selected by the EXACT
    # envelope version; v1 and v2 never share a domain.
    try:
        expected_payload_digest = jmod.result_payload_digest(env)
    except jmod.JournalError as exc:
        raise E1CReceiptInvalid(f"envelope digest unavailable: {exc}") from exc
    if entry.get("payload_digest") != expected_payload_digest:
        raise E1CReceiptInvalid("envelope digest recomputation mismatch")
    receipt = env.get("execution_receipt")
    try:
        validate_result_receipt(
            receipt=receipt,
            envelope=env,
            intent_executor_id=entry.get("executor_id"),
            intent_binding_digest=binding_digest,
            executor_public_key=executor_public_key,
            allocation_trust_snapshots=allocation_trust_snapshots,
        )
    except ReceiptValidationError as exc:
        raise E1CReceiptInvalid(f"{exc.code}: {exc.message}") from exc
    payload = receipt["payload"] if isinstance(receipt, dict) and "payload" in receipt else None
    if payload is None:
        raise E1CReceiptInvalid("original Receipt has no payload")
    if payload.get("result") != env.get("result"):
        raise E1CReceiptInvalid("Receipt result != envelope result (B-F1)")
    if expect_result is not None and env.get("result") != expect_result:
        raise E1CReceiptInvalid("recovered result differs from requested result")
    return {"result": env["result"], "receipt": dict(receipt)}


# ---------------------------------------------------------------------------
# Request identity derivation (E1.9-C.1 C4)
# ---------------------------------------------------------------------------


def derive_request_identity(pending: Any) -> tuple[str, str, Any]:
    """Re-derive (operation_id, binding_digest, ToolCallBinding) from the
    pending execution's binding PAYLOAD -- never trust any caller-supplied or
    pending-embedded ``binding_digest`` claim.

    This mirrors the frozen ``execute_e1`` Gate 1a exactly: the binding payload
    must be the exact 14-field set of ToolCallBinding.payload(), validate(), and
    the digest is computed from those fields.  Any mismatch/missing field fails
    closed BEFORE any Journal INTENT is appended (E1.9-C.1 C4).
    """
    from .tool_binding import ToolCallBinding

    raw = getattr(pending, "binding", None)
    fields = {f.name for f in dataclasses.fields(ToolCallBinding)} - {"binding_digest"}
    if not isinstance(raw, Mapping) or set(raw) != fields:
        raise E1CFailClosed("BAD_PENDING_BINDING", "PendingExecution binding payload malformed")
    try:
        binding = ToolCallBinding(**dict(raw))
        binding.validate()
    except (TypeError, ValueError) as exc:
        raise E1CFailClosed("BAD_PENDING_BINDING", f"PendingExecution binding invalid: {exc}") from exc
    return binding.operation_id, binding.binding_digest, binding


def _deep_freeze(value: Any) -> Any:
    """Return a recursively immutable, JSON-shape-preserving copy."""
    if isinstance(value, Mapping):
        return MappingProxyType({key: _deep_freeze(item) for key, item in value.items()})
    if isinstance(value, (list, tuple)):
        return tuple(_deep_freeze(item) for item in value)
    return value


def _deep_thaw(value: Any) -> Any:
    """Return a fresh JSON-serializable copy from a frozen evidence snapshot."""
    if isinstance(value, Mapping):
        return {key: _deep_thaw(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_deep_thaw(item) for item in value]
    return value


@dataclasses.dataclass(frozen=True)
class _JournalEvidence:
    """Deeply immutable RESULT evidence snapshot from before any INTENT/dispatch."""

    allocation_receipt: Mapping[str, Any]
    cross_layer_digest: str
    metering_quote_digest: str

    def allocation_receipt_for_envelope(self) -> dict[str, Any]:
        """Return a detached, JSON-serializable copy for the RESULT envelope."""
        copy = _deep_thaw(self.allocation_receipt)
        if not isinstance(copy, dict):
            raise E1CFailClosed(
                "ALLOCATION_EVIDENCE_SNAPSHOT_INVALID", "frozen Allocation Receipt is not an object"
            )
        return copy


def _executor_requires_allocation(executor: Any) -> bool:
    """Read the deployment-fixed Executor policy; never caller/dispatch input."""
    return getattr(executor, "_allocation_required", False) is True


def _detached_pending_execution(*, pending: Any, allocation_receipt: Mapping[str, Any]) -> Any:
    """Build an execution input detached from the caller-owned object.

    Production ``PendingExecution`` is a frozen dataclass -> dataclasses.replace().
    Non-dataclass test doubles -> copy.copy() plus per-field deep copies of
    mutable fields; immutable fields may be shared.  Any failure fails closed:
    never return the original object and never continue with shared evidence.
    """
    detached_receipt = _deep_thaw(_deep_freeze(allocation_receipt))
    if not isinstance(detached_receipt, dict):
        raise E1CFailClosed(
            "PRE_DISPATCH_EXECUTION_COPY_FAILED", "detached Allocation Receipt is not an object"
        )

    if dataclasses.is_dataclass(pending):
        try:
            fields = {field.name for field in dataclasses.fields(pending)}
        except (TypeError, ValueError) as exc:
            raise E1CFailClosed(
                "PRE_DISPATCH_EXECUTION_COPY_FAILED", f"cannot enumerate dataclass fields: {exc}"
            ) from exc
        if "allocation_receipt" not in fields:
            raise E1CFailClosed(
                "PRE_DISPATCH_PENDING_NO_ALLOCATION_FIELD", "PendingExecution lacks allocation_receipt"
            )
        changes: dict[str, Any] = {}
        for name in fields:
            value = getattr(pending, name)
            if isinstance(value, (Mapping, list, tuple)):
                changes[name] = _deep_thaw(_deep_freeze(value))
        changes["allocation_receipt"] = detached_receipt
        try:
            return dataclasses.replace(pending, **changes)
        except (TypeError, ValueError) as exc:
            raise E1CFailClosed(
                "PRE_DISPATCH_EXECUTION_COPY_FAILED", f"cannot detach PendingExecution: {exc}"
            ) from exc

    # Non-dataclass test double: copy.copy() creates a new instance; mutable
    # fields are then replaced by detached copies.  Immutable fields are shared.
    try:
        instance_vars = dict(vars(pending))
    except TypeError as exc:
        raise E1CFailClosed(
            "PRE_DISPATCH_PENDING_NO_FIELDS", f"pending object has no instance dict: {exc}"
        ) from exc
    if "allocation_receipt" not in instance_vars:
        raise E1CFailClosed(
            "PRE_DISPATCH_PENDING_NO_ALLOCATION_FIELD", "pending object lacks allocation_receipt"
        )
    try:
        copied = copy.copy(pending)
    except Exception as exc:
        raise E1CFailClosed(
            "PRE_DISPATCH_EXECUTION_COPY_FAILED", f"copy.copy(pending) failed: {exc}"
        ) from exc
    if copied is pending:
        raise E1CFailClosed(
            "PRE_DISPATCH_EXECUTION_COPY_FAILED", "copy.copy(pending) returned the original object"
        )
    copied_vars = vars(copied)
    if copied_vars is instance_vars or copied_vars is vars(pending):
        raise E1CFailClosed(
            "PRE_DISPATCH_EXECUTION_COPY_FAILED", "copied object shares its instance dict"
        )
    try:
        for name, value in instance_vars.items():
            if isinstance(value, (Mapping, list, tuple)):
                setattr(copied, name, _deep_thaw(_deep_freeze(value)))
        setattr(copied, "allocation_receipt", detached_receipt)
    except Exception as exc:
        raise E1CFailClosed(
            "PRE_DISPATCH_EXECUTION_COPY_FAILED", f"cannot detach pending fields: {exc}"
        ) from exc
    return copied


def _authorization_digest_for_journal(*, executor: Any, binding: Any,
                                      dispatch_args: Mapping[str, Any]) -> str:
    """Derive the authorization digest from the SAME object Executor will verify."""
    raw = dispatch_args.get("executor_authorization") if isinstance(dispatch_args, Mapping) else None
    if raw is None:
        raise E1CFailClosed("PRE_DISPATCH_AUTHORIZATION_MISSING", "Executor Authorization is missing")
    try:
        auth = raw if isinstance(raw, ExecutorAuthorization) else ExecutorAuthorization.from_dict(raw)
    except (TypeError, ValueError) as exc:
        raise E1CFailClosed(
            "PRE_DISPATCH_AUTHORIZATION_MALFORMED", f"Executor Authorization is malformed: {exc}"
        ) from exc

    # When the real Executor is present, verify the same authorization with the
    # same binding context before computing Journal evidence. Stub gates in
    # orchestration-only tests deliberately lack these trusted inputs; they
    # cannot claim this verification and are reported as such.
    issuer = getattr(executor, "issuer_public_key", None)
    lease = dispatch_args.get("online_lease_grant")
    grant = dispatch_args.get("execution_grant")
    clock = getattr(executor, "clock", None)
    executor_id = getattr(executor, "executor_id", None)
    if issuer is not None and lease is not None and grant is not None and callable(clock) and executor_id:
        try:
            verify_executor_authorization(
                auth, issuer,
                online_lease_grant=lease, execution_grant=grant,
                gateway_id=binding.gateway_id, coordinator_id=binding.coordinator_id,
                executor_id=executor_id, tool_name=binding.tool_name,
                tool_schema_hash=binding.tool_schema_hash, now=int(clock()),
                expected_arguments_digest=binding.arguments_digest,
                canonicalization_version=binding.canonicalization_version,
                require_argument_binding=True,
            )
        except (ExecutorAuthorizationError, TypeError, ValueError) as exc:
            raise E1CFailClosed(
                "PRE_DISPATCH_AUTHORIZATION_INVALID", f"Executor Authorization rejected: {exc}"
            ) from exc
    return auth.authorization_digest


def _precompute_journal_evidence(*, executor: Any, pending: Any, binding: Any,
                                 dispatch_args: Mapping[str, Any]) -> _JournalEvidence | None:
    """Recompute and cross-check Allocation evidence BEFORE INTENT and dispatch."""
    allocation_raw = getattr(pending, "allocation_receipt", None)
    pending_cross = getattr(pending, "cross_layer_digest", None)
    pending_meter = getattr(pending, "metering_quote_digest", None)
    allocation_required = _executor_requires_allocation(executor)
    if allocation_raw is None and pending_cross is None and pending_meter is None:
        if allocation_required:
            raise E1CFailClosed(
                "PRE_DISPATCH_ALLOCATION_EVIDENCE_MISSING_REQUIRED",
                "allocation_required Executor has no Allocation RESULT evidence",
            )
        return None
    if allocation_required and (
        allocation_raw is None or pending_cross is None or pending_meter is None
    ):
        raise E1CFailClosed(
            "PRE_DISPATCH_ALLOCATION_EVIDENCE_INCOMPLETE_REQUIRED",
            "allocation_required Executor has incomplete Allocation RESULT evidence",
        )
    if not isinstance(allocation_raw, Mapping):
        raise E1CFailClosed(
            "PRE_DISPATCH_ALLOCATION_RECEIPT_MISSING",
            "Allocation RESULT evidence was started without a complete Allocation Receipt",
        )
    authorization_digest = _authorization_digest_for_journal(
        executor=executor, binding=binding, dispatch_args=dispatch_args
    )
    raw_attestation = getattr(pending, "metering_attestation", None)
    if not isinstance(raw_attestation, Mapping) or set(raw_attestation) != {"attestation", "signature_b64"}:
        raise E1CFailClosed(
            "PRE_DISPATCH_METERING_ATTESTATION_MALFORMED",
            "PendingExecution metering attestation envelope is malformed",
        )
    try:
        attestation = MeteringAttestation(
            attestation=dict(raw_attestation["attestation"]),
            signature_b64=raw_attestation["signature_b64"],
        )
        recomputed_meter = compute_metering_quote_digest(attestation)
    except (TypeError, ValueError) as exc:
        raise E1CFailClosed(
            "PRE_DISPATCH_METERING_COMPUTE_FAILED", f"cannot recompute metering digest: {exc}"
        ) from exc
    if not is_sha256(pending_meter) or not is_sha256(pending_cross):
        raise E1CFailClosed(
            "PRE_DISPATCH_EVIDENCE_FORMAT", "pending metering/cross-layer digests must be sha256"
        )
    if pending_meter != recomputed_meter:
        raise E1CFailClosed(
            "PRE_DISPATCH_METERING_MISMATCH", "pending metering digest differs from recomputed digest"
        )
    try:
        recomputed_cross = compute_cross_layer_admission_digest(
            binding.binding_digest, authorization_digest, recomputed_meter
        )
    except Exception as exc:  # noqa: BLE001 - frozen helper raises E1FailClosed
        raise E1CFailClosed(
            "PRE_DISPATCH_D_E_COMPUTE_FAILED", f"cannot recompute D_E: {exc}"
        ) from exc
    if pending_cross != recomputed_cross:
        raise E1CFailClosed(
            "PRE_DISPATCH_CROSS_LAYER_MISMATCH", "pending cross-layer digest differs from recomputed D_E"
        )
    try:
        parsed_allocation = AllocationReceipt.from_dict(allocation_raw)
        validate_allocation_receipt_payload(parsed_allocation.payload)
    except (TypeError, ValueError) as exc:
        raise E1CFailClosed(
            "PRE_DISPATCH_ALLOCATION_RECEIPT_MALFORMED", f"Allocation Receipt is malformed: {exc}"
        ) from exc
    if parsed_allocation.payload.get("request_digest") != recomputed_cross:
        raise E1CFailClosed(
            "PRE_DISPATCH_ALLOCATION_REQUEST_MISMATCH",
            "Allocation Receipt request_digest differs from recomputed D_E",
        )
    return _JournalEvidence(
        allocation_receipt=_deep_freeze(allocation_raw),
        cross_layer_digest=recomputed_cross,
        metering_quote_digest=recomputed_meter,
    )


# ---------------------------------------------------------------------------
# Orchestrator
# ---------------------------------------------------------------------------


class JournalBackedExecutor:
    """Wrap TrustedToolExecutor.execute_e1 with Journal INTENT/RESULT + recovery.

    E1.9-C.1 authoritative ordering (C1/C2): the A1 write lock is on the REAL
    ``ExecutionStore`` DB (``store.write_transaction()``), held from dedup /
    Journal query through INTENT, dispatch, RESULT and the local commit.  The
    Journal RESULT is appended via a ``before_store_commit`` callback that runs
    INSIDE execute_e1's local transaction, AFTER the original Receipt is signed
    but BEFORE the local row is inserted/committed.  If the local commit fails,
    the RESULT is already authoritative and recovery restores the ORIGINAL
    receipt without a second dispatch or any re-signing.

    Cross-store atomicity is explicitly NOT claimed (E1.9 plan §2.4): a failure
    between RESULT append and local commit is a Saga window, recovered on retry.
    """

    def __init__(self, *, executor: Any, client: JournalClient, store: Any,
                 executor_public_key, state: E1CLocalState | None = None,
                 allocation_trust_snapshots: Mapping[str, Any] | None = None,
                 identity_binding: ExecutorIdentityBinding | None = None,
                 require_production_identity: bool = False) -> None:
        # R-A2.3: local OS identity binding is MANDATORY.  A caller-supplied
        # executor_id / client claim can never satisfy this parameter.
        if not isinstance(identity_binding, ExecutorIdentityBinding):
            raise E1CFailClosed(
                "LOCAL_IDENTITY_BINDING_REQUIRED",
                "an ExecutorIdentityBinding backed by local OS identity is required",
            )
        # R1.1: a production assembly can demand a PRODUCTION boundary, so an
        # injected test provider (even one claiming is_os_backed=True) can never
        # enter the production path.  Default False preserves unit-test seams;
        # the real deployment entry point must set this True (see REPORT:
        # PRODUCTION_WIRING_ABSENT -- no such entry point exists in this repo).
        if require_production_identity and not identity_binding.is_production_boundary:
            raise E1CFailClosed(
                "LOCAL_IDENTITY_NOT_PRODUCTION_BOUNDARY",
                "require_production_identity=True but the binding was built via a test seam",
            )
        self._identity_binding = identity_binding
        self._executor = executor
        self._client = client
        self._store = store
        # A1 correctness requires the sync cursor to live in the SAME database
        # as the ExecutionStore so write_transaction() covers it.  Fail closed
        # on any attempt to use a separate sync DB (the old P0-3 defect).
        store_path = Path(getattr(store, "path", "")).resolve()
        if state is not None and Path(state.path).resolve() != store_path:
            raise E1CFailClosed(
                "A1_DB_MISMATCH",
                "E1CLocalState must share the ExecutionStore database (A1 boundary)",
            )
        self._state = state if state is not None else E1CLocalState(store_path)
        self._pubkey = executor_public_key
        # B1-4.6-C2-D-R1: verify snapshot_id <-> content binding at the real
        # Executor config-loading path (parsed form, Ed25519PublicKey values).
        # No cross-process compare interface; each side independently checks
        # the same content-addressing rule.  Fail closed on any mismatch.
        try:
            validate_allocation_trust_snapshots(allocation_trust_snapshots, form="parsed")
        except AllocationSnapshotError as exc:
            raise E1CFailClosed(exc.code, exc.message) from exc
        self._allocation_trust_snapshots = allocation_trust_snapshots

    def _require_local_identity(self, *, signed_executor_id: Any, context: str) -> str:
        """R-A2.4: local OS identity must equal the SIGNED INTENT executor_id.

        ``signed_executor_id`` comes only from a verified signed Journal entry.
        This check is applied on all three recovery/execution paths and can
        never be satisfied by request params, Receipt fields or a client claim.
        """
        try:
            local_executor_id = self._identity_binding.resolve()
        except ExecutorIdentityBindingError as exc:
            raise E1CFailClosed(f"LOCAL_IDENTITY_{context}", str(exc)) from exc
        if not isinstance(signed_executor_id, str) or signed_executor_id != local_executor_id:
            raise E1CFailClosed(
                f"IDENTITY_INTENT_MISMATCH_{context}",
                f"signed executor_id={signed_executor_id!r} != local OS-bound executor_id={local_executor_id!r}",
            )
        return local_executor_id

    def _intent_executor_id(self, *, operation_id: str, context: str) -> str:
        """Fetch the authoritative SIGNED INTENT executor_id for an operation."""
        try:
            intent = self._client.get_entry(operation_id=operation_id, phase="INTENT")
        except JournalClientError as exc:
            raise E1CFailClosed(f"INTENT_LOOKUP_{context}", exc.message) from exc
        if intent is None:
            raise E1CFailClosed(f"INTENT_MISSING_{context}", "no signed INTENT for operation_id")
        self._require_local_identity(signed_executor_id=intent.get("executor_id"), context=context)
        return str(intent["executor_id"])

    @staticmethod
    def binding_digest_from_pending(pending: Any) -> str:
        return derive_request_identity(pending)[1]

    def _reconcile_existing_record(
        self, *, con, operation_id: str, binding_digest: str,
        local: Mapping[str, Any],
    ) -> None:
        """C1-B/C1-C: full four-field reconciliation at the idempotency boundary.

        Both views must exist and agree on ``operation_id`` / ``binding_digest`` /
        ``result`` / ``receipt``.  The E1CLocalState row is ``local``; the full
        ExecutionStore row is read with :meth:`load_full_record` on the SAME
        connection (never ``get_receipt`` / an independent connection).  Missing,
        NULL, unparseable or non-canonicalizable values fail closed; so does any
        value conflict.  A missing ExecutionStore row fails closed under H1':
        no INSERT, no ``restore_completed``, no Dispatch, no re-signing, no
        RESULT append and no cursor advance.  Nothing is ever overwritten.
        """
        store = self._store.load_full_record(con, operation_id)
        if store is None:
            raise E1CFailClosed(
                "RECONCILIATION_STORE_MISSING",
                "local record exists but ExecutionStore has no completion row",
            )
        for name in ("operation_id", "binding_digest", "result", "receipt"):
            if name not in local or local[name] is None:
                raise E1CFailClosed(
                    "RECONCILIATION_FIELD_INVALID", f"local record has no usable {name}"
                )
        for column in ("operation_id", "binding_digest", "result_json", "receipt_json"):
            if column not in store or store[column] is None:
                raise E1CFailClosed(
                    "RECONCILIATION_FIELD_INVALID", f"ExecutionStore row has no usable {column}"
                )
        try:
            store_result = json.loads(store["result_json"])
            store_receipt = json.loads(store["receipt_json"])
            local_result_bytes = canonical_json_bytes(local["result"])
            store_result_bytes = canonical_json_bytes(store_result)
            local_receipt_bytes = canonical_json_bytes(local["receipt"])
            store_receipt_bytes = canonical_json_bytes(store_receipt)
        except (TypeError, ValueError) as exc:
            raise E1CFailClosed(
                "RECONCILIATION_FIELD_INVALID",
                f"four-field value is unparseable or not canonicalizable: {exc}",
            ) from exc

        if store["operation_id"] != operation_id or local["operation_id"] != operation_id:
            raise E1CFailClosed("RECONCILIATION_CONFLICT", "operation_id mismatch")
        if store["binding_digest"] != binding_digest or local["binding_digest"] != binding_digest:
            raise E1CFailClosed("RECONCILIATION_CONFLICT", "binding_digest mismatch")
        if local_result_bytes != store_result_bytes:
            raise E1CFailClosed("RECONCILIATION_CONFLICT", "result mismatch")
        if local_receipt_bytes != store_receipt_bytes:
            raise E1CFailClosed("RECONCILIATION_CONFLICT", "receipt mismatch")

    def _reconcile_recovered_with_store(
        self, *, con, operation_id: str, binding_digest: str,
        result: Any, receipt: Mapping[str, Any],
    ) -> None:
        """C2-C2: full reconciliation of a Journal-recovered RESULT against the
        EXISTING ExecutionStore row, on the caller's SAME connection.

        This is the recovery-side twin of :meth:`_reconcile_existing_record`.
        Here the authoritative values are the ``result`` / ``receipt`` recovered
        from a validated Journal RESULT envelope; the local view is the complete
        ExecutionStore row read with :meth:`load_full_record` (never
        ``get_receipt`` / an independent connection).  H1' is preserved: a
        missing row fails closed -- NO INSERT, no ``restore_completed``
        side-effect, no re-sign, no Dispatch, no RESULT append, no cursor write.

        Four fields are checked (operation_id / binding_digest / result /
        receipt, the latter two via ``canonical_json_bytes``).  In addition the
        stored ``binding_json`` is rebuilt with ``ToolCallBinding.from_dict``
        and its operation_id/binding_digest self-consistency is verified, so a
        tampered binding payload cannot pass on a matching digest claim.
        Missing, NULL, unparseable or non-canonicalizable values fail closed.
        """
        store = self._store.load_full_record(con, operation_id)
        if store is None:
            raise E1CFailClosed(
                "RECOVERY_STORE_MISSING",
                "Journal RESULT has no matching ExecutionStore completion row; "
                "H1' forbids auto-inserting one",
            )
        for column in ("operation_id", "binding_digest", "binding_json",
                       "result_json", "receipt_json"):
            if column not in store or store[column] is None:
                raise E1CFailClosed(
                    "RECOVERY_FIELD_INVALID", f"ExecutionStore row has no usable {column}"
                )
        try:
            store_result = json.loads(store["result_json"])
            store_receipt = json.loads(store["receipt_json"])
            store_binding = json.loads(store["binding_json"])
            recovered_result_bytes = canonical_json_bytes(result)
            store_result_bytes = canonical_json_bytes(store_result)
            recovered_receipt_bytes = canonical_json_bytes(receipt)
            store_receipt_bytes = canonical_json_bytes(store_receipt)
        except (TypeError, ValueError) as exc:
            raise E1CFailClosed(
                "RECOVERY_FIELD_INVALID",
                f"recovery/store value is unparseable or not canonicalizable: {exc}",
            ) from exc

        if store["operation_id"] != operation_id:
            raise E1CFailClosed("RECOVERY_CONFLICT", "store operation_id mismatch")
        if store["binding_digest"] != binding_digest:
            raise E1CFailClosed("RECOVERY_CONFLICT", "store binding_digest mismatch")
        # binding_json self-consistency: rebuild from the STORED payload and
        # require its digest to equal the Store/Journal binding_digest.  This is
        # the strongest binding check available without a live pending binding
        # (replay has no pending object), and it never trusts a bare claim.
        try:
            from .tool_binding import ToolCallBinding
            rebuilt = ToolCallBinding.from_dict(store_binding)
        except (TypeError, ValueError) as exc:
            raise E1CFailClosed(
                "RECOVERY_FIELD_INVALID", f"stored binding_json is not a valid binding: {exc}"
            ) from exc
        if rebuilt.operation_id != operation_id or rebuilt.binding_digest != binding_digest:
            raise E1CFailClosed(
                "RECOVERY_CONFLICT", "store binding_json disagrees with operation_id/binding_digest"
            )
        if recovered_result_bytes != store_result_bytes:
            raise E1CFailClosed("RECOVERY_CONFLICT", "recovered result != store result")
        if recovered_receipt_bytes != store_receipt_bytes:
            raise E1CFailClosed("RECOVERY_CONFLICT", "recovered receipt != store receipt")

    def _append_result_hook(self, *, operation_id: str, binding_digest: str,
                            receipt: Mapping[str, Any],
                            allocation_receipt: Mapping[str, Any] | None = None,
                            cross_layer_digest: str | None = None,
                            metering_quote_digest: str | None = None) -> None:
        """before_store_commit: persist Journal RESULT before local commit."""
        result_value = receipt["payload"].get("result")
        evidence = (allocation_receipt, cross_layer_digest, metering_quote_digest)
        has_any = any(value is not None for value in evidence)
        has_all = all(value is not None for value in evidence)
        if has_any and not has_all:
            raise E1CFailClosed("ALLOCATION_EVIDENCE_INCOMPLETE", "partial Allocation evidence")
        version = receipt["payload"].get("receipt_version")
        if version == 3 and not has_all:
            raise E1CFailClosed("ALLOCATION_EVIDENCE_MISSING", "receipt v3 requires complete evidence")
        if version in (1, 2) and has_all:
            raise E1CFailClosed("ALLOCATION_EVIDENCE_NOT_ALLOWED", "v1/v2 cannot carry Allocation evidence")
        try:
            self._client.append_result(
                operation_id=operation_id, binding_digest=binding_digest,
                result_value=result_value, execution_receipt=dict(receipt),
                allocation_receipt=allocation_receipt,
                cross_layer_digest=cross_layer_digest,
                metering_quote_digest=metering_quote_digest,
            )
        except JournalClientError as exc:
            raise E1CFailClosed(f"RESULT_{exc.code}", exc.message) from exc

    def _replay_behind(self, *, con, local_seq: int, head: Mapping[str, Any]) -> None:
        """E1.9-C.1 C3: replay last_applied_seq+1..head with full validation.

        Verifies seq continuity, prev_digest linkage, the checkpoint at each seq
        bound to that entry's entry_digest, INTENT-before-RESULT, and the RESULT
        envelope/signature.  Recovers the ORIGINAL result+receipt of every RESULT
        into the local sync state.  NO dispatch occurs here.  Any divergence
        fails closed.  On success the sync cursor is advanced to head.
        """
        head_seq = int(head["seq"])
        if local_seq >= head_seq:
            return
        base_cp = self._client.get_checkpoint(seq=local_seq)
        if base_cp is None:
            raise E1CStateDiverged("no authoritative checkpoint at local cursor during replay")
        prev_digest = str(base_cp["journal_head_digest"])
        entries = self._client.get_entries_from(seq=local_seq + 1)

        # R-A2.4 / D2 §5.6: READ-ONLY identity preflight over the WHOLE replay
        # window BEFORE any local state write or cursor advance.  Under the M2
        # independent-Journal model a foreign-executor entry fails the ENTIRE
        # replay closed.  We never filter entries or skip a foreign one: the
        # existing global seq/prev_digest/checkpoint verification below must
        # still see an unbroken chain.
        try:
            self._identity_binding.resolve()
        except ExecutorIdentityBindingError as exc:
            raise E1CFailClosed("LOCAL_IDENTITY_REPLAY", str(exc)) from exc
        for entry in entries:
            phase = entry.get("phase")
            if phase not in ("INTENT", "RESULT"):
                # R1.4: reject unknown phases in the READ-ONLY preflight, before
                # ANY local state write or cursor advance.  Never skip and let
                # the apply loop reject later: the preflight must cover the WHOLE
                # window so no entry can be folded into a filtered subset.
                raise E1CFailClosed(
                    "UNKNOWN_PHASE_REPLAY_PREFLIGHT",
                    f"unknown phase {phase!r} in replay window at seq {entry.get('seq')!r}",
                )
            self._require_local_identity(
                signed_executor_id=entry.get("executor_id"), context="REPLAY_PREFLIGHT"
            )
            if phase == "RESULT":
                op = entry.get("operation_id")
                try:
                    intent = self._client.get_entry(operation_id=op, phase="INTENT")
                except JournalClientError as exc:
                    raise E1CFailClosed("INTENT_LOOKUP_REPLAY_PREFLIGHT", exc.message) from exc
                if intent is None:
                    raise E1CFailClosed(
                        "INTENT_MISSING_REPLAY_PREFLIGHT", f"no signed INTENT for replayed RESULT {op!r}"
                    )
                self._require_local_identity(
                    signed_executor_id=intent.get("executor_id"), context="REPLAY_PREFLIGHT_INTENT"
                )

        expected_seq = local_seq + 1
        seen_intents: set[str] = set()
        for entry in entries:
            if int(entry["seq"]) != expected_seq:
                raise E1CStateDiverged(f"replay seq discontinuity at {expected_seq}")
            if str(entry.get("prev_digest")) != prev_digest:
                raise E1CStateDiverged(f"replay prev_digest linkage broken at seq {expected_seq}")
            cp = self._client.get_checkpoint(seq=expected_seq)
            if cp is None or str(cp.get("journal_head_digest")) != str(entry.get("entry_digest")):
                raise E1CStateDiverged(f"replay checkpoint/entry digest mismatch at seq {expected_seq}")
            phase = entry.get("phase")
            op = entry.get("operation_id")
            if phase == "INTENT":
                seen_intents.add(op)
            elif phase == "RESULT":
                # Validate INTENT/RESULT correspondence against the AUTHORITATIVE
                # Journal, not just entries seen in this replay window: the local
                # cursor may sit exactly on the op's INTENT (seq < local_seq+1).
                intent_entry = self._client.get_entry(operation_id=op, phase="INTENT")
                if intent_entry is None or int(intent_entry["seq"]) >= expected_seq:
                    raise E1CReceiptInvalid(f"replay RESULT before INTENT at seq {expected_seq}")
                seen_intents.add(op)
                env = entry.get("envelope")
                bd = env.get("binding_digest") if isinstance(env, Mapping) else None
                if not isinstance(bd, str) or not bd:
                    raise E1CReceiptInvalid(f"replay RESULT has no binding_digest at seq {expected_seq}")
                recovered = recover_result_from_entry(
                    entry=entry, operation_id=op, binding_digest=bd,
                    executor_public_key=self._pubkey,
                    allocation_trust_snapshots=self._allocation_trust_snapshots,
                )
                # C2-C2: EVERY replayed RESULT must be reconciled against its
                # existing ExecutionStore row BEFORE any local state write or
                # cursor advance.  Any missing/incomplete/conflicting row fails
                # the WHOLE transaction closed (the caller's write_transaction
                # rolls back state writes of earlier prefix entries too).  One
                # correct prefix entry never excuse a later inconsistency.
                self._reconcile_recovered_with_store(
                    con=con, operation_id=op, binding_digest=bd,
                    result=recovered["result"], receipt=recovered["receipt"],
                )
                self._state.put_status(
                    con, operation_id=op, binding_digest=bd,
                    result=recovered["result"], receipt=recovered["receipt"],
                    last_applied_seq=expected_seq,
                    last_checkpoint_digest=str(cp["checkpoint_digest"]),
                )
            else:
                raise E1CStateDiverged(f"unknown phase at seq {expected_seq}")
            prev_digest = str(entry["entry_digest"])
            expected_seq += 1
        if expected_seq - 1 != head_seq:
            raise E1CStateDiverged("replay did not reach authoritative head")
        self._state.set_sync(
            con, last_applied_seq=head_seq,
            last_checkpoint_digest=str(head["checkpoint_digest"]),
        )

    def execute_with_journal(
        self, *, pending_execution: Any, operation_id: str, binding_digest: str,
        dispatch_args: Mapping[str, Any], enforce_integrity: bool = True,
    ) -> dict[str, Any]:
        """Run the full INTENT→dispatch→RESULT→local chain, or recover.

        ``dispatch_args`` are forwarded verbatim to ``executor.execute_e1``.
        The returned receipt is always the ORIGINAL signed object (never rebuilt).
        """
        # (C4) Request identity is re-derived from the pending binding payload
        # and cross-checked BEFORE any INTENT append or dispatch.
        derived_op, derived_bd, binding = derive_request_identity(pending_execution)
        if operation_id != derived_op:
            raise E1CFailClosed("REQUEST_OPERATION_MISMATCH", "caller operation_id differs from pending binding")
        if getattr(pending_execution, "operation_id", derived_op) != derived_op:
            raise E1CFailClosed("PENDING_OPERATION_MISMATCH", "pending.operation_id differs from binding")
        if binding_digest != derived_bd:
            raise E1CFailClosed("REQUEST_BINDING_MISMATCH", "caller binding_digest differs from pending binding")

        # (A1) One write transaction on the REAL ExecutionStore DB spans the
        # entire decision + dispatch + RESULT + local commit (E1.9 plan §2.4).
        with self._store.write_transaction() as con:
            # (0) Journal integrity gate — fail closed on any inconsistency.
            if enforce_integrity:
                try:
                    self._client.verify_integrity()
                except JournalClientError as exc:
                    raise E1CIntegrityFailure(f"{exc.code}: {exc.message}") from exc

            # (1) G2 three-state judgement against the authoritative Journal.
            sync = self._state.get_sync(con)
            g2 = judge_g2_state(self._client, sync["last_applied_seq"], sync["last_checkpoint_digest"])
            if g2 == "LOCAL_STATE_DIVERGED":
                raise E1CStateDiverged("local checkpoint digest differs from authoritative same-seq checkpoint")
            if g2 == "ROLLBACK_SUSPECTED":
                raise E1CRollbackSuspected("insufficient evidence; refusing to dispatch")
            if g2 == "LOCAL_STATE_BEHIND":
                # C3: replay the missing prefix FIRST; no dispatch until caught up.
                self._replay_behind(
                    con=con, local_seq=sync["last_applied_seq"], head=self._client.get_head()
                )

            # (2) Local idempotency (inside the A1 transaction).
            local = self._state.get_status(con, operation_id)
            if local is not None:
                # R-A2.4 path A: verify the local OS identity against the
                # authoritative SIGNED INTENT BEFORE returning a cached receipt.
                self._intent_executor_id(operation_id=operation_id, context="PATH_A")
                if local["binding_digest"] != binding_digest:
                    raise E1CFailClosed(
                        "BINDING_CONFLICT", "operation_id bound to a different binding_digest"
                    )
                # C2-C1 / P-10: full four-field reconciliation BEFORE returning
                # the original receipt.  A missing/conflicting/incomplete Store
                # row fails closed here; no INSERT / restore_completed / dispatch.
                self._reconcile_existing_record(
                    con=con, operation_id=operation_id,
                    binding_digest=binding_digest, local=local,
                )
                return dict(local["receipt"])

            # (3) RESULT-already-in-Journal -> recover (window 3).  C2-C2: the
            #     ORIGINAL result + receipt may only restore E1CLocalState when
            #     an EXISTING ExecutionStore row fully matches.  A missing row
            #     fails closed under H1' -- never INSERT via restore_completed,
            #     never re-sign, never re-dispatch, never append a RESULT.
            result_entry = self._client.get_entry(operation_id=operation_id, phase="RESULT")
            if result_entry is not None:
                # R-A2.4 path B: verify local OS identity against the SIGNED
                # INTENT before restoring state or writing the local Store.
                self._intent_executor_id(operation_id=operation_id, context="PATH_B")
                recovered = recover_result_from_entry(
                    entry=result_entry, operation_id=operation_id,
                    binding_digest=binding_digest, executor_public_key=self._pubkey,
                    allocation_trust_snapshots=self._allocation_trust_snapshots,
                )
                self._reconcile_recovered_with_store(
                    con=con, operation_id=operation_id, binding_digest=binding_digest,
                    result=recovered["result"], receipt=recovered["receipt"],
                )
                head = self._client.get_head()
                self._state.put_status(
                    con, operation_id=operation_id, binding_digest=binding_digest,
                    result=recovered["result"], receipt=recovered["receipt"],
                    last_applied_seq=int(head["seq"]),
                    last_checkpoint_digest=str(head["checkpoint_digest"]),
                )
                self._state.set_sync(
                    con, last_applied_seq=int(head["seq"]),
                    last_checkpoint_digest=str(head["checkpoint_digest"]),
                )
                return dict(recovered["receipt"])

            # (3.5) B1-4.5-R1: recompute and compare the exact Allocation
            # evidence that Journal will persist BEFORE INTENT and dispatch.
            journal_evidence = _precompute_journal_evidence(
                executor=self._executor, pending=pending_execution,
                binding=binding, dispatch_args=dispatch_args,
            )

            # B1-4.5-R1-R2-R1: Allocation mode must give the Executor an
            # execution input detached from the caller-owned PendingExecution.
            # Both the Executor and RESULT hook consume evidence derived from
            # the SAME validated _JournalEvidence snapshot.
            execution_input = pending_execution
            prechecked_allocation_receipt: dict[str, Any] | None = None
            if journal_evidence is not None:
                prechecked_allocation_receipt = journal_evidence.allocation_receipt_for_envelope()
                execution_input = _detached_pending_execution(
                    pending=pending_execution, allocation_receipt=prechecked_allocation_receipt
                )

            # (4) Append INTENT BEFORE dispatch.
            try:
                intent_res = self._client.append_intent(
                    operation_id=operation_id, binding_digest=binding_digest
                )
            except JournalClientError as exc:
                raise E1CFailClosed(f"INTENT_{exc.code}", exc.message) from exc
            intent_seq = int(intent_res["entry"]["seq"])
            # R-A2.4: the newly appended INTENT is signed by the Service; verify
            # its executor_id against the local OS identity before any dispatch.
            self._require_local_identity(
                signed_executor_id=intent_res["entry"].get("executor_id"), context="EXECUTE"
            )

            # (5) Execute via the frozen four-gate chain.  Gate logic is UNCHANGED.
            #     The store_con reuses the A1 connection; before_store_commit
            #     appends Journal RESULT AFTER receipt signing, BEFORE local
            #     insert/commit -- the authoritative ordering fix (C1).
            # The hook receives ONLY the immutable snapshot validated above,
            # never a later read from the (caller-owned) PendingExecution.
            pending_allocation = prechecked_allocation_receipt
            pending_cross_layer = (
                journal_evidence.cross_layer_digest if journal_evidence is not None else None
            )
            pending_metering = (
                journal_evidence.metering_quote_digest if journal_evidence is not None else None
            )
            receipt = self._executor.execute_e1(
                pending_execution=execution_input,
                store_con=con,
                before_store_commit=lambda r: self._append_result_hook(
                    operation_id=operation_id, binding_digest=binding_digest, receipt=r,
                    allocation_receipt=pending_allocation,
                    cross_layer_digest=pending_cross_layer,
                    metering_quote_digest=pending_metering,
                ),
                **dict(dispatch_args),
            )
            if not isinstance(receipt, Mapping) or "payload" not in receipt:
                raise E1CFailClosed("BAD_RECEIPT", "execute_e1 returned no original Receipt")
            receipt_dict = dict(receipt)
            result_value = receipt_dict["payload"].get("result")

            # (6) Advance the local sync cursor AFTER authoritative RESULT.
            head = self._client.get_head()
            head_seq = int(head["seq"])
            head_digest = str(head["checkpoint_digest"])
            if head_seq <= intent_seq:
                raise E1CIntegrityFailure("head did not advance past INTENT after RESULT")
            self._state.put_status(
                con, operation_id=operation_id, binding_digest=binding_digest,
                result=result_value, receipt=receipt_dict,
                last_applied_seq=head_seq, last_checkpoint_digest=head_digest,
            )
            self._state.set_sync(con, last_applied_seq=head_seq, last_checkpoint_digest=head_digest)
            return receipt_dict

    @staticmethod
    def _now() -> int:
        import time
        return int(time.time())
