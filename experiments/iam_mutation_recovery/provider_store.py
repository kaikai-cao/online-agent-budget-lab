from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator, Mapping

from online_budget.canonical import digest

from .model import MutationRequest
from .provider_events import ProviderEvent


class ApprovalStateError(RuntimeError):
    pass


class ApprovalConsumptionConflict(ApprovalStateError):
    pass


class ApprovalNotActiveError(ApprovalStateError):
    pass


def _json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


class ProviderStore:
    """SQLite-backed Provider state, request ledger, outbox, inbox, and approvals."""

    def __init__(self, database_path: str | Path) -> None:
        self.path = str(database_path)
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        with self.connection() as con:
            con.executescript(
                """
                CREATE TABLE IF NOT EXISTS groups (
                    provider_id TEXT NOT NULL,
                    tenant_id TEXT NOT NULL,
                    group_id TEXT NOT NULL,
                    version INTEGER NOT NULL,
                    etag TEXT NOT NULL,
                    PRIMARY KEY (provider_id, tenant_id, group_id)
                );
                CREATE TABLE IF NOT EXISTS group_members (
                    provider_id TEXT NOT NULL,
                    tenant_id TEXT NOT NULL,
                    group_id TEXT NOT NULL,
                    member_id TEXT NOT NULL,
                    PRIMARY KEY (provider_id, tenant_id, group_id, member_id)
                );
                CREATE TABLE IF NOT EXISTS request_records (
                    provider_id TEXT NOT NULL,
                    tenant_id TEXT NOT NULL,
                    client_id TEXT NOT NULL,
                    endpoint_scope TEXT NOT NULL,
                    request_ref TEXT NOT NULL,
                    request_digest TEXT NOT NULL,
                    txn TEXT NOT NULL,
                    jti TEXT NOT NULL,
                    outcome TEXT NOT NULL,
                    reason_code TEXT NOT NULL,
                    result_json TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    event_payload_json TEXT NOT NULL,
                    event_signature_b64 TEXT NOT NULL,
                    version_before TEXT NOT NULL,
                    version_after TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    PRIMARY KEY (provider_id, tenant_id, client_id, endpoint_scope, request_ref)
                );
                CREATE TABLE IF NOT EXISTS event_outbox (
                    jti TEXT PRIMARY KEY,
                    txn TEXT NOT NULL,
                    request_ref TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    signature_b64 TEXT NOT NULL,
                    published INTEGER NOT NULL DEFAULT 0,
                    attempts INTEGER NOT NULL DEFAULT 0,
                    created_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS decision_evidence (
                    jti TEXT PRIMARY KEY,
                    request_ref TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    signature_b64 TEXT NOT NULL,
                    created_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS event_inbox (
                    receiver_id TEXT NOT NULL,
                    jti TEXT NOT NULL,
                    processed_at INTEGER NOT NULL,
                    PRIMARY KEY (receiver_id, jti)
                );
                CREATE TABLE IF NOT EXISTS approvals (
                    issuer TEXT NOT NULL,
                    approval_nonce TEXT NOT NULL,
                    approval_digest TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    signature_b64 TEXT NOT NULL,
                    status TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    PRIMARY KEY (issuer, approval_nonce)
                );
                CREATE TABLE IF NOT EXISTS approval_consumption (
                    issuer TEXT NOT NULL,
                    approval_nonce TEXT NOT NULL,
                    operation_id TEXT NOT NULL,
                    request_ref TEXT NOT NULL,
                    request_digest TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    PRIMARY KEY (issuer, approval_nonce)
                );
                """
            )

    def _connect(self) -> sqlite3.Connection:
        con = sqlite3.connect(self.path, timeout=30, isolation_level=None)
        con.row_factory = sqlite3.Row
        con.execute("PRAGMA busy_timeout = 30000")
        con.execute("PRAGMA journal_mode = WAL")
        con.execute("PRAGMA foreign_keys = ON")
        return con

    @contextmanager
    def connection(self) -> Iterator[sqlite3.Connection]:
        con = self._connect()
        try:
            yield con
        finally:
            con.close()

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        con = self._connect()
        con.execute("BEGIN IMMEDIATE")
        try:
            yield con
        except BaseException:
            con.rollback()
            raise
        else:
            con.commit()
        finally:
            con.close()

    # -- bootstrap / state ----------------------------------------------------
    def bootstrap_group(self, *, provider_id: str, tenant_id: str, group_id: str,
                        members: list[str] | tuple[str, ...] = (), version: int = 1) -> str:
        etag = f'"v{version}"'
        with self.transaction() as con:
            con.execute(
                "INSERT OR REPLACE INTO groups(provider_id, tenant_id, group_id, version, etag) VALUES (?,?,?,?,?)",
                (provider_id, tenant_id, group_id, version, etag),
            )
            for member_id in members:
                con.execute(
                    "INSERT OR IGNORE INTO group_members(provider_id, tenant_id, group_id, member_id) VALUES (?,?,?,?)",
                    (provider_id, tenant_id, group_id, member_id),
                )
        return etag

    def read_group(self, con: sqlite3.Connection, *, provider_id: str,
                   tenant_id: str, group_id: str) -> dict[str, Any]:
        row = con.execute(
            "SELECT version, etag FROM groups WHERE provider_id=? AND tenant_id=? AND group_id=?",
            (provider_id, tenant_id, group_id),
        ).fetchone()
        if row is None:
            raise KeyError(f"unknown group: {provider_id}/{tenant_id}/{group_id}")
        members = [
            r["member_id"] for r in con.execute(
                "SELECT member_id FROM group_members WHERE provider_id=? AND tenant_id=? AND group_id=? ORDER BY member_id",
                (provider_id, tenant_id, group_id),
            ).fetchall()
        ]
        return {"version": int(row["version"]), "etag": str(row["etag"]), "members": members}

    # -- approvals ------------------------------------------------------------
    def register_approval(self, approval: Mapping[str, Any]) -> None:
        payload = approval["payload"]
        signature = approval["signature_b64"]
        approval_digest = digest({"payload": dict(payload), "signature_b64": signature})
        with self.transaction() as con:
            con.execute(
                """INSERT OR IGNORE INTO approvals
                   (issuer, approval_nonce, approval_digest, payload_json, signature_b64, status, created_at)
                   VALUES (?,?,?,?,?,?,?)""",
                (
                    payload["issuer"], payload["approval_nonce"], approval_digest,
                    _json(payload), signature, "ACTIVE", payload["issued_at"],
                ),
            )

    def get_approval(self, issuer: str, approval_nonce: str) -> dict[str, Any] | None:
        with self.connection() as con:
            row = con.execute(
                "SELECT * FROM approvals WHERE issuer=? AND approval_nonce=?",
                (issuer, approval_nonce),
            ).fetchone()
        if row is None:
            return None
        return {
            "approval_digest": row["approval_digest"],
            "payload": json.loads(row["payload_json"]),
            "signature_b64": row["signature_b64"],
            "status": row["status"],
        }

    def revoke_approval(self, issuer: str, approval_nonce: str) -> None:
        with self.transaction() as con:
            cur = con.execute(
                "UPDATE approvals SET status='REVOKED' WHERE issuer=? AND approval_nonce=?",
                (issuer, approval_nonce),
            )
            if cur.rowcount != 1:
                raise ApprovalStateError("approval not found for revocation")

    def consume_approval(self, *, issuer: str, approval_nonce: str, approval_digest: str,
                         operation_id: str, request_ref: str, request_digest: str,
                         created_at: int) -> bool:
        """Linearize approval status validation and nonce consumption in one write transaction.

        Linearization rule:
        - An existing consumption for the same operation/request is a recovery path and is
          allowed even if the approval was revoked afterwards.
        - Otherwise the approval must still be ACTIVE with the exact registered digest.
        - A different request for the same nonce is always rejected.
        """
        with self.transaction() as con:
            row = con.execute(
                "SELECT operation_id, request_ref, request_digest FROM approval_consumption WHERE issuer=? AND approval_nonce=?",
                (issuer, approval_nonce),
            ).fetchone()
            expected = (operation_id, request_ref, request_digest)
            if row is not None:
                existing = (row["operation_id"], row["request_ref"], row["request_digest"])
                if existing != expected:
                    raise ApprovalConsumptionConflict(
                        f"approval nonce already consumed by a different request: {existing!r}"
                    )
                return False

            approval = con.execute(
                "SELECT status, approval_digest FROM approvals WHERE issuer=? AND approval_nonce=?",
                (issuer, approval_nonce),
            ).fetchone()
            if approval is None:
                raise ApprovalStateError("approval not registered for consumption")
            if approval["approval_digest"] != approval_digest:
                raise ApprovalStateError("approval registry digest mismatch during consumption")
            if approval["status"] != "ACTIVE":
                raise ApprovalNotActiveError(
                    f"approval registry status is {approval['status']} during consumption"
                )
            try:
                con.execute(
                    """INSERT INTO approval_consumption
                       (issuer, approval_nonce, operation_id, request_ref, request_digest, created_at)
                       VALUES (?,?,?,?,?,?)""",
                    (issuer, approval_nonce, operation_id, request_ref, request_digest, created_at),
                )
            except sqlite3.IntegrityError as exc:
                raise ApprovalConsumptionConflict("approval nonce concurrent consumption conflict") from exc
            return True

    # -- request ledger -------------------------------------------------------
    def get_request_record(self, con: sqlite3.Connection, request: MutationRequest) -> dict[str, Any] | None:
        p, t, c, s = request.scope_key()
        row = con.execute(
            """SELECT * FROM request_records
               WHERE provider_id=? AND tenant_id=? AND client_id=? AND endpoint_scope=? AND request_ref=?""",
            (p, t, c, s, request.request_ref),
        ).fetchone()
        if row is None:
            return None
        return {
            "request_ref": row["request_ref"],
            "request_digest": row["request_digest"],
            "txn": row["txn"],
            "jti": row["jti"],
            "outcome": row["outcome"],
            "reason_code": row["reason_code"],
            "result": json.loads(row["result_json"]),
            "event_type": row["event_type"],
            "event": ProviderEvent.from_dict(
                {"payload": json.loads(row["event_payload_json"]), "signature_b64": row["event_signature_b64"]}
            ),
            "version_before": row["version_before"],
            "version_after": row["version_after"],
            "created_at": row["created_at"],
        }

    def get_event_by_jti(self, con: sqlite3.Connection, jti: str) -> ProviderEvent | None:
        row = con.execute(
            "SELECT payload_json, signature_b64 FROM event_outbox WHERE jti=?", (jti,)
        ).fetchone()
        if row is None:
            return None
        return ProviderEvent.from_dict(
            {"payload": json.loads(row["payload_json"]), "signature_b64": row["signature_b64"]}
        )

    def insert_request_record(self, con: sqlite3.Connection, request: MutationRequest,
                              *, txn: str, event: ProviderEvent, result: Mapping[str, Any],
                              version_before: str, version_after: str, created_at: int) -> None:
        p, t, c, s = request.scope_key()
        con.execute(
            """INSERT INTO request_records
               (provider_id, tenant_id, client_id, endpoint_scope, request_ref, request_digest,
                txn, jti, outcome, reason_code, result_json, event_type,
                event_payload_json, event_signature_b64, version_before, version_after, created_at)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                p, t, c, s, request.request_ref, request.request_digest, txn, event.jti,
                event.outcome, event.payload["reason_code"], _json(result), event.event_type,
                _json(event.payload), event.signature_b64, version_before, version_after, created_at,
            ),
        )

    # -- outbox / inbox -------------------------------------------------------
    def insert_event(self, con: sqlite3.Connection, *, event: ProviderEvent, txn: str,
                     request_ref: str, created_at: int) -> None:
        con.execute(
            """INSERT INTO event_outbox
               (jti, txn, request_ref, event_type, payload_json, signature_b64, published, attempts, created_at)
               VALUES (?,?,?,?,?,?,0,0,?)""",
            (event.jti, txn, request_ref, event.event_type, _json(event.payload), event.signature_b64, created_at),
        )
        con.execute(
            "INSERT OR IGNORE INTO decision_evidence(jti, request_ref, payload_json, signature_b64, created_at) VALUES (?,?,?,?,?)",
            (event.jti, request_ref, _json(event.payload), event.signature_b64, created_at),
        )

    def pending_events(self) -> list[ProviderEvent]:
        with self.connection() as con:
            rows = con.execute(
                "SELECT payload_json, signature_b64 FROM event_outbox WHERE published=0 ORDER BY jti"
            ).fetchall()
        return [
            ProviderEvent.from_dict({"payload": json.loads(r["payload_json"]), "signature_b64": r["signature_b64"]})
            for r in rows
        ]

    def mark_published(self, jti: str) -> None:
        with self.transaction() as con:
            con.execute(
                "UPDATE event_outbox SET published=1, attempts=attempts+1 WHERE jti=?", (jti,)
            )

    def record_inbox(self, receiver_id: str, jti: str, *, now: int) -> bool:
        """Return True only on the first delivery for this receiver and jti."""
        with self.transaction() as con:
            cur = con.execute(
                "INSERT OR IGNORE INTO event_inbox(receiver_id, jti, processed_at) VALUES (?,?,?)",
                (receiver_id, jti, now),
            )
            return cur.rowcount == 1

    def inbox_count(self, receiver_id: str) -> int:
        with self.connection() as con:
            row = con.execute(
                "SELECT COUNT(*) AS n FROM event_inbox WHERE receiver_id=?", (receiver_id,)
            ).fetchone()
        return int(row["n"])
