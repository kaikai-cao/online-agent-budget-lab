from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from .validation import utc_now

_IDEMPOTENCY_SCOPE_KEY = "idempotency_scope"
_IDEMPOTENCY_SCOPE_VALUE = "actor+operation+idempotency_key/v2"
_LEGACY_IDEMPOTENCY_TABLE = "idempotency_records_legacy"

_SCHEMA_STATEMENTS = (
    """CREATE TABLE IF NOT EXISTS web_gateway_schema (
    schema_key TEXT PRIMARY KEY,
    schema_value TEXT NOT NULL,
    updated_at TEXT NOT NULL
)""",
    """CREATE TABLE IF NOT EXISTS agents (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    owner_id TEXT NOT NULL,
    public_key_ref TEXT NOT NULL,
    agent_commitment TEXT,
    status TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
)""",
    """CREATE TABLE IF NOT EXISTS delegations (
    id TEXT PRIMARY KEY,
    parent_agent_id TEXT NOT NULL REFERENCES agents(id),
    child_agent_id TEXT NOT NULL REFERENCES agents(id),
    credential_id TEXT NOT NULL,
    parent_credential_commitment TEXT NOT NULL,
    path_depth INTEGER NOT NULL,
    remaining_depth INTEGER NOT NULL,
    max_depth INTEGER NOT NULL,
    expiry TEXT NOT NULL,
    policy_version INTEGER NOT NULL,
    cost_cap INTEGER NOT NULL,
    scope_json TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at TEXT NOT NULL
)""",
    """CREATE TABLE IF NOT EXISTS tasks (
    id TEXT PRIMARY KEY,
    parent_task_id TEXT REFERENCES tasks(id),
    subtask_index INTEGER,
    root_task_commitment TEXT NOT NULL,
    subtask_commitment TEXT,
    assignment_commitment TEXT,
    task_commitment TEXT NOT NULL,
    assigned_agent_id TEXT REFERENCES agents(id),
    op TEXT NOT NULL,
    target TEXT NOT NULL,
    resource TEXT NOT NULL,
    role TEXT,
    requested_cost INTEGER NOT NULL,
    arguments_digest TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at TEXT NOT NULL
)""",
    """CREATE TABLE IF NOT EXISTS audit_events (
    id TEXT PRIMARY KEY,
    actor TEXT NOT NULL,
    request_id TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    operation TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    result TEXT NOT NULL,
    details_json TEXT NOT NULL
)""",
    """CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_events(timestamp)""",
    """CREATE INDEX IF NOT EXISTS idx_delegations_created ON delegations(created_at)""",
    """CREATE INDEX IF NOT EXISTS idx_tasks_created ON tasks(created_at)""",
)

_IDEMPOTENCY_TABLE_STATEMENT = """CREATE TABLE IF NOT EXISTS idempotency_records (
    actor TEXT NOT NULL CHECK (length(actor) > 0),
    operation TEXT NOT NULL CHECK (length(operation) > 0),
    idempotency_key TEXT NOT NULL CHECK (length(idempotency_key) > 0),
    entity_id TEXT NOT NULL,
    request_fingerprint TEXT NOT NULL,
    response_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (actor, operation, idempotency_key)
)"""

_IDEMPOTENCY_INDEX_STATEMENT = """CREATE INDEX IF NOT EXISTS idx_idempotency_actor_created
    ON idempotency_records(actor, created_at)"""

# Per-effect status set (protocol §9.5.4).
EFFECT_STATUSES = frozenset({
    "NOT_ATTEMPTED", "INTENT_RECORDED", "CONFIRMED_APPLIED",
    "CONFIRMED_NOT_APPLIED", "UNKNOWN",
})

# PAPER-PC-1A-T3-R1: frozen R4.2.2 §9.5.3 transition graph. Both the Python
# Store API and a database trigger enforce exactly this edge set.
AUTHORIZATION_TRANSITIONS = {
    "RECEIVED": frozenset({
        "GATE_PASSED", "FAILED_RETRYABLE", "FAILED_TERMINAL", "UNKNOWN",
    }),
    "GATE_PASSED": frozenset({
        "BUDGET_SUBMITTING", "FAILED_RETRYABLE", "FAILED_TERMINAL", "UNKNOWN",
    }),
    "BUDGET_SUBMITTING": frozenset({"BUDGET_CONSUMED", "FAILED_TERMINAL", "UNKNOWN"}),
    "BUDGET_CONSUMED": frozenset({"DISPATCH_SUBMITTING", "UNKNOWN"}),
    "DISPATCH_SUBMITTING": frozenset({"DISPATCHED", "FAILED_TERMINAL", "UNKNOWN"}),
    "DISPATCHED": frozenset({"COMPLETED", "UNKNOWN"}),
    "FAILED_RETRYABLE": frozenset({"RECEIVED"}),
    "COMPLETED": frozenset(),
    "FAILED_TERMINAL": frozenset(),
    "UNKNOWN": frozenset(),
}


def _sql_string_list(values: frozenset[str] | tuple[str, ...]) -> str:
    return ", ".join(f"'{value}'" for value in sorted(values))


_AUTHORIZATION_TRANSITION_SQL = " OR ".join(
    f"(OLD.state = '{old}' AND NEW.state IN ({_sql_string_list(targets)}))"
    if targets else f"(OLD.state = '{old}' AND 0)"
    for old, targets in AUTHORIZATION_TRANSITIONS.items()
)

_AUTHORIZATION_STATE_UPDATE_TRIGGER = f"""CREATE TRIGGER authorization_attempt_state_update_valid
    BEFORE UPDATE ON authorization_attempts
    WHEN NEW.state NOT IN ({_sql_string_list(AUTHORIZATION_TRANSITIONS.keys())})
      OR NEW.budget_effect_status NOT IN ({_sql_string_list(EFFECT_STATUSES)})
      OR NEW.dispatch_effect_status NOT IN ({_sql_string_list(EFFECT_STATUSES)})
      OR NOT ({_AUTHORIZATION_TRANSITION_SQL})
      OR (OLD.state = 'FAILED_RETRYABLE'
          AND NEW.state = 'RECEIVED'
          AND NEW.attempt_no != OLD.attempt_no + 1)
      OR (NOT (OLD.state = 'FAILED_RETRYABLE' AND NEW.state = 'RECEIVED')
          AND NEW.attempt_no != OLD.attempt_no) BEGIN
        SELECT RAISE(ABORT, 'invalid authorization attempt transition');
    END"""

_AUTHORIZATION_DISPATCH_INTENT_TRIGGER = """CREATE TRIGGER authorization_dispatch_intent_monotonic
    BEFORE UPDATE ON authorization_attempts
    WHEN EXISTS (
        SELECT 1 FROM authorization_effect_evidence e
        WHERE e.authorization_id = OLD.authorization_id
          AND e.effect_type = 'DISPATCH'
          AND e.effect_status = 'INTENT_RECORDED'
    )
    AND ((NEW.dispatch_effect_status = 'NOT_ATTEMPTED'
          AND OLD.dispatch_effect_status != 'NOT_ATTEMPTED')
         OR (OLD.state = 'FAILED_RETRYABLE' AND NEW.state = 'RECEIVED')) BEGIN
        SELECT RAISE(ABORT, 'dispatch intent history is monotonic');
    END"""

# PAPER-PC-1A-T3: Web authorization state machine schema. These statements are
# additive only; migration never drops or rebuilds an existing table.
_AUTHORIZATION_SCHEMA_STATEMENTS = (
    """CREATE TABLE IF NOT EXISTS parent_delegation_credentials (
    delegation_id TEXT PRIMARY KEY,
    delegation_serial TEXT UNIQUE NOT NULL,
    credential_wire BLOB NOT NULL,
    parent_delegation_digest TEXT NOT NULL,
    child_terminal_credential_commitment TEXT NOT NULL,
    received_at TEXT NOT NULL
)""",
    """CREATE TABLE IF NOT EXISTS authorization_attempts (
    task_id TEXT PRIMARY KEY REFERENCES tasks(id),
    authorization_id TEXT UNIQUE NOT NULL,
    operation_id TEXT UNIQUE NOT NULL,
    payload_digest TEXT NOT NULL,
    attempt_no INTEGER NOT NULL,
    state TEXT NOT NULL,
    state_version INTEGER NOT NULL,
    budget_effect_status TEXT NOT NULL,
    dispatch_effect_status TEXT NOT NULL,
    response_json TEXT,
    last_error_code TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
)""",
    """CREATE TABLE IF NOT EXISTS authorization_effect_evidence (
    evidence_id TEXT PRIMARY KEY,
    authorization_id TEXT NOT NULL REFERENCES authorization_attempts(authorization_id),
    effect_type TEXT NOT NULL,
    effect_status TEXT NOT NULL,
    evidence_kind TEXT NOT NULL,
    lookup_operation_id TEXT,
    evidence_payload TEXT NOT NULL,
    evidence_digest TEXT NOT NULL,
    observed_at TEXT NOT NULL,
    verification_status TEXT NOT NULL
)""",
    """CREATE INDEX IF NOT EXISTS idx_effect_evidence_authorization
    ON authorization_effect_evidence(authorization_id, effect_type)""",
    # Append-only enforcement: existing evidence rows can never be updated or
    # deleted. Strong evidence cannot be overwritten by a later weak observation.
    """CREATE TRIGGER IF NOT EXISTS authorization_evidence_no_update
    BEFORE UPDATE ON authorization_effect_evidence BEGIN
        SELECT RAISE(ABORT, 'authorization_effect_evidence is append-only');
    END""",
    """CREATE TRIGGER IF NOT EXISTS authorization_evidence_no_delete
    BEFORE DELETE ON authorization_effect_evidence BEGIN
        SELECT RAISE(ABORT, 'authorization_effect_evidence is append-only');
    END""",
    # A credential is immutable evidence: identical re-submission is a no-op in
    # insert_delegation_credential; any byte-level change is rejected here too.
    """CREATE TRIGGER IF NOT EXISTS parent_delegation_credential_no_update
    BEFORE UPDATE ON parent_delegation_credentials BEGIN
        SELECT RAISE(ABORT, 'parent_delegation_credentials is immutable');
    END""",
    """CREATE TRIGGER IF NOT EXISTS parent_delegation_credential_no_delete
    BEFORE DELETE ON parent_delegation_credentials BEGIN
        SELECT RAISE(ABORT, 'parent_delegation_credentials is immutable');
    END""",
    # Attempt identity and payload digest are fixed at creation. Only mutable
    # state/evidence columns and attempt_no may advance.
    """CREATE TRIGGER IF NOT EXISTS authorization_attempt_identity_immutable
    BEFORE UPDATE ON authorization_attempts
    WHEN NEW.task_id != OLD.task_id
      OR NEW.authorization_id != OLD.authorization_id
      OR NEW.operation_id != OLD.operation_id
      OR NEW.payload_digest != OLD.payload_digest
      OR NEW.attempt_no < OLD.attempt_no BEGIN
        SELECT RAISE(ABORT, 'authorization attempt identity is immutable');
    END""",
    """CREATE TRIGGER IF NOT EXISTS authorization_attempt_state_insert_valid
    BEFORE INSERT ON authorization_attempts
    WHEN NEW.state NOT IN (
        'RECEIVED','GATE_PASSED','BUDGET_SUBMITTING','BUDGET_CONSUMED',
        'DISPATCH_SUBMITTING','DISPATCHED','COMPLETED','FAILED_RETRYABLE',
        'FAILED_TERMINAL','UNKNOWN')
      OR NEW.budget_effect_status NOT IN (
        'NOT_ATTEMPTED','INTENT_RECORDED','CONFIRMED_APPLIED',
        'CONFIRMED_NOT_APPLIED','UNKNOWN')
      OR NEW.dispatch_effect_status NOT IN (
        'NOT_ATTEMPTED','INTENT_RECORDED','CONFIRMED_APPLIED',
        'CONFIRMED_NOT_APPLIED','UNKNOWN') BEGIN
        SELECT RAISE(ABORT, 'invalid authorization attempt state or effect status');
    END""",
    """CREATE TRIGGER IF NOT EXISTS authorization_effect_no_downgrade
    BEFORE UPDATE ON authorization_attempts
    WHEN (OLD.budget_effect_status = 'CONFIRMED_APPLIED'
          AND NEW.budget_effect_status != 'CONFIRMED_APPLIED')
      OR (OLD.dispatch_effect_status = 'CONFIRMED_APPLIED'
          AND NEW.dispatch_effect_status != 'CONFIRMED_APPLIED') BEGIN
        SELECT RAISE(ABORT, 'confirmed external effect cannot be downgraded');
    END""",
    """CREATE TRIGGER IF NOT EXISTS authorization_evidence_operation_binding
    BEFORE INSERT ON authorization_effect_evidence
    WHEN NEW.lookup_operation_id IS NOT NULL
     AND NOT EXISTS (
        SELECT 1 FROM authorization_attempts a
        WHERE a.authorization_id = NEW.authorization_id
          AND a.operation_id = NEW.lookup_operation_id) BEGIN
        SELECT RAISE(ABORT, 'lookup_operation_id does not match the authorization operation_id');
    END""",
)

# Authorization Attempt state set (protocol R4.2.2 §9.5.2).
AUTHORIZATION_STATES = frozenset({
    "RECEIVED", "GATE_PASSED", "BUDGET_SUBMITTING", "BUDGET_CONSUMED",
    "DISPATCH_SUBMITTING", "DISPATCHED", "COMPLETED", "FAILED_RETRYABLE",
    "FAILED_TERMINAL", "UNKNOWN",
})

EVIDENCE_KINDS = frozenset({
    "SUCCESS_RECEIPT", "LOOKUP_RECEIPT", "DEFINITE_REJECTION",
    "LOOKUP_NOT_FOUND", "TIMEOUT", "CONNECTION_LOST", "RESTART_RECOVERY",
    "DIAGNOSTIC",
})

VERIFICATION_STATUSES = frozenset({"VERIFIED", "NOT_VERIFIED", "UNVERIFIABLE"})

_LEGACY_IDEMPOTENCY_COLUMNS = {
    "operation",
    "idempotency_key",
    "entity_id",
    "request_fingerprint",
    "response_json",
    "created_at",
}


def _json_loads(text: str) -> dict[str, Any]:
    value = json.loads(text)
    return value if isinstance(value, dict) else {}


class WebStore:
    """SQLite persistence for the Web-1A MVP. Each connection is explicitly closed."""

    def __init__(self, db_path: Path):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)

    @contextmanager
    def connection(self, *, immediate: bool = False) -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(str(self.db_path), timeout=30)
        connection.row_factory = sqlite3.Row
        try:
            connection.execute("PRAGMA foreign_keys = ON")
            connection.execute("PRAGMA busy_timeout = 30000")
            # R3: durability is configured and verified BEFORE any transaction.
            connection.execute("PRAGMA synchronous = FULL")
            row = connection.execute("PRAGMA synchronous").fetchone()
            if row is None or int(row[0]) != 2:
                raise RuntimeError(f"synchronous FULL verification failed: {row!r}")
            if immediate:
                connection.execute("BEGIN IMMEDIATE")
            yield connection
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    @staticmethod
    def _configure_journal_mode(connection: sqlite3.Connection) -> str:
        """Set WAL before a transaction and verify the actual SQLite result."""
        row = connection.execute("PRAGMA journal_mode = WAL").fetchone()
        if row is None or str(row[0]).lower() != "wal":
            raise RuntimeError(f"journal_mode WAL verification failed: {row!r}")
        return "wal"

    @staticmethod
    def _table_exists(connection: sqlite3.Connection, name: str) -> bool:
        row = connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", (name,)
        ).fetchone()
        return row is not None

    @staticmethod
    def _table_columns(connection: sqlite3.Connection, name: str) -> dict[str, sqlite3.Row]:
        return {
            row[1]: row
            for row in connection.execute(f"PRAGMA table_info({name})").fetchall()
        }

    @staticmethod
    def _schema_marker(connection: sqlite3.Connection) -> str | None:
        row = connection.execute(
            "SELECT schema_value FROM web_gateway_schema WHERE schema_key = ?",
            (_IDEMPOTENCY_SCOPE_KEY,),
        ).fetchone()
        return str(row[0]) if row is not None else None

    @staticmethod
    def _set_schema_marker(connection: sqlite3.Connection) -> None:
        connection.execute(
            """INSERT OR REPLACE INTO web_gateway_schema
               (schema_key, schema_value, updated_at) VALUES (?, ?, ?)""",
            (_IDEMPOTENCY_SCOPE_KEY, _IDEMPOTENCY_SCOPE_VALUE, utc_now()),
        )

    def _is_actor_scoped(self, connection: sqlite3.Connection) -> bool:
        columns = self._table_columns(connection, "idempotency_records")
        actor = columns.get("actor")
        if actor is None or int(actor[3]) != 1:
            return False
        primary_key = [
            name
            for name, row in sorted(columns.items(), key=lambda item: int(item[1][5]))
            if int(row[5]) > 0
        ]
        return primary_key == ["actor", "operation", "idempotency_key"]

    def _migrate_legacy_idempotency(self, connection: sqlite3.Connection) -> None:
        if self._table_exists(connection, _LEGACY_IDEMPOTENCY_TABLE):
            raise RuntimeError(
                "legacy idempotency table already exists; refusing ambiguous schema migration"
            )
        columns = self._table_columns(connection, "idempotency_records")
        missing = _LEGACY_IDEMPOTENCY_COLUMNS.difference(columns)
        if missing:
            raise RuntimeError(
                "idempotency_records does not match the Web-1A schema: "
                + ", ".join(sorted(missing))
            )
        connection.execute(
            f"ALTER TABLE idempotency_records RENAME TO {_LEGACY_IDEMPOTENCY_TABLE}"
        )
        connection.execute(_IDEMPOTENCY_TABLE_STATEMENT)

    def _ensure_schema(self, connection: sqlite3.Connection) -> None:
        for statement in _SCHEMA_STATEMENTS:
            connection.execute(statement)
        marker = self._schema_marker(connection)
        if marker not in (None, _IDEMPOTENCY_SCOPE_VALUE):
            raise RuntimeError(f"unsupported idempotency schema marker: {marker}")
        if not self._table_exists(connection, "idempotency_records"):
            connection.execute(_IDEMPOTENCY_TABLE_STATEMENT)
        elif not self._is_actor_scoped(connection):
            if marker == _IDEMPOTENCY_SCOPE_VALUE:
                raise RuntimeError(
                    "schema marker claims actor-scoped idempotency but legacy table is still active"
                )
            self._migrate_legacy_idempotency(connection)
        connection.execute(_IDEMPOTENCY_INDEX_STATEMENT)
        self._migrate_authorization_schema(connection)
        self._set_schema_marker(connection)

    def _migrate_authorization_schema(self, connection: sqlite3.Connection) -> None:
        """Idempotent additive migration for the T3 authorization state machine.

        ``tasks.delegation_id`` is added in place; no existing table is dropped
        or rebuilt. Old tasks keep a NULL delegation_id. New tables/triggers are
        created with IF NOT EXISTS so repeated initialization is a no-op.
        """
        task_columns = self._table_columns(connection, "tasks")
        if "delegation_id" not in task_columns:
            connection.execute("ALTER TABLE tasks ADD COLUMN delegation_id TEXT NULL")
        for statement in _AUTHORIZATION_SCHEMA_STATEMENTS:
            connection.execute(statement)
        # R2/R4: replace only trigger definitions. The T3 trigger was created
        # with CREATE TRIGGER IF NOT EXISTS, so an existing database would keep
        # the old permissive edge check unless it is explicitly replaced.
        connection.execute("DROP TRIGGER IF EXISTS authorization_attempt_state_update_valid")
        connection.execute(_AUTHORIZATION_STATE_UPDATE_TRIGGER)
        connection.execute("DROP TRIGGER IF EXISTS authorization_dispatch_intent_monotonic")
        connection.execute(_AUTHORIZATION_DISPATCH_INTENT_TRIGGER)

    def initialize(self) -> None:
        # R3: journal_mode must be changed outside a transaction. Use a short
        # standalone connection for the WAL setting, verify it, then run the
        # schema migration in its own BEGIN IMMEDIATE transaction.
        bootstrap = sqlite3.connect(str(self.db_path), timeout=30)
        try:
            bootstrap.execute("PRAGMA foreign_keys = ON")
            bootstrap.execute("PRAGMA busy_timeout = 30000")
            if self._configure_journal_mode(bootstrap) != "wal":
                raise RuntimeError("journal_mode WAL verification failed")
        finally:
            bootstrap.close()
        with self.connection(immediate=True) as connection:
            self._ensure_schema(connection)

    def foreign_keys_enabled(self) -> bool:
        with self.connection() as connection:
            return bool(connection.execute("PRAGMA foreign_keys").fetchone()[0])

    @staticmethod
    def _agent(row: sqlite3.Row) -> dict[str, Any]:
        return dict(row)

    @staticmethod
    def _delegation(row: sqlite3.Row) -> dict[str, Any]:
        record = dict(row)
        record["scope"] = _json_loads(record.pop("scope_json"))
        return record

    @staticmethod
    def _task(row: sqlite3.Row) -> dict[str, Any]:
        return dict(row)

    @staticmethod
    def _audit(row: sqlite3.Row) -> dict[str, Any]:
        record = dict(row)
        record["details"] = _json_loads(record.pop("details_json"))
        return record

    def insert_agent(self, connection: sqlite3.Connection, record: dict[str, Any]) -> None:
        connection.execute(
            """INSERT INTO agents
               (id, name, owner_id, public_key_ref, agent_commitment, status, created_at, updated_at)
               VALUES (:id, :name, :owner_id, :public_key_ref, :agent_commitment, :status, :created_at, :updated_at)""",
            record,
        )

    def get_agent(self, connection: sqlite3.Connection, agent_id: str) -> dict[str, Any] | None:
        row = connection.execute("SELECT * FROM agents WHERE id = ?", (agent_id,)).fetchone()
        return self._agent(row) if row else None

    def list_agents(self, connection: sqlite3.Connection) -> list[dict[str, Any]]:
        rows = connection.execute("SELECT * FROM agents ORDER BY created_at DESC, id ASC").fetchall()
        return [self._agent(row) for row in rows]

    def insert_delegation(self, connection: sqlite3.Connection, record: dict[str, Any]) -> None:
        payload = dict(record)
        payload["scope_json"] = json.dumps(payload.pop("scope"), sort_keys=True, separators=(",", ":"))
        connection.execute(
            """INSERT INTO delegations
               (id, parent_agent_id, child_agent_id, credential_id, parent_credential_commitment,
                path_depth, remaining_depth, max_depth, expiry, policy_version, cost_cap,
                scope_json, status, created_at)
               VALUES (:id, :parent_agent_id, :child_agent_id, :credential_id, :parent_credential_commitment,
                :path_depth, :remaining_depth, :max_depth, :expiry, :policy_version, :cost_cap,
                :scope_json, :status, :created_at)""",
            payload,
        )

    def get_delegation(self, connection: sqlite3.Connection, delegation_id: str) -> dict[str, Any] | None:
        row = connection.execute("SELECT * FROM delegations WHERE id = ?", (delegation_id,)).fetchone()
        return self._delegation(row) if row else None

    def list_delegations(self, connection: sqlite3.Connection) -> list[dict[str, Any]]:
        rows = connection.execute("SELECT * FROM delegations ORDER BY created_at DESC, id ASC").fetchall()
        return [self._delegation(row) for row in rows]

    def insert_task(self, connection: sqlite3.Connection, record: dict[str, Any]) -> None:
        connection.execute(
            """INSERT INTO tasks
               (id, parent_task_id, subtask_index, root_task_commitment, subtask_commitment,
                assignment_commitment, task_commitment, assigned_agent_id, op, target, resource,
                role, requested_cost, arguments_digest, status, created_at, delegation_id)
               VALUES (:id, :parent_task_id, :subtask_index, :root_task_commitment, :subtask_commitment,
                :assignment_commitment, :task_commitment, :assigned_agent_id, :op, :target, :resource,
                :role, :requested_cost, :arguments_digest, :status, :created_at, :delegation_id)""",
            {**record, "delegation_id": record.get("delegation_id")},
        )

    def get_task(self, connection: sqlite3.Connection, task_id: str) -> dict[str, Any] | None:
        row = connection.execute("SELECT * FROM tasks WHERE id = ?", (task_id,)).fetchone()
        return self._task(row) if row else None

    def list_tasks(self, connection: sqlite3.Connection) -> list[dict[str, Any]]:
        rows = connection.execute("SELECT * FROM tasks ORDER BY created_at DESC, id ASC").fetchall()
        return [self._task(row) for row in rows]

    def insert_audit(
        self,
        connection: sqlite3.Connection,
        *,
        actor: str,
        request_id: str,
        operation: str,
        entity_id: str,
        result: str,
        details: dict[str, Any] | None = None,
    ) -> None:
        import uuid

        connection.execute(
            """INSERT INTO audit_events
               (id, actor, request_id, timestamp, operation, entity_id, result, details_json)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                str(uuid.uuid4()),
                actor,
                request_id,
                utc_now(),
                operation,
                entity_id,
                result,
                json.dumps(details or {}, sort_keys=True, separators=(",", ":")),
            ),
        )

    def list_audit(self, connection: sqlite3.Connection) -> list[dict[str, Any]]:
        rows = connection.execute("SELECT * FROM audit_events ORDER BY timestamp DESC, id ASC").fetchall()
        return [self._audit(row) for row in rows]

    def get_idempotency(
        self,
        connection: sqlite3.Connection,
        *,
        actor: str,
        operation: str,
        key: str,
    ) -> dict[str, Any] | None:
        row = connection.execute(
            """SELECT * FROM idempotency_records
               WHERE actor = ? AND operation = ? AND idempotency_key = ?""",
            (actor, operation, key),
        ).fetchone()
        return dict(row) if row else None

    def insert_idempotency(
        self,
        connection: sqlite3.Connection,
        *,
        actor: str,
        operation: str,
        key: str,
        entity_id: str,
        fingerprint: str,
        response_json: str,
    ) -> None:
        connection.execute(
            """INSERT INTO idempotency_records
               (actor, operation, idempotency_key, entity_id, request_fingerprint,
                response_json, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (actor, operation, key, entity_id, fingerprint, response_json, utc_now()),
        )

    # ---- PAPER-PC-1A-T3: ParentDelegation credentials -----------------------

    def insert_delegation_credential(
        self, connection: sqlite3.Connection, *, record: dict[str, Any]
    ) -> bool:
        """Persist an unverified ParentDelegation credential.

        Returns True when inserted, False when an identical credential already
        exists. Any byte/digest mismatch for the same delegation_id or serial
        raises ValueError (caller maps to Conflict). The wire is stored verbatim.
        """
        required = {
            "delegation_id", "delegation_serial", "credential_wire",
            "parent_delegation_digest", "child_terminal_credential_commitment",
        }
        if not required.issubset(record):
            raise ValueError("delegation credential record is incomplete")
        wire = record["credential_wire"]
        if not isinstance(wire, bytes) or not wire:
            raise ValueError("credential_wire must be non-empty bytes")
        by_id = connection.execute(
            "SELECT delegation_serial,credential_wire,parent_delegation_digest,"
            "child_terminal_credential_commitment FROM parent_delegation_credentials "
            "WHERE delegation_id=?", (record["delegation_id"],),
        ).fetchone()
        if by_id is not None:
            expected = (record["delegation_serial"], wire,
                        record["parent_delegation_digest"],
                        record["child_terminal_credential_commitment"])
            if tuple(by_id) != expected:
                raise ValueError("delegation_id is already bound to a different credential")
            return False
        by_serial = connection.execute(
            "SELECT delegation_id FROM parent_delegation_credentials WHERE delegation_serial=?",
            (record["delegation_serial"],),
        ).fetchone()
        if by_serial is not None:
            raise ValueError("delegation_serial is already bound to a different credential")
        connection.execute(
            """INSERT INTO parent_delegation_credentials
               (delegation_id, delegation_serial, credential_wire, parent_delegation_digest,
                child_terminal_credential_commitment, received_at)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (record["delegation_id"], record["delegation_serial"], wire,
             record["parent_delegation_digest"],
             record["child_terminal_credential_commitment"], utc_now()),
        )
        return True

    def get_delegation_credential(
        self, connection: sqlite3.Connection, delegation_id: str
    ) -> dict[str, Any] | None:
        row = connection.execute(
            "SELECT * FROM parent_delegation_credentials WHERE delegation_id=?",
            (delegation_id,),
        ).fetchone()
        if row is None:
            return None
        record = dict(row)
        record["credential_wire"] = bytes(record["credential_wire"])
        return record

    def link_task_delegation(
        self, connection: sqlite3.Connection, *, task_id: str, delegation_id: str
    ) -> None:
        """Bind a task to a credential in the caller's transaction.

        The task must not already carry a different delegation_id.
        """
        row = connection.execute(
            "SELECT delegation_id FROM tasks WHERE id=?", (task_id,)
        ).fetchone()
        if row is None:
            raise ValueError("task not found")
        if row[0] is not None and row[0] != delegation_id:
            raise ValueError("task is already bound to a different delegation")
        connection.execute(
            "UPDATE tasks SET delegation_id=? WHERE id=?", (delegation_id, task_id)
        )

    # ---- PAPER-PC-1A-T3: Authorization Attempt state machine ---------------

    def get_authorization_attempt(
        self, connection: sqlite3.Connection, task_id: str
    ) -> dict[str, Any] | None:
        row = connection.execute(
            "SELECT * FROM authorization_attempts WHERE task_id=?", (task_id,)
        ).fetchone()
        return dict(row) if row else None

    def get_authorization_attempt_by_operation(
        self, connection: sqlite3.Connection, operation_id: str
    ) -> dict[str, Any] | None:
        row = connection.execute(
            "SELECT * FROM authorization_attempts WHERE operation_id=?", (operation_id,)
        ).fetchone()
        return dict(row) if row else None

    def insert_authorization_attempt(
        self, connection: sqlite3.Connection, *, record: dict[str, Any]
    ) -> None:
        """Create a fresh attempt. Fails if task_id/operation_id already exists."""
        if record.get("state") not in AUTHORIZATION_STATES:
            raise ValueError("invalid authorization state")
        if record.get("budget_effect_status") not in EFFECT_STATUSES:
            raise ValueError("invalid budget_effect_status")
        if record.get("dispatch_effect_status") not in EFFECT_STATUSES:
            raise ValueError("invalid dispatch_effect_status")
        connection.execute(
            """INSERT INTO authorization_attempts
               (task_id, authorization_id, operation_id, payload_digest, attempt_no,
                state, state_version, budget_effect_status, dispatch_effect_status,
                response_json, last_error_code, created_at, updated_at)
               VALUES (:task_id, :authorization_id, :operation_id, :payload_digest,
                :attempt_no, :state, :state_version, :budget_effect_status,
                :dispatch_effect_status, :response_json, :last_error_code,
                :created_at, :updated_at)""",
            record,
        )

    @staticmethod
    def append_effect_evidence(
        connection: sqlite3.Connection, *, record: dict[str, Any]
    ) -> None:
        """Append one immutable evidence row (INSERT only; triggers forbid writes)."""
        required = {
            "evidence_id", "authorization_id", "effect_type", "effect_status",
            "evidence_kind", "evidence_payload", "evidence_digest", "observed_at",
            "verification_status",
        }
        if not required.issubset(record):
            raise ValueError("effect evidence record is incomplete")
        if record["effect_type"] not in ("BUDGET", "DISPATCH"):
            raise ValueError("effect_type must be BUDGET or DISPATCH")
        if record["effect_status"] not in EFFECT_STATUSES:
            raise ValueError("invalid effect_status")
        if record["evidence_kind"] not in EVIDENCE_KINDS:
            raise ValueError("invalid evidence_kind")
        if record["verification_status"] not in VERIFICATION_STATUSES:
            raise ValueError("invalid verification_status")
        connection.execute(
            """INSERT INTO authorization_effect_evidence
               (evidence_id, authorization_id, effect_type, effect_status, evidence_kind,
                lookup_operation_id, evidence_payload, evidence_digest, observed_at,
                verification_status)
               VALUES (:evidence_id, :authorization_id, :effect_type, :effect_status,
                :evidence_kind, :lookup_operation_id, :evidence_payload, :evidence_digest,
                :observed_at, :verification_status)""",
            record,
        )

    def list_effect_evidence(
        self, connection: sqlite3.Connection, authorization_id: str
    ) -> list[dict[str, Any]]:
        rows = connection.execute(
            "SELECT * FROM authorization_effect_evidence WHERE authorization_id=? "
            "ORDER BY observed_at ASC, evidence_id ASC", (authorization_id,)
        ).fetchall()
        return [dict(row) for row in rows]

    @staticmethod
    def transition_authorization(
        connection: sqlite3.Connection, *, task_id: str,
        expected_state: str, expected_version: int,
        new_state: str, budget_effect_status: str | None = None,
        dispatch_effect_status: str | None = None,
        response_json: str | None = None, last_error_code: str | None = None,
        error_code_sentinel: str = "\x00__UNSET__",
        increment_attempt_no: bool = False,
    ) -> bool:
        """Compare-and-swap one legal state edge. Returns True iff one row changed.

        ``response_json``/``last_error_code`` are only updated when the caller
        passes a value other than ``error_code_sentinel``; passing None clears
        the field, which is required for terminal error normalization.
        ``increment_attempt_no`` must be True exactly on the safe-retry edge
        FAILED_RETRYABLE -> RECEIVED and False on every other legal edge. The
        increment is applied in the same CAS UPDATE as the state change.
        """
        if expected_state not in AUTHORIZATION_STATES or new_state not in AUTHORIZATION_STATES:
            raise ValueError("invalid authorization state")
        if new_state not in AUTHORIZATION_TRANSITIONS[expected_state]:
            raise ValueError(
                f"invalid authorization transition: {expected_state}->{new_state}"
            )
        is_safe_retry_edge = (
            expected_state == "FAILED_RETRYABLE" and new_state == "RECEIVED"
        )
        if is_safe_retry_edge and not increment_attempt_no:
            raise ValueError("safe retry must increment attempt_no exactly once")
        if not is_safe_retry_edge and increment_attempt_no:
            raise ValueError("attempt_no may only advance on a safe retry")
        assignments = ["state=?", "state_version=state_version+1", "updated_at=?"]
        values: list[Any] = [new_state, utc_now()]
        if increment_attempt_no:
            assignments.append("attempt_no=attempt_no+1")
        if budget_effect_status is not None:
            if budget_effect_status not in EFFECT_STATUSES:
                raise ValueError("invalid budget_effect_status")
            assignments.append("budget_effect_status=?")
            values.append(budget_effect_status)
        if dispatch_effect_status is not None:
            if dispatch_effect_status not in EFFECT_STATUSES:
                raise ValueError("invalid dispatch_effect_status")
            assignments.append("dispatch_effect_status=?")
            values.append(dispatch_effect_status)
        if response_json is not error_code_sentinel:
            assignments.append("response_json=?")
            values.append(response_json)
        if last_error_code is not error_code_sentinel:
            assignments.append("last_error_code=?")
            values.append(last_error_code)
        values.extend([task_id, expected_state, expected_version])
        cursor = connection.execute(
            f"UPDATE authorization_attempts SET {', '.join(assignments)} "
            "WHERE task_id=? AND state=? AND state_version=?",
            values,
        )
        return cursor.rowcount == 1
