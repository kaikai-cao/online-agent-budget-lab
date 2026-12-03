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
        self._set_schema_marker(connection)

    def initialize(self) -> None:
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
                role, requested_cost, arguments_digest, status, created_at)
               VALUES (:id, :parent_task_id, :subtask_index, :root_task_commitment, :subtask_commitment,
                :assignment_commitment, :task_commitment, :assigned_agent_id, :op, :target, :resource,
                :role, :requested_cost, :arguments_digest, :status, :created_at)""",
            record,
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
