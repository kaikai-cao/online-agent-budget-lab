"""Absolute-time admission clock with persisted rollback protection."""

from __future__ import annotations

import sqlite3
import time
from contextlib import closing
from pathlib import Path
from typing import Callable

MAX_PROOF_AGE_SECONDS = 30


class AdmissionClockError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class AdmissionClock:
    def __init__(
        self,
        state_path: str | Path,
        *,
        clock: Callable[[], int] | None = None,
    ) -> None:
        self.path = Path(state_path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._clock = clock or (lambda: int(time.time()))
        try:
            with closing(sqlite3.connect(self.path, timeout=10)) as connection, connection:
                connection.execute(
                    "CREATE TABLE IF NOT EXISTS clock_state ("
                    "id INTEGER PRIMARY KEY CHECK (id=1), last_seen_abs INTEGER NOT NULL)"
                )
                connection.commit()
        except sqlite3.DatabaseError as exc:
            raise AdmissionClockError("CLOCK_STORE_CORRUPT", "clock state is unreadable") from exc

    def current(self) -> int:
        try:
            now = int(self._clock())
        except (TypeError, ValueError, OSError) as exc:
            raise AdmissionClockError("CLOCK_READ_FAILED", "absolute clock read failed") from exc
        if now < 0:
            raise AdmissionClockError("CLOCK_READ_FAILED", "absolute clock returned a negative value")
        return now

    def _last_seen(self) -> int | None:
        try:
            with closing(sqlite3.connect(self.path, timeout=10)) as connection:
                row = connection.execute(
                    "SELECT last_seen_abs FROM clock_state WHERE id=1"
                ).fetchone()
                return None if row is None else int(row[0])
        except sqlite3.DatabaseError as exc:
            raise AdmissionClockError("CLOCK_STORE_CORRUPT", "clock state is unreadable") from exc

    def check_rollback(self, now: int) -> None:
        last_seen = self._last_seen()
        if last_seen is not None and now < last_seen:
            raise AdmissionClockError("CLOCK_ROLLBACK", "absolute clock moved backwards")

    def record(self, now: int) -> None:
        try:
            with closing(sqlite3.connect(self.path, timeout=10)) as connection, connection:
                connection.execute("BEGIN IMMEDIATE")
                row = connection.execute(
                    "SELECT last_seen_abs FROM clock_state WHERE id=1"
                ).fetchone()
                previous = 0 if row is None else int(row[0])
                if now < previous:
                    raise AdmissionClockError("CLOCK_ROLLBACK", "absolute clock moved backwards")
                connection.execute(
                    "INSERT INTO clock_state (id, last_seen_abs) VALUES (1, ?) "
                    "ON CONFLICT(id) DO UPDATE SET last_seen_abs=excluded.last_seen_abs",
                    (now,),
                )
        except sqlite3.DatabaseError as exc:
            raise AdmissionClockError("CLOCK_STORE_CORRUPT", "clock state write failed") from exc


def check_freshness(proof_now: int, current_abs: int) -> None:
    delta = current_abs - proof_now
    if delta < 0 or delta > MAX_PROOF_AGE_SECONDS:
        raise AdmissionClockError(
            "PROOF_STALE", "proof timestamp is outside the 30 second freshness window"
        )
