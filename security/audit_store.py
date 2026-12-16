"""Durable, metadata-only SQLite storage for query audit events."""

from __future__ import annotations

import json
import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Iterable, Iterator


class AuditWriteError(RuntimeError):
    """Raised when an audit event cannot be committed or retrieved."""


class AuditStore:
    """Persist audit metadata in a database separate from application data."""

    def __init__(
        self,
        database_path: str | Path,
        *,
        forbidden_paths: Iterable[str | Path | None] = (),
        busy_timeout_ms: int = 5000,
    ) -> None:
        if busy_timeout_ms < 1:
            raise ValueError("busy_timeout_ms must be positive")
        self.database_path = Path(database_path).expanduser().resolve()
        self.busy_timeout_ms = int(busy_timeout_ms)
        self.ensure_separate(forbidden_paths)
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        self.initialize()

    def ensure_separate(self, forbidden_paths: Iterable[str | Path | None]) -> None:
        """Reject a database path that aliases protected application data."""
        for forbidden in forbidden_paths:
            if forbidden is None or str(forbidden) == ":memory:":
                continue
            forbidden_path = Path(forbidden).expanduser().resolve()
            same_file = self.database_path == forbidden_path
            if not same_file and self.database_path.exists() and forbidden_path.exists():
                try:
                    same_file = os.path.samefile(self.database_path, forbidden_path)
                except OSError:
                    same_file = False
            if same_file:
                raise ValueError("Audit database must be separate from protected databases")

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(
            str(self.database_path),
            timeout=self.busy_timeout_ms / 1000,
            isolation_level=None,
        )
        connection.row_factory = sqlite3.Row
        try:
            connection.execute(f"PRAGMA busy_timeout = {self.busy_timeout_ms}")
            connection.execute("PRAGMA foreign_keys = ON")
            connection.execute("PRAGMA synchronous = FULL")
            yield connection
        finally:
            connection.close()

    def initialize(self) -> None:
        try:
            with self._connect() as connection:
                connection.execute("PRAGMA journal_mode = WAL")
                connection.execute("PRAGMA synchronous = FULL")
                connection.execute(
                    """CREATE TABLE IF NOT EXISTS audit_events (
                        event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                        timestamp TEXT NOT NULL,
                        username TEXT,
                        role TEXT NOT NULL,
                        query_id TEXT NOT NULL UNIQUE,
                        query_fingerprint TEXT NOT NULL,
                        outcome TEXT NOT NULL,
                        returned_rows INTEGER NOT NULL CHECK (returned_rows >= 0),
                        masking_actions TEXT NOT NULL,
                        denied_reason TEXT
                    )"""
                )
                connection.execute(
                    "CREATE INDEX IF NOT EXISTS idx_audit_events_timestamp "
                    "ON audit_events(timestamp, event_id)"
                )
        except sqlite3.Error as error:
            raise AuditWriteError("Audit storage initialization failed") from error

    def write_event(self, event: object) -> None:
        """Commit one event atomically. Only allowlisted metadata is persisted."""
        try:
            actions = getattr(event, "masking_actions")
            serialized_actions = json.dumps(
                {str(key): int(value) for key, value in actions.items()},
                sort_keys=True,
                separators=(",", ":"),
            )
            values = (
                getattr(event, "timestamp"),
                getattr(event, "user_identifier"),
                getattr(event, "role"),
                getattr(event, "query_id"),
                getattr(event, "query_fingerprint"),
                getattr(event, "outcome"),
                int(getattr(event, "returned_rows")),
                serialized_actions,
                getattr(event, "denied_reason"),
            )
            with self._connect() as connection:
                connection.execute("BEGIN IMMEDIATE")
                connection.execute(
                    """INSERT INTO audit_events (
                        timestamp, username, role, query_id, query_fingerprint,
                        outcome, returned_rows, masking_actions, denied_reason
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    values,
                )
                connection.execute("COMMIT")
        except (sqlite3.Error, TypeError, ValueError, AttributeError) as error:
            raise AuditWriteError("Audit event could not be committed") from error

    def list_events(self) -> list["AuditEvent"]:
        """Return events in insertion order without retrieving query data."""
        try:
            with self._connect() as connection:
                rows = connection.execute(
                    """SELECT timestamp, username, role, query_id, query_fingerprint,
                              outcome, returned_rows, masking_actions, denied_reason
                       FROM audit_events ORDER BY event_id"""
                ).fetchall()
            from security.query_gateway import AuditEvent

            return [
                AuditEvent(
                    timestamp=row["timestamp"],
                    role=row["role"],
                    user_identifier=row["username"],
                    query_id=row["query_id"],
                    query_fingerprint=row["query_fingerprint"],
                    outcome=row["outcome"],
                    returned_rows=row["returned_rows"],
                    masking_actions=json.loads(row["masking_actions"]),
                    denied_reason=row["denied_reason"],
                )
                for row in rows
            ]
        except (sqlite3.Error, json.JSONDecodeError) as error:
            raise AuditWriteError("Audit events could not be read") from error

    def close(self) -> None:
        """Connections are scoped to operations, so there is nothing to close."""
