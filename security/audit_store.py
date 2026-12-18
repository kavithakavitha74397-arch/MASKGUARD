"""Durable, metadata-only SQLite storage for query audit events."""

from __future__ import annotations

import json
import hashlib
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
                        denied_reason TEXT,
                        previous_hash TEXT,
                        event_hash TEXT,
                        purpose TEXT NOT NULL DEFAULT 'unspecified',
                        policy_rule_id TEXT NOT NULL DEFAULT 'BASELINE_ROLE_POLICY',
                        decision_reason TEXT NOT NULL DEFAULT 'Baseline role policy applied.',
                        backend TEXT NOT NULL DEFAULT 'unknown'
                    )"""
                )
                columns = {row["name"] for row in connection.execute("PRAGMA table_info(audit_events)")}
                if "previous_hash" not in columns:
                    connection.execute("ALTER TABLE audit_events ADD COLUMN previous_hash TEXT")
                if "event_hash" not in columns:
                    connection.execute("ALTER TABLE audit_events ADD COLUMN event_hash TEXT")
                if "purpose" not in columns:
                    connection.execute("ALTER TABLE audit_events ADD COLUMN purpose TEXT NOT NULL DEFAULT 'unspecified'")
                if "policy_rule_id" not in columns:
                    connection.execute("ALTER TABLE audit_events ADD COLUMN policy_rule_id TEXT NOT NULL DEFAULT 'BASELINE_ROLE_POLICY'")
                if "decision_reason" not in columns:
                    connection.execute("ALTER TABLE audit_events ADD COLUMN decision_reason TEXT NOT NULL DEFAULT 'Baseline role policy applied.'")
                if "backend" not in columns:
                    connection.execute("ALTER TABLE audit_events ADD COLUMN backend TEXT NOT NULL DEFAULT 'unknown'")
                connection.execute(
                    "CREATE INDEX IF NOT EXISTS idx_audit_events_timestamp "
                    "ON audit_events(timestamp, event_id)"
                )
                self._backfill_chain(connection)
        except sqlite3.Error as error:
            raise AuditWriteError("Audit storage initialization failed") from error

    def write_event(self, event: object) -> tuple[int, str, str]:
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
                getattr(event, "purpose", "unspecified"),
                getattr(event, "policy_rule_id", "BASELINE_ROLE_POLICY"),
                getattr(event, "decision_reason", "Baseline role policy applied."),
                getattr(event, "backend", "unknown"),
            )
            with self._connect() as connection:
                connection.execute("BEGIN IMMEDIATE")
                previous = connection.execute(
                    "SELECT event_hash FROM audit_events ORDER BY event_id DESC LIMIT 1"
                ).fetchone()
                previous_hash = previous["event_hash"] if previous else "0" * 64
                connection.execute(
                    """INSERT INTO audit_events (
                        timestamp, username, role, query_id, query_fingerprint,
                        outcome, returned_rows, masking_actions, denied_reason, purpose,
                        policy_rule_id, decision_reason, backend, previous_hash, event_hash
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)""",
                    values + (previous_hash,),
                )
                event_id = connection.execute("SELECT last_insert_rowid()").fetchone()[0]
                event_hash = hashlib.sha256(self._canonical_payload(event_id, values, previous_hash)).hexdigest()
                connection.execute("UPDATE audit_events SET event_hash=? WHERE event_id=?", (event_hash, event_id))
                connection.execute("COMMIT")
                return int(event_id), previous_hash, event_hash
        except (sqlite3.Error, TypeError, ValueError, AttributeError) as error:
            raise AuditWriteError("Audit event could not be committed") from error

    def list_events(self) -> list["AuditEvent"]:
        """Return events in insertion order without retrieving query data."""
        try:
            with self._connect() as connection:
                rows = connection.execute(
                    """SELECT event_id, timestamp, username, role, query_id, query_fingerprint,
                              outcome, returned_rows, masking_actions, denied_reason, purpose,
                              policy_rule_id, decision_reason, backend, previous_hash, event_hash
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
                    event_id=row["event_id"],
                    previous_hash=row["previous_hash"],
                    event_hash=row["event_hash"],
                    purpose=row["purpose"],
                    policy_rule_id=row["policy_rule_id"],
                    decision_reason=row["decision_reason"],
                    backend=row["backend"],
                )
                for row in rows
            ]
        except (sqlite3.Error, json.JSONDecodeError) as error:
            raise AuditWriteError("Audit events could not be read") from error

    def close(self) -> None:
        """Connections are scoped to operations, so there is nothing to close."""

    @staticmethod
    def _canonical_payload(event_id: int, values: tuple[object, ...], previous_hash: str) -> bytes:
        (timestamp, username, role, query_id, query_fingerprint, outcome, returned_rows,
         actions, denied_reason, purpose, policy_rule_id, decision_reason, backend) = values
        payload = {
            "event_id": int(event_id), "timestamp": timestamp, "username": username, "role": role,
            "query_id": query_id, "query_fingerprint": query_fingerprint, "outcome": outcome,
            "returned_rows": int(returned_rows), "masking_actions": actions,
            "denied_reason": denied_reason, "previous_hash": previous_hash,
            "purpose": purpose, "policy_rule_id": policy_rule_id, "decision_reason": decision_reason,
            "backend": backend,
        }
        return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

    @classmethod
    def _backfill_chain(cls, connection: sqlite3.Connection) -> None:
        rows = connection.execute(
            """SELECT event_id, timestamp, username, role, query_id, query_fingerprint,
                      outcome, returned_rows, masking_actions, denied_reason, purpose,
                      policy_rule_id, decision_reason, backend, previous_hash, event_hash
               FROM audit_events ORDER BY event_id"""
        ).fetchall()
        previous_hash = "0" * 64
        for row in rows:
            if row["event_hash"] and row["previous_hash"]:
                previous_hash = row["event_hash"]
                continue
            values = (
                row["timestamp"], row["username"], row["role"], row["query_id"],
                row["query_fingerprint"], row["outcome"], row["returned_rows"],
                row["masking_actions"], row["denied_reason"],
                row["purpose"], row["policy_rule_id"], row["decision_reason"],
                row["backend"],
            )
            event_hash = hashlib.sha256(cls._canonical_payload(row["event_id"], values, previous_hash)).hexdigest()
            connection.execute(
                "UPDATE audit_events SET previous_hash=?, event_hash=? WHERE event_id=?",
                (previous_hash, event_hash, row["event_id"]),
            )
            previous_hash = event_hash

    def verify_chain(self) -> bool:
        """Verify row order, previous links, and each event digest."""
        try:
            with self._connect() as connection:
                rows = connection.execute(
                    """SELECT event_id, timestamp, username, role, query_id, query_fingerprint,
                              outcome, returned_rows, masking_actions, denied_reason, purpose,
                              policy_rule_id, decision_reason, backend, previous_hash, event_hash
                       FROM audit_events ORDER BY event_id"""
                ).fetchall()
            previous_hash = "0" * 64
            for row in rows:
                if row["previous_hash"] != previous_hash:
                    return False
                values = (
                    row["timestamp"], row["username"], row["role"], row["query_id"],
                    row["query_fingerprint"], row["outcome"], row["returned_rows"],
                    row["masking_actions"], row["denied_reason"],
                    row["purpose"], row["policy_rule_id"], row["decision_reason"],
                    row["backend"],
                )
                expected = hashlib.sha256(self._canonical_payload(row["event_id"], values, previous_hash)).hexdigest()
                if row["event_hash"] != expected:
                    return False
                previous_hash = expected
            return True
        except (sqlite3.Error, ValueError, TypeError):
            return False
