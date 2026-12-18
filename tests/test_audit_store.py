"""Persistent audit storage tests use only temporary local SQLite files."""

from concurrent.futures import ThreadPoolExecutor
import sqlite3
import uuid

import pytest

from security.audit_store import AuditStore
from security.query_gateway import AuditEvent


def make_event(index: int) -> AuditEvent:
    return AuditEvent(
        timestamp="2026-12-14T10:00:00+00:00",
        role="ADMIN",
        user_identifier=f"demo_admin_{index}",
        query_id=str(uuid.uuid4()),
        query_fingerprint="a" * 64,
        outcome="SUCCESS",
        returned_rows=2,
        masking_actions={"FULL": 4},
    )


def test_audit_store_persists_allowlisted_metadata_and_excludes_query_data(tmp_path):
    path = tmp_path / "audit.sqlite3"
    store = AuditStore(path)
    event = make_event(1)
    store.write_event(event)

    reopened = AuditStore(path)
    saved = reopened.list_events()
    assert saved == [event]

    with sqlite3.connect(path) as connection:
        columns = {row[1] for row in connection.execute("PRAGMA table_info(audit_events)")}
        stored_text = repr(connection.execute("SELECT * FROM audit_events").fetchone())
    assert columns == {
        "event_id", "timestamp", "username", "role", "query_id", "query_fingerprint",
        "outcome", "returned_rows", "masking_actions", "denied_reason", "previous_hash", "event_hash",
        "purpose", "policy_rule_id", "decision_reason", "backend",
    }
    assert not {"sql", "query", "parameters", "result", "rows", "customer_pii"} & columns
    assert "synthetic.private@example.test" not in stored_text


def test_audit_store_handles_concurrent_event_writes(tmp_path):
    store = AuditStore(tmp_path / "concurrent-audit.sqlite3", busy_timeout_ms=10000)
    events = [make_event(index) for index in range(64)]
    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(store.write_event, events))

    saved = store.list_events()
    assert len(saved) == len(events)
    assert {event.query_id for event in saved} == {event.query_id for event in events}


def test_audit_store_refuses_protected_database_path(tmp_path):
    protected_path = tmp_path / "protected.sqlite3"
    protected_path.touch()
    with pytest.raises(ValueError, match="separate"):
        AuditStore(protected_path, forbidden_paths=[protected_path])


def test_audit_hash_chain_verifies_and_detects_payload_tampering(tmp_path):
    path = tmp_path / "chained-audit.sqlite3"
    store = AuditStore(path)
    store.write_event(make_event(1))
    store.write_event(make_event(2))
    assert store.verify_chain()
    with sqlite3.connect(path) as connection:
        connection.execute("UPDATE audit_events SET outcome='TAMPERED' WHERE event_id=1")
    assert not store.verify_chain()


@pytest.mark.parametrize("operation", ["delete", "reorder"])
def test_audit_hash_chain_detects_deletion_or_reordering(tmp_path, operation):
    path = tmp_path / f"{operation}-audit.sqlite3"
    store = AuditStore(path)
    store.write_event(make_event(1))
    store.write_event(make_event(2))
    store.write_event(make_event(3))
    assert store.verify_chain()
    with sqlite3.connect(path) as connection:
        if operation == "delete":
            connection.execute("DELETE FROM audit_events WHERE event_id=2")
        else:
            connection.execute("UPDATE audit_events SET event_id=20 WHERE event_id=2")
    assert not store.verify_chain()


def test_audit_hash_chain_remains_valid_under_concurrent_writes(tmp_path):
    store = AuditStore(tmp_path / "concurrent-chain.sqlite3", busy_timeout_ms=10000)
    events = [make_event(index) for index in range(40)]
    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(store.write_event, events))
    assert store.verify_chain()


def test_existing_audit_schema_is_migrated_and_chain_backfilled(tmp_path):
    path = tmp_path / "legacy-audit.sqlite3"
    event = make_event(1)
    with sqlite3.connect(path) as connection:
        connection.execute("""CREATE TABLE audit_events (
            event_id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT NOT NULL, username TEXT,
            role TEXT NOT NULL, query_id TEXT NOT NULL UNIQUE, query_fingerprint TEXT NOT NULL,
            outcome TEXT NOT NULL, returned_rows INTEGER NOT NULL, masking_actions TEXT NOT NULL,
            denied_reason TEXT)""")
        connection.execute("""INSERT INTO audit_events
            (timestamp, username, role, query_id, query_fingerprint, outcome, returned_rows, masking_actions, denied_reason)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""", (
                event.timestamp, event.user_identifier, event.role, event.query_id,
                event.query_fingerprint, event.outcome, event.returned_rows, '{"FULL":4}', None,
            ))
    store = AuditStore(path)
    assert store.verify_chain()
    assert store.list_events()[0].backend == "unknown"
