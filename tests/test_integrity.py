import sqlite3

import pytest
from sqlalchemy import create_engine

from security.database import SQLiteBackend
from security.integrity import _canonical, database_fingerprint, table_fingerprint
from security.query_gateway import GatewayError, SQLQueryGateway


def test_canonical_values_are_stable_for_special_types():
    from datetime import date, datetime
    from decimal import Decimal

    assert _canonical(None) is None
    assert _canonical(Decimal("12.30")) == {"$decimal": "12.30"}
    assert _canonical(date(2026, 1, 2)) == {"$date": "2026-01-02"}
    assert _canonical(datetime(2026, 1, 2, 3, 4)) == {"$datetime": "2026-01-02T03:04:00"}
    assert _canonical(b"\x00\xff") == {"$bytes_hex": "00ff"}


def test_fingerprint_is_stable_and_changes_when_record_changes(tmp_path):
    path = tmp_path / "integrity.sqlite3"
    with sqlite3.connect(path) as connection:
        connection.execute("CREATE TABLE customers (customer_id TEXT PRIMARY KEY, emailid TEXT, value BLOB)")
        connection.executemany("INSERT INTO customers VALUES (?, ?, ?)", [
            ("SYN-2", "two@example.test", b"two"),
            ("SYN-1", "one@example.test", b"one"),
        ])
    engine = SQLiteBackend().create_engine(str(path))
    try:
        first = database_fingerprint(engine)
        assert first == database_fingerprint(engine, batch_size=1)
        with sqlite3.connect(path) as connection:
            connection.execute("UPDATE customers SET emailid=? WHERE customer_id=?", ("changed@example.test", "SYN-1"))
        second = database_fingerprint(engine)
        assert first["sha256"] != second["sha256"]
    finally:
        engine.dispose()


def test_gateway_queries_leave_synthetic_bank_content_fingerprint_unchanged(tmp_path):
    path = tmp_path / "banking.sqlite3"
    with sqlite3.connect(path) as connection:
        connection.executescript("""
            CREATE TABLE customers (customer_id TEXT PRIMARY KEY, emailid TEXT, mob_no TEXT);
            CREATE TABLE accounts (account_no TEXT PRIMARY KEY, curr_bal NUMERIC);
            INSERT INTO customers VALUES ('SYN-C-1', 'person@example.test', '9876543210');
            INSERT INTO accounts VALUES ('SYN-A-1', 123.45);
        """)
    engine = SQLiteBackend().create_engine(str(path))
    gateway = SQLQueryGateway(engine=engine, backend=SQLiteBackend(), findings={
        "customers.customer_id": ("PII_HIGH",), "customers.emailid": ("PII_HIGH",),
        "customers.mob_no": ("PII_HIGH",), "accounts.account_no": ("PII_HIGH",),
        "accounts.curr_bal": ("FINANCIAL_CONFIDENTIAL",),
    }, tokenization_secret="synthetic-integrity-token-key-at-least-32-bytes")
    try:
        before = database_fingerprint(engine, ["customers", "accounts"])
        result = gateway.execute("SELECT emailid, mob_no FROM customers", "SUPPORT_AGENT")
        assert result.rows and "*" in result.rows[0]["emailid"]
        with pytest.raises(GatewayError):
            gateway.execute("SELECT curr_bal FROM accounts", "SUPPORT_AGENT")
        after = database_fingerprint(engine, ["customers", "accounts"])
        assert before == after
    finally:
        engine.dispose()
