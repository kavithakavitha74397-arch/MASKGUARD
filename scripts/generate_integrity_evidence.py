"""Run masking and denial queries on a temporary fictional SQLite fixture."""

from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from sqlalchemy import create_engine

from security.database import SQLiteBackend
from security.integrity import database_fingerprint
from security.query_gateway import GatewayError, SQLQueryGateway


def main() -> None:
    backend = SQLiteBackend()
    engine = create_engine("sqlite://")
    with engine.begin() as connection:
        connection.exec_driver_sql("CREATE TABLE customers (customer_id TEXT PRIMARY KEY, emailid TEXT, mob_no TEXT)")
        connection.exec_driver_sql("CREATE TABLE accounts (account_no TEXT PRIMARY KEY, curr_bal NUMERIC)")
        connection.exec_driver_sql("INSERT INTO customers VALUES ('SYN-C-1', 'person@example.test', '9876543210')")
        connection.exec_driver_sql("INSERT INTO accounts VALUES ('SYN-A-1', 123.45)")
    gateway = SQLQueryGateway(engine=engine, backend=backend, findings={
            "customers.customer_id": ("PII_HIGH",), "customers.emailid": ("PII_HIGH",),
            "customers.mob_no": ("PII_HIGH",), "accounts.account_no": ("PII_HIGH",),
            "accounts.curr_bal": ("FINANCIAL_CONFIDENTIAL",),
    }, tokenization_secret="synthetic-integrity-token-key-at-least-32-bytes")
    try:
        before = database_fingerprint(engine, ["customers", "accounts"])
        allowed = gateway.execute("SELECT emailid, mob_no FROM customers", "SUPPORT_AGENT", user_identifier="synthetic-support")
        denied_code = "none"
        try:
            gateway.execute("SELECT curr_bal FROM accounts", "SUPPORT_AGENT", user_identifier="synthetic-support")
        except GatewayError as error:
            denied_code = error.code
        after = database_fingerprint(engine, ["customers", "accounts"])
    finally:
        engine.dispose()

    result = "UNCHANGED" if before == after else "CHANGED"
    lines = [
        "# Raw data integrity evidence", "",
        f"- Timestamp (UTC): {datetime.now(timezone.utc).isoformat()}",
        "- Backend: SQLite 3 (synthetic in-memory database)",
        "- Tables: `customers`, `accounts` (one fictional row each)",
        "- Algorithm: SHA-256 over length-prefixed canonical JSON rows; columns sorted by name and rows by primary key.",
        "- Snapshot scope: table contents. This is not a SQLite database-file hash.",
        "- Workflow between snapshots: allowed SUPPORT contact SELECT with masking; denied SUPPORT financial-column SELECT (" + denied_code + ").",
        "- Authorized query returned rows: " + str(len(allowed.rows)),
        "", "| Snapshot | Fingerprint |", "|---|---|",
        f"| Before | `{before['sha256']}` |", f"| After | `{after['sha256']}` |",
        "", f"**Result: {result}.** This demonstrates only that the tested query workflow did not change the fingerprinted synthetic table contents during this run. It does not establish absolute immutability or cover another database or time window.", "",
    ]
    destination = Path(__file__).resolve().parents[1] / "docs" / "RAW_DATA_INTEGRITY_EVIDENCE.md"
    destination.write_text("\n".join(lines), encoding="utf-8")
    print("Generated RAW_DATA_INTEGRITY_EVIDENCE.md; record values were not written to the report.")


if __name__ == "__main__":
    main()
