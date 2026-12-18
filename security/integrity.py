"""Deterministic streaming fingerprints for database table contents."""

from __future__ import annotations

import hashlib
import json
from datetime import date, datetime, time
from decimal import Decimal
from typing import Any

from sqlalchemy import MetaData, Table, inspect, select
from sqlalchemy.engine import Engine


def _canonical(value: Any) -> Any:
    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, bytes):
        return {"$bytes_hex": value.hex()}
    if isinstance(value, Decimal):
        return {"$decimal": str(value)}
    if isinstance(value, datetime):
        return {"$datetime": value.isoformat()}
    if isinstance(value, date):
        return {"$date": value.isoformat()}
    if isinstance(value, time):
        return {"$time": value.isoformat()}
    if isinstance(value, float):
        return {"$float": value.hex()}
    return {"$text": str(value)}


def table_fingerprint(engine: Engine, table_name: str, *, batch_size: int = 1000) -> dict[str, Any]:
    """Return a SHA-256 content fingerprint without retaining all rows."""
    if batch_size < 1:
        raise ValueError("batch_size must be positive")
    inspector = inspect(engine)
    available = {name.casefold(): name for name in inspector.get_table_names()}
    actual_name = available.get(table_name.casefold())
    if actual_name is None:
        raise ValueError("Table was not found")
    metadata = MetaData()
    table = Table(actual_name, metadata, autoload_with=engine)
    columns = sorted(table.columns, key=lambda col: col.name.casefold())
    primary_key = sorted(list(table.primary_key.columns), key=lambda col: col.name.casefold())
    ordering = primary_key or columns
    statement = select(*columns).order_by(*ordering)
    digest = hashlib.sha256()
    count = 0
    with engine.connect() as connection:
        result = connection.execution_options(stream_results=True).execute(statement)
        try:
            while batch := result.fetchmany(batch_size):
                for row in batch:
                    record = {column.name: _canonical(value) for column, value in zip(columns, row, strict=True)}
                    encoded = json.dumps(record, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
                    digest.update(len(encoded).to_bytes(8, "big"))
                    digest.update(encoded)
                    count += 1
        finally:
            result.close()
    return {"table": actual_name, "row_count": count, "sha256": digest.hexdigest()}


def database_fingerprint(engine: Engine, tables: list[str] | None = None, *, batch_size: int = 1000) -> dict[str, Any]:
    selected = tables or sorted(inspect(engine).get_table_names(), key=str.casefold)
    result = {table: table_fingerprint(engine, table, batch_size=batch_size) for table in selected}
    canonical = json.dumps(result, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return {"algorithm": "SHA-256 over length-prefixed canonical JSON rows", "tables": result, "sha256": hashlib.sha256(canonical).hexdigest()}
