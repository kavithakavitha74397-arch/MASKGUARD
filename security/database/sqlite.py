"""SQLite engine creation and connection safeguards for the query gateway."""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from sqlalchemy import create_engine
from sqlalchemy.engine import Engine, URL


_SAFE_SQLITE_ACTIONS = {
    getattr(sqlite3, name)
    for name in ("SQLITE_SELECT", "SQLITE_READ", "SQLITE_FUNCTION")
    if hasattr(sqlite3, name)
}
_SAFE_SQLITE_FUNCTIONS = {
    "abs", "avg", "coalesce", "count", "date", "datetime", "group_concat", "hex",
    "ifnull", "instr", "julianday", "length", "like", "likely", "likelihood",
    "lower", "ltrim", "max", "min", "nullif", "printf", "quote", "replace",
    "round", "rtrim", "strftime", "substr", "substring", "sum", "time", "total",
    "trim", "typeof", "unicode", "unlikely", "upper", "json", "json_array",
    "json_array_length", "json_extract", "json_insert", "json_object", "json_patch",
    "json_remove", "json_replace", "json_type", "json_valid",
}


@dataclass
class _SQLiteQueryState:
    previous_length_limit: int | None = None
    length_limit_captured: bool = False
    length_limit_restored: bool = False


class SQLiteBackend:
    """SQLite adapter preserving URI read-only, query_only, and authorizer controls."""

    dialect_name = "sqlite"
    sqlglot_dialect = "sqlite"

    def create_engine(self, database: str) -> Engine:
        resolved = Path(database).resolve()
        url = URL.create(
            "sqlite+pysqlite",
            database=f"file:{resolved.as_posix()}",
            query={"mode": "ro", "uri": "true"},
        )
        return create_engine(url, connect_args={"check_same_thread": False})

    @staticmethod
    def configure_read_only(connection: sqlite3.Connection) -> None:
        connection.execute("PRAGMA query_only = ON")

    @staticmethod
    def new_query_state() -> _SQLiteQueryState:
        return _SQLiteQueryState()

    @staticmethod
    def configure_result_limit(
        connection: sqlite3.Connection,
        max_result_bytes: int,
        state: _SQLiteQueryState,
    ) -> None:
        if not hasattr(connection, "getlimit") or not hasattr(connection, "setlimit"):
            raise RuntimeError("SQLite result-length limits are unavailable")
        if not hasattr(sqlite3, "SQLITE_LIMIT_LENGTH"):
            raise RuntimeError("SQLite result-length limits are unavailable")

        state.previous_length_limit = connection.getlimit(sqlite3.SQLITE_LIMIT_LENGTH)
        state.length_limit_captured = True
        connection.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, max_result_bytes)
        if connection.getlimit(sqlite3.SQLITE_LIMIT_LENGTH) > max_result_bytes:
            raise RuntimeError("SQLite result-length limit could not be enforced")

    @staticmethod
    def install_query_guards(
        connection: sqlite3.Connection,
        progress_handler: Callable[[], int],
        state: _SQLiteQueryState,
    ) -> None:
        connection.set_authorizer(SQLiteBackend.sqlite_authorizer)
        connection.set_progress_handler(progress_handler, 1000)

    @staticmethod
    def clear_query_guards(connection: sqlite3.Connection, state: _SQLiteQueryState) -> None:
        failures: list[BaseException] = []
        # Clear both hooks even if installation raised before its state flags
        # were updated; these SQLite calls are safe when no hook is installed.
        for cleanup in (
            lambda: connection.set_progress_handler(None, 0),
            lambda: connection.set_authorizer(None),
        ):
            try:
                cleanup()
            except BaseException as error:
                failures.append(error)

        if state.length_limit_captured and not state.length_limit_restored:
            try:
                if not hasattr(connection, "setlimit") or not hasattr(sqlite3, "SQLITE_LIMIT_LENGTH"):
                    raise RuntimeError("SQLite result-length limit could not be restored")
                if state.previous_length_limit is None:
                    raise RuntimeError("SQLite result-length limit snapshot is missing")
                connection.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, state.previous_length_limit)
                if connection.getlimit(sqlite3.SQLITE_LIMIT_LENGTH) != state.previous_length_limit:
                    raise RuntimeError("SQLite result-length limit could not be restored")
                state.length_limit_restored = True
            except BaseException as error:
                failures.append(error)

        if failures:
            raise RuntimeError("SQLite query guard cleanup failed") from failures[0]

    @staticmethod
    def sqlite_authorizer(
        action: int,
        arg1: str | None,
        arg2: str | None,
        database: str | None,
        source: str | None,
    ) -> int:
        if action not in _SAFE_SQLITE_ACTIONS:
            return sqlite3.SQLITE_DENY
        if action == sqlite3.SQLITE_FUNCTION:
            function_name = (arg2 or arg1 or "").casefold()
            if function_name not in _SAFE_SQLITE_FUNCTIONS:
                return sqlite3.SQLITE_DENY
        return sqlite3.SQLITE_OK
