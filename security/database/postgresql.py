"""PostgreSQL adapter for MASKGUARD's read-only query gateway.

The adapter deliberately assumes the configured database login is a dedicated
SELECT-only role. Transaction-level read-only mode and local statement limits
are defense in depth, not a replacement for database GRANTs.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable

from sqlalchemy import create_engine
from sqlalchemy.engine import Engine, make_url


@dataclass
class _PostgreSQLQueryState:
    statement_timeout_configured: bool = False
    lock_timeout_configured: bool = False


class PostgreSQLBackend:
    """SQLAlchemy/psycopg PostgreSQL backend with transaction safeguards."""

    dialect_name = "postgresql"
    sqlglot_dialect = "postgres"
    allowed_functions = frozenset({
        "abs", "avg", "coalesce", "count", "length", "lower", "ltrim",
        "max", "min", "nullif", "replace", "round", "rtrim", "substr",
        "substring", "sum", "trim",
        "upper",
    })

    def __init__(self, *, timeout_seconds: float = 2.0, lock_timeout_ms: int = 500) -> None:
        if timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")
        if lock_timeout_ms < 1:
            raise ValueError("lock_timeout_ms must be positive")
        self.timeout_seconds = float(timeout_seconds)
        self.lock_timeout_ms = int(lock_timeout_ms)

    def create_engine(self, database: str) -> Engine:
        """Create an engine using psycopg 3 and pre-ping stale connections."""
        url = make_url(database)
        if url.drivername in {"postgres", "postgresql"}:
            url = url.set(drivername="postgresql+psycopg")
        if url.drivername != "postgresql+psycopg":
            raise ValueError("PostgreSQL backend requires a postgresql+psycopg URL")
        if not url.username or not url.password or not url.host or not url.database:
            raise ValueError("PostgreSQL URL must include credentials, host, and database")
        return create_engine(
            url,
            pool_pre_ping=True,
            pool_recycle=1800,
            connect_args={"connect_timeout": 5},
        )

    @staticmethod
    def _execute(raw: Any, statement: str, parameters: tuple[Any, ...] = ()) -> None:
        with raw.cursor() as cursor:
            cursor.execute(statement, parameters)

    def configure_read_only(self, connection: Any) -> None:
        """Make the current transaction read-only before any application query."""
        self._execute(connection, "SET TRANSACTION READ ONLY")

    @staticmethod
    def new_query_state() -> _PostgreSQLQueryState:
        return _PostgreSQLQueryState()

    @staticmethod
    def configure_result_limit(connection: Any, max_result_bytes: int, state: _PostgreSQLQueryState) -> None:
        # PostgreSQL has no per-result byte cap equivalent to SQLite's
        # SQLITE_LIMIT_LENGTH. The gateway enforces aggregate bytes while
        # consuming rows, and deployments must use the dedicated read-only role.
        if max_result_bytes < 1:
            raise ValueError("max_result_bytes must be positive")

    def install_query_guards(
        self,
        connection: Any,
        progress_handler: Callable[[], int],
        state: _PostgreSQLQueryState,
    ) -> None:
        # set_config(..., true) is transaction-local and parameterized. The
        # driver-side statement_timeout interrupts long-running server queries.
        timeout_ms = max(1, int(self.timeout_seconds * 1000))
        self._execute(connection, "SELECT set_config('statement_timeout', %s, true)", (f"{timeout_ms}ms",))
        state.statement_timeout_configured = True
        self._execute(connection, "SELECT set_config('lock_timeout', %s, true)", (f"{self.lock_timeout_ms}ms",))
        state.lock_timeout_configured = True

    @staticmethod
    def is_timeout_error(error: BaseException) -> bool:
        """Recognize PostgreSQL's query-canceled SQLSTATE for statement timeout."""
        return getattr(error, "sqlstate", None) in {"57014", "55P03"}

    @staticmethod
    def clear_query_guards(connection: Any, state: _PostgreSQLQueryState) -> None:
        # PostgreSQL SET LOCAL values and read-only mode are transaction-local.
        # Do not issue RESET here: after a statement timeout PostgreSQL marks
        # the transaction aborted, so RESET would itself fail. SQLAlchemy's
        # connection context rolls back before returning the pooled connection,
        # which clears every local setting. SUCCESS is audited only after that
        # context has exited.
        return None
