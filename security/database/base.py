"""Minimal contract for read-only query database backends."""

from __future__ import annotations

from typing import Any, Callable, Protocol

from sqlalchemy.engine import Engine


class DatabaseBackend(Protocol):
    """Engine creation and connection safeguards required by the gateway."""

    dialect_name: str

    def create_engine(self, database: str) -> Engine:
        """Create an engine using the backend's safe connection settings."""

    def configure_read_only(self, connection: Any) -> None:
        """Enable backend-level read-only protection on a raw DB connection."""

    def new_query_state(self) -> Any:
        """Create state used to restore connection-local query protections."""

    def configure_result_limit(self, connection: Any, max_result_bytes: int, state: Any) -> None:
        """Apply backend-native result limits and record restoration state."""

    def install_query_guards(self, connection: Any, progress_handler: Callable[[], int], state: Any) -> None:
        """Install backend-specific statement/function and timeout guards."""

    def clear_query_guards(self, connection: Any, state: Any) -> None:
        """Remove temporary guards and restore connection state."""
