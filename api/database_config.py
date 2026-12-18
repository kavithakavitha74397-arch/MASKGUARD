"""Resolve the organizer database URL without exposing secret values."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Mapping

from sqlalchemy.engine import URL, make_url


def secret_from_environment(
    value_name: str,
    file_name: str,
    env: Mapping[str, str] | None = None,
) -> str | None:
    """Read a secret directly or from a mounted file without exposing it.

    Configuring both sources is rejected to avoid ambiguous credentials and
    accidental fallback. Errors omit both secret values and file contents.
    """
    values = os.environ if env is None else env
    direct = (values.get(value_name) or "").strip()
    secret_file = (values.get(file_name) or "").strip()
    if direct and secret_file:
        raise ValueError(f"Configure only one source for {value_name}")
    if direct:
        return direct
    if not secret_file:
        return None
    try:
        path = Path(secret_file).expanduser()
        if not path.is_file():
            raise OSError
        value = path.read_text(encoding="utf-8").strip()
    except (OSError, UnicodeError):
        raise ValueError(f"{value_name} secret file is unavailable") from None
    if not value:
        raise ValueError(f"{value_name} secret file is empty")
    return value


def database_url_from_environment(env: Mapping[str, str] | None = None) -> str | None:
    """Build a validated PostgreSQL URL from a URL or discrete components.

    Components are useful with hosted variable references and credentials that
    contain URL-reserved characters. SQLAlchemy URL.create handles escaping.
    """
    values = os.environ if env is None else env
    url = secret_from_environment("MASKGUARD_DATABASE_URL", "MASKGUARD_DATABASE_URL_FILE", values)
    component_names = (
        "MASKGUARD_DATABASE_HOST", "MASKGUARD_DATABASE_PORT",
        "MASKGUARD_DATABASE_NAME", "MASKGUARD_DATABASE_USER",
        "MASKGUARD_DATABASE_PASSWORD",
    )
    configured = [bool((values.get(name) or "").strip()) for name in component_names]
    if url and any(configured):
        raise ValueError("Configure either MASKGUARD_DATABASE_URL or the complete database component set")
    if url:
        try:
            parsed = make_url(url)
        except Exception:
            raise ValueError("MASKGUARD_DATABASE_URL is not a valid database URL") from None
        if parsed.drivername not in {"postgres", "postgresql", "postgresql+psycopg"}:
            raise ValueError("MASKGUARD_DATABASE_URL must use PostgreSQL")
        if not parsed.host or not parsed.database or not parsed.username or parsed.password is None:
            raise ValueError("MASKGUARD_DATABASE_URL must include username, password, host, and database")
        if parsed.port is not None and not 1 <= parsed.port <= 65535:
            raise ValueError("MASKGUARD_DATABASE_URL port must be between 1 and 65535")
        return url
    if not any(configured):
        return None
    if not all(configured):
        raise ValueError("Configure all database components: host, port, name, user, and password")
    try:
        port = int(values["MASKGUARD_DATABASE_PORT"].strip())
    except (TypeError, ValueError):
        raise ValueError("MASKGUARD_DATABASE_PORT must be an integer") from None
    if not 1 <= port <= 65535:
        raise ValueError("MASKGUARD_DATABASE_PORT must be between 1 and 65535")
    try:
        return URL.create(
            "postgresql+psycopg",
            username=values["MASKGUARD_DATABASE_USER"].strip(),
            password=values["MASKGUARD_DATABASE_PASSWORD"],
            host=values["MASKGUARD_DATABASE_HOST"].strip(),
            port=port,
            database=values["MASKGUARD_DATABASE_NAME"].strip(),
        ).render_as_string(hide_password=False)
    except Exception:
        raise ValueError("Database components are invalid") from None


def banking_backend_from_environment(env: Mapping[str, str] | None = None) -> str:
    """Resolve the explicitly selected banking backend without fallback."""
    values = os.environ if env is None else env
    selected = (values.get("MASKGUARD_BANKING_BACKEND") or "").strip().casefold()
    if selected not in {"", "sqlite", "postgresql"}:
        raise ValueError("MASKGUARD_BANKING_BACKEND must be sqlite or postgresql")
    url = database_url_from_environment(values)
    if selected == "postgresql" and url is None:
        raise ValueError("PostgreSQL backend selected but database configuration is empty")
    if selected == "sqlite" and url is not None:
        raise ValueError("SQLite backend selected while PostgreSQL database configuration is present")
    if selected:
        return selected
    return "postgresql" if url is not None else "sqlite"
