"""Resolve the organizer database URL without exposing secret values."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Mapping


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
    """Read the database URL directly or from its mounted secret file."""
    return secret_from_environment("MASKGUARD_DATABASE_URL", "MASKGUARD_DATABASE_URL_FILE", env)
