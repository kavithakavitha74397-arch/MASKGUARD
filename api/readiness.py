"""Non-destructive local readiness checks for a MASKGUARD demo."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping

from dotenv import load_dotenv
from api.database_config import banking_backend_from_environment, database_url_from_environment, secret_from_environment
from sqlalchemy import inspect

load_dotenv()

from security.access_policies import COLUMN_CLASSIFICATIONS
from security.query_gateway import DEFAULT_DATABASE
from security.scanner import create_read_only_engine
from security.database import PostgreSQLBackend


@dataclass(frozen=True)
class ReadinessCheck:
    name: str
    status: str
    detail: str


def _is_placeholder(value: str | None) -> bool:
    if not value:
        return True
    lowered = value.strip().lower()
    return any(marker in lowered for marker in ("replace-with", "placeholder", "your-secret"))


def _resolve(value: str | None, default: str | Path) -> Path:
    return Path(value or default).expanduser().resolve()


def _same_path(left: Path, right: Path) -> bool:
    if left == right:
        return True
    try:
        return left.exists() and right.exists() and os.path.samefile(left, right)
    except OSError:
        return False


def _storage_target_available(path: Path) -> bool:
    if path.exists():
        return path.is_file() and os.access(path, os.W_OK)
    return path.parent.is_dir() and os.access(path.parent, os.W_OK)


def inspect_readiness(environ: Mapping[str, str] | None = None) -> list[ReadinessCheck]:
    """Return safe checks without creating, writing, or reading banking rows."""
    env = os.environ if environ is None else environ
    checks: list[ReadinessCheck] = []

    try:
        jwt_secret = secret_from_environment("MASKGUARD_JWT_SECRET", "MASKGUARD_JWT_SECRET_FILE", env)
    except ValueError:
        jwt_secret = None
    jwt_ok = bool(jwt_secret and len(jwt_secret.encode("utf-8")) >= 32 and not _is_placeholder(jwt_secret))
    checks.append(ReadinessCheck(
        "jwt_secret", "PASS" if jwt_ok else "FAIL",
        "Configured secret meets minimum length." if jwt_ok else "Set a unique JWT secret of at least 32 bytes; its value is never displayed.",
    ))

    try:
        token_key = secret_from_environment("MASKGUARD_TOKENIZATION_KEY", "MASKGUARD_TOKENIZATION_KEY_FILE", env)
    except ValueError:
        token_key = None
    token_ok = bool(token_key and len(token_key.encode("utf-8")) >= 32 and not _is_placeholder(token_key))
    checks.append(ReadinessCheck(
        "tokenization_key", "PASS" if token_ok else "WARN",
        "Tokenization is configured." if token_ok else "Tokenized fields will fail closed to redaction until a unique key of at least 32 bytes is configured.",
    ))

    database_url_error = False
    try:
        selected_backend = banking_backend_from_environment(env)
        database_url = database_url_from_environment(env) if selected_backend == "postgresql" else None
    except ValueError as exc:
        checks.append(ReadinessCheck("database_url", "FAIL", str(exc)))
        database_url_error = True
        database_url = None
    database_path = _resolve(env.get("MASKGUARD_DATABASE_PATH"), DEFAULT_DATABASE)
    auth_path = _resolve(env.get("MASKGUARD_AUTH_DB_PATH"), "./maskguard_auth.sqlite3")
    audit_path = _resolve(env.get("MASKGUARD_AUDIT_DB_PATH"), "./maskguard_audit.sqlite3")
    organizer_path = DEFAULT_DATABASE.resolve()
    engine = None
    schema_ok = False
    if database_url:
        database_configured = True
        try:
            backend = PostgreSQLBackend()
            engine = backend.create_engine(database_url)
            with engine.connect() as connection:
                raw = connection.connection.driver_connection
                backend.configure_read_only(raw)
                inspector = inspect(connection)
                actual_columns = {
                    table.casefold(): {column["name"].casefold() for column in inspector.get_columns(table)}
                    for table in inspector.get_table_names()
                }
                expected_columns = {table: set(columns) for table, columns in COLUMN_CLASSIFICATIONS.items()}
                schema_ok = actual_columns == expected_columns
        except Exception:
            schema_ok = False
        finally:
            if engine is not None:
                engine.dispose()
    elif not database_url_error:
        database_configured = database_path == organizer_path and database_path.is_file()
        if database_configured:
            try:
                engine = create_read_only_engine(str(database_path))
                actual_columns = {
                    table.casefold(): {column["name"].casefold() for column in inspect(engine).get_columns(table)}
                    for table in inspect(engine).get_table_names()
                }
                expected_columns = {table: set(columns) for table, columns in COLUMN_CLASSIFICATIONS.items()}
                schema_ok = actual_columns == expected_columns
            except Exception:
                schema_ok = False
            finally:
                if engine is not None:
                    engine.dispose()
    else:
        database_configured = False
    checks.append(ReadinessCheck(
        "organizer_database_path",
        "PASS" if database_configured else "FAIL",
        "A PostgreSQL URL is configured for the organizer schema." if database_url and database_configured
        else "Configured path resolves to the packaged organizer database." if database_configured
        else "Set MASKGUARD_DATABASE_URL to a PostgreSQL database or MASKGUARD_DATABASE_PATH to the packaged SQLite database.",
    ))
    checks.append(ReadinessCheck(
        "organizer_read_only_schema",
        "PASS" if schema_ok else "FAIL",
        "Opened the configured database and verified all nine organizer tables and their columns without writing data."
        if schema_ok else "Could not verify the expected organizer schema using a read-only connection.",
    ))

    paths_separate = (
        not _same_path(auth_path, audit_path)
        and (database_url or not _same_path(auth_path, database_path))
        and (database_url or not _same_path(audit_path, database_path))
    )
    checks.append(ReadinessCheck(
        "database_separation", "PASS" if paths_separate else "FAIL",
        "Authentication and audit paths are separate from each other and the organizer database."
        if paths_separate else "Authentication, audit, and organizer paths must all be distinct.",
    ))
    targets_available = _storage_target_available(auth_path) and _storage_target_available(audit_path)
    checks.append(ReadinessCheck(
        "application_database_paths", "PASS" if targets_available else "FAIL",
        "Authentication and audit targets are files or can be created in their configured parent directories."
        if targets_available else "Authentication and audit targets must be writable files or have writable existing parent directories.",
    ))

    bootstrap_enabled = env.get("MASKGUARD_ENABLE_DEMO_BOOTSTRAP", "false").lower() == "true"
    if bootstrap_enabled:
        password_names = (
            "MASKGUARD_DEMO_ADMIN_PASSWORD", "MASKGUARD_DEMO_SUPPORT_AGENT_PASSWORD",
            "MASKGUARD_DEMO_ANALYST_PASSWORD", "MASKGUARD_DEMO_AUDITOR_PASSWORD",
        )
        passwords = [env.get(name, "") for name in password_names]
        passwords_ok = (
            all(len(password) >= 12 and not _is_placeholder(password) for password in passwords)
            and len(set(passwords)) == len(password_names)
        )
        checks.append(ReadinessCheck(
            "demo_account_bootstrap", "PASS" if passwords_ok else "FAIL",
            "All four development account passwords are configured." if passwords_ok
            else "Bootstrap is enabled but one or more required passwords are missing or too short; values are never displayed.",
        ))
    else:
        checks.append(ReadinessCheck(
            "demo_account_bootstrap", "WARN",
            "Bootstrap is disabled; confirm that accounts for all four roles already exist.",
        ))

    return checks


def main() -> int:
    checks = inspect_readiness()
    for check in checks:
        print(f"[{check.status}] {check.name}: {check.detail}")
    return 1 if any(check.status == "FAIL" for check in checks) else 0


if __name__ == "__main__":
    raise SystemExit(main())
