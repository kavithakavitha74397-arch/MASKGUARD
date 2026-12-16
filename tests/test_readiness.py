"""Readiness checks use only synthetic temporary SQLite databases."""

from __future__ import annotations

import sqlite3

from api import readiness
from security.access_policies import COLUMN_CLASSIFICATIONS


def _synthetic_banking_db(path):
    with sqlite3.connect(path) as connection:
        for table, columns in COLUMN_CLASSIFICATIONS.items():
            column_sql = ", ".join(f'"{column}" TEXT' for column in columns)
            connection.execute(f'CREATE TABLE "{table}" ({column_sql})')


def _environment(database, auth, audit):
    return {
        "MASKGUARD_DATABASE_PATH": str(database),
        "MASKGUARD_AUTH_DB_PATH": str(auth),
        "MASKGUARD_AUDIT_DB_PATH": str(audit),
        "MASKGUARD_JWT_SECRET": "synthetic-readiness-jwt-secret-with-enough-bytes",
        "MASKGUARD_TOKENIZATION_KEY": "synthetic-readiness-token-key-with-enough-bytes",
        "MASKGUARD_ENABLE_DEMO_BOOTSTRAP": "false",
    }


def test_readiness_checks_source_in_read_only_mode_without_modifying_it(tmp_path, monkeypatch):
    source = tmp_path / "synthetic-organizer.sqlite3"
    _synthetic_banking_db(source)
    monkeypatch.setattr(readiness, "DEFAULT_DATABASE", source)
    before = (source.stat().st_size, source.stat().st_mtime_ns)
    env = _environment(source, tmp_path / "auth.sqlite3", tmp_path / "audit.sqlite3")

    checks = readiness.inspect_readiness(env)

    assert {check.name: check.status for check in checks} == {
        "jwt_secret": "PASS", "tokenization_key": "PASS",
        "organizer_database_path": "PASS", "organizer_read_only_schema": "PASS",
        "database_separation": "PASS", "application_database_paths": "PASS",
        "demo_account_bootstrap": "WARN",
    }
    assert (source.stat().st_size, source.stat().st_mtime_ns) == before


def test_readiness_rejects_placeholder_secret_and_shared_database_paths(tmp_path, monkeypatch):
    source = tmp_path / "synthetic-organizer.sqlite3"
    _synthetic_banking_db(source)
    monkeypatch.setattr(readiness, "DEFAULT_DATABASE", source)
    env = _environment(source, tmp_path / "shared.sqlite3", tmp_path / "shared.sqlite3")
    env["MASKGUARD_JWT_SECRET"] = "replace-with-random-secret-at-least-32-bytes"

    checks = {check.name: check for check in readiness.inspect_readiness(env)}

    assert checks["jwt_secret"].status == "FAIL"
    assert checks["database_separation"].status == "FAIL"
    assert "replace-with" not in repr(checks["jwt_secret"])


def test_readiness_uses_configured_application_path_defaults(tmp_path, monkeypatch):
    source = tmp_path / "synthetic-organizer.sqlite3"
    _synthetic_banking_db(source)
    monkeypatch.setattr(readiness, "DEFAULT_DATABASE", source)
    env = _environment(source, tmp_path / "ignored-auth.sqlite3", tmp_path / "ignored-audit.sqlite3")
    env.pop("MASKGUARD_AUTH_DB_PATH")
    env.pop("MASKGUARD_AUDIT_DB_PATH")

    checks = {check.name: check for check in readiness.inspect_readiness(env)}

    assert checks["database_separation"].status == "PASS"
    assert checks["application_database_paths"].status == "PASS"


def test_readiness_rejects_auth_or_audit_path_shared_with_sqlite_source(tmp_path, monkeypatch):
    source = tmp_path / "synthetic-organizer.sqlite3"
    _synthetic_banking_db(source)
    monkeypatch.setattr(readiness, "DEFAULT_DATABASE", source)

    for auth, audit in ((source, tmp_path / "audit.sqlite3"), (tmp_path / "auth.sqlite3", source)):
        checks = {check.name: check for check in readiness.inspect_readiness(_environment(source, auth, audit))}
        assert checks["database_separation"].status == "FAIL"


def test_readiness_postgres_mode_still_requires_separate_application_paths(tmp_path):
    env = _environment(tmp_path / "unused.sqlite3", tmp_path / "same.sqlite3", tmp_path / "same.sqlite3")
    env["MASKGUARD_DATABASE_URL"] = "postgresql+psycopg://reader:synthetic@localhost/banking"

    checks = {check.name: check for check in readiness.inspect_readiness(env)}

    assert checks["database_separation"].status == "FAIL"
