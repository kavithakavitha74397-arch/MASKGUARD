"""Regression checks for pre-import synthetic database isolation."""

from __future__ import annotations

import os
import sqlite3
from pathlib import Path


def test_test_process_database_paths_are_synthetic_and_dotenv_disabled(tmp_path):
    assert os.environ.get("PYTHON_DOTENV_DISABLED") == "1"
    assert os.environ.get("MASKGUARD_DATABASE_URL") == ""
    for name, filename in (
        ("MASKGUARD_DATABASE_PATH", "synthetic-organizer.sqlite3"),
        ("MASKGUARD_AUTH_DB_PATH", "synthetic-auth.sqlite3"),
        ("MASKGUARD_AUDIT_DB_PATH", "synthetic-audit.sqlite3"),
    ):
        path = Path(os.environ[name]).resolve()
        assert path.parent == tmp_path.resolve()
        assert path.name == filename


def test_gateway_default_database_is_a_synthetic_temporary_path():
    from security.query_gateway import DEFAULT_DATABASE

    assert DEFAULT_DATABASE.name == "synthetic-organizer.sqlite3"
    assert "maskguard-pytest-" in str(DEFAULT_DATABASE)
    assert "B1_Smart_Data_Masking_PII" not in str(DEFAULT_DATABASE)


def test_default_app_lifespan_uses_only_per_test_synthetic_paths(tmp_path):
    from fastapi.testclient import TestClient

    from api.auth import JWTSettings
    from api.main import create_app

    organizer_path = Path(os.environ["MASKGUARD_DATABASE_PATH"])
    with sqlite3.connect(organizer_path):
        pass

    app = create_app(jwt_settings=JWTSettings("synthetic-isolation-jwt-secret-at-least-32-bytes"))
    with TestClient(app):
        assert app.state.gateway.database_path == str(organizer_path.resolve())
        assert app.state.user_store.database_path.parent == tmp_path.resolve()
        assert app.state.audit_store.database_path.parent == tmp_path.resolve()
