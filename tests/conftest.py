"""Establish synthetic database configuration before test imports."""

from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

import pytest


# Test modules import api.main during collection. Set every database override
# before those imports, and disable dotenv before importing application modules.
_EARLY_APPLICATION_MODULES = {"api.main", "api.user_store", "api.auth", "api.readiness"}
_already_imported = _EARLY_APPLICATION_MODULES.intersection(sys.modules)
if _already_imported:
    raise RuntimeError("MASKGUARD application modules loaded before test isolation")

os.environ["PYTHON_DOTENV_DISABLED"] = "1"
_TEST_ROOT = Path(tempfile.mkdtemp(prefix=f"maskguard-pytest-{os.getpid()}-")).resolve()
os.environ["MASKGUARD_DATABASE_PATH"] = str(_TEST_ROOT / "synthetic-organizer.sqlite3")
os.environ["MASKGUARD_DATABASE_URL"] = ""
os.environ["MASKGUARD_AUTH_DB_PATH"] = str(_TEST_ROOT / "synthetic-auth.sqlite3")
os.environ["MASKGUARD_AUDIT_DB_PATH"] = str(_TEST_ROOT / "synthetic-audit.sqlite3")
os.environ["MASKGUARD_JWT_SECRET"] = "synthetic-pytest-jwt-secret-at-least-32-bytes"
os.environ["MASKGUARD_TOKENIZATION_KEY"] = "synthetic-pytest-tokenization-key-at-least-32-bytes"
os.environ["MASKGUARD_ENABLE_DEMO_BOOTSTRAP"] = "false"
os.environ["MASKGUARD_ENV"] = "test"

# api.main imports this constant into its protected-path list. Replace it
# before api.main is imported so even path-separation checks remain synthetic.
import security.query_gateway as _query_gateway  # noqa: E402

_query_gateway.DEFAULT_DATABASE = _TEST_ROOT / "synthetic-organizer.sqlite3"


@pytest.fixture(autouse=True)
def replace_organizer_default_for_tests(monkeypatch, tmp_path):
    """Keep each test's API path checks within its own temporary directory."""
    import api.main

    monkeypatch.setenv("MASKGUARD_DATABASE_PATH", str(tmp_path / "synthetic-organizer.sqlite3"))
    monkeypatch.setenv("MASKGUARD_DATABASE_URL", "")
    monkeypatch.setenv("MASKGUARD_AUTH_DB_PATH", str(tmp_path / "synthetic-auth.sqlite3"))
    monkeypatch.setenv("MASKGUARD_AUDIT_DB_PATH", str(tmp_path / "synthetic-audit.sqlite3"))
    monkeypatch.setattr(api.main, "DEFAULT_DATABASE", tmp_path / "synthetic-organizer.sqlite3")
