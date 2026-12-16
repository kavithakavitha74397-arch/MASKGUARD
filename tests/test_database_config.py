from pathlib import Path

import pytest

from api.database_config import database_url_from_environment


TEST_URL = "postgresql+psycopg://placeholder-user:placeholder-secret@127.0.0.1:55433/maskguard"


def test_database_url_can_be_read_from_secret_file(tmp_path: Path):
    secret_file = tmp_path / "database-url"
    secret_file.write_text(f" {TEST_URL}\n", encoding="utf-8")

    assert database_url_from_environment({"MASKGUARD_DATABASE_URL_FILE": str(secret_file)}) == TEST_URL


def test_database_url_direct_environment_setting_remains_supported():
    assert database_url_from_environment({"MASKGUARD_DATABASE_URL": TEST_URL}) == TEST_URL


def test_database_url_sources_cannot_be_ambiguous(tmp_path: Path):
    secret_file = tmp_path / "database-url"
    secret_file.write_text(TEST_URL, encoding="utf-8")

    with pytest.raises(ValueError, match="only one source for MASKGUARD_DATABASE_URL"):
        database_url_from_environment({
            "MASKGUARD_DATABASE_URL": TEST_URL,
            "MASKGUARD_DATABASE_URL_FILE": str(secret_file),
        })


def test_database_url_secret_file_errors_do_not_disclose_contents(tmp_path: Path):
    secret_file = tmp_path / "empty-url"
    secret_file.write_text("", encoding="utf-8")

    with pytest.raises(ValueError, match="secret file is empty") as exc_info:
        database_url_from_environment({"MASKGUARD_DATABASE_URL_FILE": str(secret_file)})
    assert TEST_URL not in str(exc_info.value)


def test_missing_database_url_secret_file_fails_closed():
    with pytest.raises(ValueError, match="secret file is unavailable"):
        database_url_from_environment({"MASKGUARD_DATABASE_URL_FILE": "missing-secret-file"})
