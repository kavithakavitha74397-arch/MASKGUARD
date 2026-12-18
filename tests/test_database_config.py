from pathlib import Path

import pytest
from sqlalchemy.engine import make_url

from api.database_config import banking_backend_from_environment, database_url_from_environment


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


def test_database_components_build_url_with_reserved_password_characters():
    env = {
        "MASKGUARD_DATABASE_HOST": "db.example.test",
        "MASKGUARD_DATABASE_PORT": "5432",
        "MASKGUARD_DATABASE_NAME": "maskguard",
        "MASKGUARD_DATABASE_USER": "reader",
        "MASKGUARD_DATABASE_PASSWORD": "fictional@secret:/?#%",
    }
    result = database_url_from_environment(env)
    parsed = make_url(result)
    assert parsed.password == env["MASKGUARD_DATABASE_PASSWORD"]
    assert parsed.host == env["MASKGUARD_DATABASE_HOST"]
    assert parsed.port == 5432
    assert parsed.database == "maskguard"


@pytest.mark.parametrize("env, message", [
    ({"MASKGUARD_DATABASE_HOST": "db", "MASKGUARD_DATABASE_PORT": "5432"}, "all database components"),
    ({"MASKGUARD_DATABASE_HOST": "db", "MASKGUARD_DATABASE_PORT": "", "MASKGUARD_DATABASE_NAME": "n", "MASKGUARD_DATABASE_USER": "u", "MASKGUARD_DATABASE_PASSWORD": "p"}, "all database components"),
    ({"MASKGUARD_DATABASE_HOST": "db", "MASKGUARD_DATABASE_PORT": "not-a-port", "MASKGUARD_DATABASE_NAME": "n", "MASKGUARD_DATABASE_USER": "u", "MASKGUARD_DATABASE_PASSWORD": "p"}, "PORT must be an integer"),
])
def test_partial_component_configuration_fails_without_secret_echo(env, message):
    with pytest.raises(ValueError, match=message) as error:
        database_url_from_environment(env)
    assert "fictional" not in str(error.value)


def test_invalid_component_port_is_reported_safely():
    env = {
        "MASKGUARD_DATABASE_HOST": "db.example.test", "MASKGUARD_DATABASE_PORT": "bad",
        "MASKGUARD_DATABASE_NAME": "maskguard", "MASKGUARD_DATABASE_USER": "reader",
        "MASKGUARD_DATABASE_PASSWORD": "fictional-secret",
    }
    with pytest.raises(ValueError, match="PORT must be an integer") as error:
        database_url_from_environment(env)
    assert "fictional-secret" not in str(error.value)


def test_url_validation_rejects_missing_host_or_database_without_echoing_password():
    for url in (
        "postgresql://reader:fictional-secret@/maskguard",
        "postgresql://reader:fictional-secret@db.example.test/",
    ):
        with pytest.raises(ValueError, match="include username, password, host, and database") as error:
            database_url_from_environment({"MASKGUARD_DATABASE_URL": url})
        assert "fictional-secret" not in str(error.value)


def test_url_validation_rejects_invalid_port_without_echoing_password():
    with pytest.raises(ValueError, match="not a valid database URL") as error:
        database_url_from_environment({"MASKGUARD_DATABASE_URL": "postgresql://reader:fictional-secret@db.example.test:/maskguard"})
    assert "fictional-secret" not in str(error.value)


def test_explicit_postgresql_selection_fails_closed_when_reference_is_empty():
    with pytest.raises(ValueError, match="selected but database configuration is empty"):
        banking_backend_from_environment({"MASKGUARD_BANKING_BACKEND": "postgresql", "MASKGUARD_DATABASE_URL": ""})


def test_explicit_backend_selection_is_validated_and_cannot_silently_switch():
    assert banking_backend_from_environment({"MASKGUARD_BANKING_BACKEND": "sqlite"}) == "sqlite"
    with pytest.raises(ValueError, match="must be sqlite or postgresql"):
        banking_backend_from_environment({"MASKGUARD_BANKING_BACKEND": "mysql"})
    with pytest.raises(ValueError, match="SQLite backend selected while PostgreSQL"):
        banking_backend_from_environment({"MASKGUARD_BANKING_BACKEND": "sqlite", "MASKGUARD_DATABASE_URL": TEST_URL})
