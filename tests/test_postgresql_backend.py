"""PostgreSQL adapter tests; live tests require a local loaded organizer DB."""

from __future__ import annotations

import os

import pytest

from security.database import PostgreSQLBackend


class _FakeCursor:
    def __init__(self, statements):
        self.statements = statements

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def execute(self, statement, parameters=()):
        self.statements.append((statement, parameters))


class _FakeRawConnection:
    def __init__(self):
        self.statements = []

    def cursor(self):
        return _FakeCursor(self.statements)


def test_postgresql_backend_enforces_transaction_read_only_and_local_timeouts():
    backend = PostgreSQLBackend(timeout_seconds=1.25, lock_timeout_ms=300)
    raw = _FakeRawConnection()
    state = backend.new_query_state()

    backend.configure_read_only(raw)
    backend.configure_result_limit(raw, 4096, state)
    backend.install_query_guards(raw, lambda: 0, state)
    backend.clear_query_guards(raw, state)

    statements = [statement for statement, _parameters in raw.statements]
    assert statements[0] == "SET TRANSACTION READ ONLY"
    assert "SELECT set_config('statement_timeout', %s, true)" in statements
    assert "SELECT set_config('lock_timeout', %s, true)" in statements
    assert "RESET statement_timeout" not in statements
    assert "RESET lock_timeout" not in statements
    assert raw.statements[1][1] == ("1250ms",)
    assert raw.statements[2][1] == ("300ms",)
    # Local settings are cleared by SQLAlchemy's rollback on connection exit.
    assert state.statement_timeout_configured is True
    assert state.lock_timeout_configured is True


def test_postgresql_backend_recognizes_statement_timeout_sqlstate():
    class _TimeoutError(Exception):
        sqlstate = "57014"

    class _OtherDatabaseError(Exception):
        sqlstate = "23505"

    assert PostgreSQLBackend.is_timeout_error(_TimeoutError()) is True
    assert PostgreSQLBackend.is_timeout_error(_OtherDatabaseError()) is False

    class _LockTimeoutError(Exception):
        sqlstate = "55P03"

    assert PostgreSQLBackend.is_timeout_error(_LockTimeoutError()) is True


@pytest.mark.skipif(
    not os.environ.get("MASKGUARD_TEST_POSTGRES_URL"),
    reason="Set MASKGUARD_TEST_POSTGRES_URL to the local PostgreSQL reader URL to run live integration checks.",
)
def test_postgresql_live_gateway_masks_results_and_keeps_transaction_read_only():
    from sqlalchemy import text
    from sqlalchemy.engine import make_url

    from security.query_gateway import GatewayError, SQLQueryGateway

    url = os.environ["MASKGUARD_TEST_POSTGRES_URL"]
    parsed_url = make_url(url)
    assert parsed_url.username == "maskguard_app"
    assert parsed_url.database == "maskguard"
    backend = PostgreSQLBackend(timeout_seconds=3.0)
    engine = backend.create_engine(url)
    gateway = SQLQueryGateway(
        engine=engine,
        backend=backend,
        timeout_seconds=3.0,
        tokenization_secret="synthetic-postgresql-integration-key-32-bytes",
    )
    try:
        with engine.connect() as connection:
            identity = connection.execute(
                text("SELECT current_user, session_user, current_database(), current_setting('is_superuser')")
            ).one()
        assert identity[0] == identity[1] == "maskguard_app"
        assert identity[2] == "maskguard"
        assert identity[3] == "off"

        result = gateway.execute(
            "SELECT emailid FROM customers LIMIT 2",
            "SUPPORT_AGENT",
            user_identifier="postgres-integration-test",
        )
        assert result.rows
        assert result.masking_actions_by_column["emailid"] == "EMAIL"
        assert all(
            row["emailid"] is None or "*" in str(row["emailid"]) or row["emailid"] == "[REDACTED]"
            for row in result.rows
        )

        financial = gateway.execute(
            "SELECT curr_bal FROM accounts LIMIT 2",
            "ADMIN",
            user_identifier="postgres-integration-test",
        )
        assert financial.rows
        assert all(row["curr_bal"] == "[REDACTED]" for row in financial.rows)
        assert financial.masking_actions_by_column["curr_bal"] == "REDACT"

        with pytest.raises(GatewayError) as denied:
            gateway.execute(
                "SELECT ticket_id FROM support_tickets LIMIT 1",
                "SUPPORT_AGENT",
                user_identifier="postgres-integration-test",
            )
        assert denied.value.code == "TABLE_ACCESS_DENIED"

        # The gateway rejects this AST before issuing a database statement;
        # no write SQL is sent to the existing database.
        with pytest.raises(GatewayError) as rejected_write:
            gateway.execute(
                "UPDATE customers SET cust_nm = cust_nm WHERE 1 = 0",
                "ADMIN",
                user_identifier="postgres-integration-test",
            )
        assert rejected_write.value.code == "NOT_A_SELECT"

        with engine.connect() as connection:
            transaction = connection.begin()
            try:
                raw = connection.connection.driver_connection
                state = backend.new_query_state()
                backend.configure_read_only(raw)
                backend.install_query_guards(raw, lambda: 0, state)
                assert connection.exec_driver_sql("SHOW transaction_read_only").scalar_one() == "on"
                timeout_checks = connection.execute(text(
                    "SELECT current_setting('statement_timeout')::interval = interval '3 seconds', "
                    "current_setting('lock_timeout')::interval = interval '500 milliseconds'"
                )).one()
                assert timeout_checks == (True, True)
            finally:
                transaction.rollback()
    finally:
        gateway.close()
        engine.dispose()
