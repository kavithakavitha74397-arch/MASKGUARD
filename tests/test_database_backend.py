"""SQLite backend regression tests use disposable synthetic databases only."""

from __future__ import annotations

import sqlite3
from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine

from security.database import SQLiteBackend
from security.query_gateway import GatewayError, SQLQueryGateway


FINDINGS = {
    "customers.customer_id": ("PII_HIGH",),
    "customers.cust_nm": ("PII_HIGH",),
    "customers.emailid": ("PII_HIGH",),
}
TOKEN_KEY = "synthetic-backend-test-key-at-least-32-bytes"


def _make_gateway(
    tmp_path,
    *,
    max_rows=500,
    max_result_bytes=2_000_000,
    timeout_seconds=2.0,
    row_count=3,
    email_length=20,
    audit_store=None,
):
    path = tmp_path / "synthetic-gateway.sqlite3"
    with sqlite3.connect(path) as setup:
        setup.execute("CREATE TABLE customers (customer_id TEXT, cust_nm TEXT, emailid TEXT)")
        setup.execute("CREATE TABLE numbers (value INTEGER)")
        setup.executemany(
            "INSERT INTO customers VALUES (?, ?, ?)",
            [
                (
                    f"SYN-{i}",
                    f"Synthetic {i}",
                    f"{'x' * max(1, email_length - len('@example.test'))}@example.test",
                )
                for i in range(row_count)
            ],
        )
        setup.executemany("INSERT INTO numbers VALUES (?)", [(i,) for i in range(3000)])

    backend = SQLiteBackend()
    engine = backend.create_engine(str(path))
    gateway = SQLQueryGateway(
        engine=engine,
        backend=backend,
        findings=FINDINGS,
        tokenization_secret=TOKEN_KEY,
        max_rows=max_rows,
        max_result_bytes=max_result_bytes,
        timeout_seconds=timeout_seconds,
        audit_store=audit_store,
    )
    return gateway, engine, backend


def _assert_connection_clean(engine, expected_limit):
    with engine.connect() as connection:
        raw = connection.connection.driver_connection
        assert raw.getlimit(sqlite3.SQLITE_LIMIT_LENGTH) == expected_limit
        assert raw.execute("SELECT randomblob(1)").fetchone() is not None
        assert raw.execute("SELECT sum(value) FROM numbers").fetchone()[0] == 4_498_500
        assert raw.execute("PRAGMA query_only").fetchone()[0] == 1
        return raw


def test_sqlite_backend_preserves_read_only_and_query_guards(tmp_path):
    path = tmp_path / "synthetic.sqlite3"
    with sqlite3.connect(path) as setup:
        setup.execute("CREATE TABLE sample (value TEXT)")
        setup.execute("INSERT INTO sample (value) VALUES (?)", ("synthetic-value",))

    backend = SQLiteBackend()
    engine = backend.create_engine(str(path))
    assert engine.url.query.get("mode") == "ro"

    try:
        with engine.connect() as connection:
            raw = connection.connection.driver_connection
            backend.configure_read_only(raw)
            assert raw.execute("PRAGMA query_only").fetchone()[0] == 1

            state = backend.new_query_state()
            original_limit = raw.getlimit(sqlite3.SQLITE_LIMIT_LENGTH)
            backend.configure_result_limit(raw, 65_536, state)
            assert state.previous_length_limit == original_limit
            assert raw.getlimit(sqlite3.SQLITE_LIMIT_LENGTH) <= 65_536

            backend.install_query_guards(raw, lambda: 0, state)
            try:
                assert connection.exec_driver_sql("SELECT count(*) FROM sample").scalar_one() == 1
                with pytest.raises(sqlite3.DatabaseError):
                    raw.execute("INSERT INTO sample (value) VALUES ('blocked')")
                with pytest.raises(sqlite3.DatabaseError):
                    raw.execute("SELECT randomblob(8)")
            finally:
                backend.clear_query_guards(raw, state)

            assert raw.getlimit(sqlite3.SQLITE_LIMIT_LENGTH) == original_limit
            assert raw.execute("SELECT randomblob(1)").fetchone() is not None
    finally:
        engine.dispose()

    with sqlite3.connect(path) as verification:
        assert verification.execute("SELECT count(*) FROM sample").fetchone()[0] == 1


def test_sqlite_uri_mode_ro_rejects_writes_even_without_query_only(tmp_path):
    path = tmp_path / "synthetic-uri-readonly.sqlite3"
    with sqlite3.connect(path) as setup:
        setup.execute("CREATE TABLE sample (value TEXT)")

    engine = SQLiteBackend().create_engine(str(path))
    try:
        with engine.connect() as connection:
            raw = connection.connection.driver_connection
            raw.execute("PRAGMA query_only = OFF")
            with pytest.raises(sqlite3.OperationalError):
                raw.execute("INSERT INTO sample (value) VALUES ('blocked')")
    finally:
        engine.dispose()


def test_sqlite_authorizer_rejects_writes_and_unapproved_functions_in_memory():
    raw = sqlite3.connect(":memory:")
    backend = SQLiteBackend()
    state = backend.new_query_state()
    raw.execute("CREATE TABLE sample (value TEXT)")
    raw.execute("INSERT INTO sample VALUES ('synthetic')")
    backend.install_query_guards(raw, lambda: 0, state)
    try:
        assert raw.execute("SELECT count(*) FROM sample").fetchone()[0] == 1
        with pytest.raises(sqlite3.DatabaseError):
            raw.execute("INSERT INTO sample VALUES ('blocked')")
        with pytest.raises(sqlite3.DatabaseError):
            raw.execute("SELECT randomblob(8)")
    finally:
        backend.clear_query_guards(raw, state)
        raw.close()


def test_sqlite_native_result_limit_is_enforced_and_restored(tmp_path):
    path = tmp_path / "synthetic-length.sqlite3"
    with sqlite3.connect(path) as setup:
        setup.execute("CREATE TABLE sample (value TEXT)")
        setup.execute("INSERT INTO sample VALUES (?)", ("x" * 200,))

    backend = SQLiteBackend()
    engine = backend.create_engine(str(path))
    try:
        with engine.connect() as connection:
            raw = connection.connection.driver_connection
            original_limit = raw.getlimit(sqlite3.SQLITE_LIMIT_LENGTH)
            backend.configure_read_only(raw)
            state = backend.new_query_state()
            backend.configure_result_limit(raw, 64, state)
            assert raw.getlimit(sqlite3.SQLITE_LIMIT_LENGTH) <= 64
            with pytest.raises(sqlite3.DatabaseError):
                raw.execute("SELECT value FROM sample").fetchone()
            backend.clear_query_guards(raw, state)
            assert raw.getlimit(sqlite3.SQLITE_LIMIT_LENGTH) == original_limit
    finally:
        engine.dispose()


def test_gateway_default_and_explicit_backend_are_sqlite_only():
    engine = create_engine("sqlite://")
    backend = SQLiteBackend()
    try:
        default_gateway = SQLQueryGateway(engine=engine, findings={})
        assert type(default_gateway.backend) is SQLiteBackend
        explicit_gateway = SQLQueryGateway(engine=engine, backend=backend, findings={})
        assert explicit_gateway.backend is backend
    finally:
        engine.dispose()


@pytest.mark.parametrize("dialect", ["postgresql", "mysql"])
def test_non_sqlite_backend_injection_is_rejected_without_connecting(dialect):
    class UnsupportedBackend:
        dialect_name = dialect

    fake_engine = SimpleNamespace(dialect=SimpleNamespace(name=dialect))
    with pytest.raises(ValueError, match="Unsupported database backend"):
        SQLQueryGateway(engine=fake_engine, backend=UnsupportedBackend())


def test_sqlite_backend_rejects_engine_dialect_mismatch_without_connecting():
    fake_engine = SimpleNamespace(dialect=SimpleNamespace(name="postgresql"))
    with pytest.raises(ValueError, match="does not match the configured backend"):
        SQLQueryGateway(engine=fake_engine, backend=SQLiteBackend())


def test_setup_failure_before_guard_installation_cleans_connection_state(tmp_path, monkeypatch):
    gateway, engine, backend = _make_gateway(tmp_path)
    try:
        with engine.connect() as connection:
            original_limit = connection.connection.driver_connection.getlimit(sqlite3.SQLITE_LIMIT_LENGTH)

        def fail_before_install(connection, progress_handler, state):
            raise RuntimeError("synthetic guard setup failure")

        monkeypatch.setattr(backend, "install_query_guards", fail_before_install)
        with pytest.raises(GatewayError) as error:
            gateway.execute("SELECT emailid FROM customers", "ADMIN")
        assert error.value.code == "QUERY_EXECUTION_ERROR"
        _assert_connection_clean(engine, original_limit)
    finally:
        engine.dispose()


def test_partial_guard_installation_restores_hooks_and_native_limit(tmp_path, monkeypatch):
    gateway, engine, backend = _make_gateway(tmp_path)
    try:
        with engine.connect() as connection:
            raw = connection.connection.driver_connection
            original_limit = raw.getlimit(sqlite3.SQLITE_LIMIT_LENGTH)
        original_install = backend.install_query_guards

        def install_then_fail(connection, progress_handler, state):
            original_install(connection, progress_handler, state)
            raise RuntimeError("synthetic partial guard setup failure")

        monkeypatch.setattr(backend, "install_query_guards", install_then_fail)
        with pytest.raises(GatewayError) as error:
            gateway.execute("SELECT emailid FROM customers", "ADMIN")
        assert error.value.code == "QUERY_EXECUTION_ERROR"
        _assert_connection_clean(engine, original_limit)
    finally:
        engine.dispose()


def test_result_limit_setup_failure_restores_limit(tmp_path, monkeypatch):
    gateway, engine, backend = _make_gateway(tmp_path)
    try:
        with engine.connect() as connection:
            original_limit = connection.connection.driver_connection.getlimit(sqlite3.SQLITE_LIMIT_LENGTH)
        original_configure = backend.configure_result_limit

        def configure_then_fail(connection, limit, state):
            original_configure(connection, limit, state)
            raise RuntimeError("synthetic post-configuration failure")

        monkeypatch.setattr(backend, "configure_result_limit", configure_then_fail)
        with pytest.raises(GatewayError) as error:
            gateway.execute("SELECT emailid FROM customers", "ADMIN")
        assert error.value.code == "QUERY_EXECUTION_ERROR"
        _assert_connection_clean(engine, original_limit)
    finally:
        engine.dispose()


def test_execution_error_restores_limit_and_guards_on_reused_connection(tmp_path):
    gateway, engine, _backend = _make_gateway(tmp_path)
    try:
        with engine.connect() as connection:
            original_limit = connection.connection.driver_connection.getlimit(sqlite3.SQLITE_LIMIT_LENGTH)
        with pytest.raises(GatewayError):
            gateway.execute(
                "SELECT emailid FROM customers WHERE customer_id = :customer",
                "ADMIN",
                {},
            )
        _assert_connection_clean(engine, original_limit)
    finally:
        engine.dispose()


def test_result_iteration_failure_restores_limit_and_guards(tmp_path, monkeypatch):
    gateway, engine, _backend = _make_gateway(tmp_path)
    try:
        with engine.connect() as connection:
            original_limit = connection.connection.driver_connection.getlimit(sqlite3.SQLITE_LIMIT_LENGTH)

        def fail_size_check(row):
            raise RuntimeError("synthetic row iteration failure")

        monkeypatch.setattr(gateway, "_row_size_bytes", fail_size_check)
        with pytest.raises(GatewayError) as error:
            gateway.execute("SELECT emailid FROM customers", "ADMIN")
        assert error.value.code == "QUERY_EXECUTION_ERROR"
        _assert_connection_clean(engine, original_limit)
    finally:
        engine.dispose()


def test_timeout_and_row_limit_failures_restore_native_limit(tmp_path):
    gateway, engine, _backend = _make_gateway(
        tmp_path, timeout_seconds=0.000001, max_rows=10_000, row_count=10_000,
    )
    try:
        with engine.connect() as connection:
            original_limit = connection.connection.driver_connection.getlimit(sqlite3.SQLITE_LIMIT_LENGTH)
        with pytest.raises(GatewayError) as error:
            gateway.execute("SELECT emailid FROM customers", "ADMIN")
        assert error.value.code == "QUERY_TIMEOUT"
        _assert_connection_clean(engine, original_limit)
    finally:
        engine.dispose()

    row_temp = tmp_path / "rows"
    row_temp.mkdir()
    gateway, engine, _backend = _make_gateway(row_temp, max_rows=1)
    try:
        with engine.connect() as connection:
            original_limit = connection.connection.driver_connection.getlimit(sqlite3.SQLITE_LIMIT_LENGTH)
        with pytest.raises(GatewayError) as error:
            gateway.execute("SELECT emailid FROM customers", "ADMIN")
        assert error.value.code == "ROW_LIMIT_EXCEEDED"
        _assert_connection_clean(engine, original_limit)
    finally:
        engine.dispose()


def test_aggregate_result_size_failure_restores_native_limit(tmp_path):
    gateway, engine, _backend = _make_gateway(
        tmp_path, max_result_bytes=80, row_count=3, email_length=50,
    )
    try:
        with engine.connect() as connection:
            original_limit = connection.connection.driver_connection.getlimit(sqlite3.SQLITE_LIMIT_LENGTH)
        with pytest.raises(GatewayError) as error:
            gateway.execute("SELECT emailid FROM customers", "ADMIN")
        assert error.value.code == "RESULT_SIZE_LIMIT_EXCEEDED"
        _assert_connection_clean(engine, original_limit)
    finally:
        engine.dispose()


def test_cleanup_failure_preserves_query_failure_and_discards_connection(tmp_path, monkeypatch):
    gateway, engine, backend = _make_gateway(tmp_path)
    try:
        with engine.connect() as connection:
            original_raw = connection.connection.driver_connection
            original_limit = original_raw.getlimit(sqlite3.SQLITE_LIMIT_LENGTH)
        raw_connections = []
        from sqlalchemy import event

        event.listen(engine, "connect", lambda dbapi_connection, _record: raw_connections.append(dbapi_connection))
        original_install = backend.install_query_guards
        original_clear = backend.clear_query_guards
        install_error = RuntimeError("synthetic primary setup failure")

        def install_then_fail(connection, progress_handler, state):
            original_install(connection, progress_handler, state)
            raise install_error

        def clear_then_fail(connection, state):
            original_clear(connection, state)
            raise RuntimeError("synthetic cleanup failure")

        monkeypatch.setattr(backend, "install_query_guards", install_then_fail)
        monkeypatch.setattr(backend, "clear_query_guards", clear_then_fail)
        with pytest.raises(GatewayError) as error:
            gateway.execute("SELECT emailid FROM customers", "ADMIN")
        assert error.value.code == "QUERY_EXECUTION_ERROR"
        assert any("guard cleanup failed" in note and "gateway disabled" in note for note in install_error.__notes__)

        monkeypatch.setattr(backend, "install_query_guards", original_install)
        monkeypatch.setattr(backend, "clear_query_guards", original_clear)
        with pytest.raises(GatewayError) as unavailable:
            gateway.execute("SELECT emailid FROM customers", "ADMIN")
        assert unavailable.value.code == "GATEWAY_UNAVAILABLE"
        with engine.connect() as connection:
            replacement_raw = connection.connection.driver_connection
            assert replacement_raw is not original_raw
            backend.configure_read_only(replacement_raw)
            assert replacement_raw.getlimit(sqlite3.SQLITE_LIMIT_LENGTH) == original_limit
            assert replacement_raw.execute("PRAGMA query_only").fetchone()[0] == 1
        assert len(raw_connections) >= 1
    finally:
        engine.dispose()


def test_cleanup_failure_detaches_connection_if_invalidation_fails(tmp_path, monkeypatch):
    gateway, engine, backend = _make_gateway(tmp_path)
    try:
        from sqlalchemy.engine import Connection

        original_invalidate = Connection.invalidate
        with engine.connect() as connection:
            original_raw = connection.connection.driver_connection
            original_limit = original_raw.getlimit(sqlite3.SQLITE_LIMIT_LENGTH)
        original_install = backend.install_query_guards
        original_clear = backend.clear_query_guards

        def install_then_fail(connection, progress_handler, state):
            original_install(connection, progress_handler, state)
            raise RuntimeError("synthetic setup failure")

        def clear_then_fail(connection, state):
            original_clear(connection, state)
            raise RuntimeError("synthetic cleanup failure")

        def invalidate_then_fail(_connection, _exception=None):
            raise RuntimeError("synthetic invalidation failure")

        monkeypatch.setattr(backend, "install_query_guards", install_then_fail)
        monkeypatch.setattr(backend, "clear_query_guards", clear_then_fail)
        monkeypatch.setattr(Connection, "invalidate", invalidate_then_fail)
        with pytest.raises(GatewayError) as error:
            gateway.execute("SELECT emailid FROM customers", "ADMIN")
        assert error.value.code == "QUERY_EXECUTION_ERROR"

        with pytest.raises(GatewayError) as unavailable:
            gateway.execute("SELECT emailid FROM customers", "ADMIN")
        assert unavailable.value.code == "GATEWAY_UNAVAILABLE"
        monkeypatch.setattr(Connection, "invalidate", original_invalidate)
        monkeypatch.setattr(backend, "install_query_guards", original_install)
        monkeypatch.setattr(backend, "clear_query_guards", original_clear)
        with engine.connect() as connection:
            replacement_raw = connection.connection.driver_connection
            assert replacement_raw is not original_raw
            backend.configure_read_only(replacement_raw)
            assert replacement_raw.getlimit(sqlite3.SQLITE_LIMIT_LENGTH) == original_limit
            assert replacement_raw.execute("PRAGMA query_only").fetchone()[0] == 1
    finally:
        engine.dispose()


def test_success_audit_is_persisted_after_cleanup_and_contains_metadata_only(tmp_path):
    from security.audit_store import AuditStore

    store = AuditStore(tmp_path / "synthetic-audit.sqlite3")
    gateway, engine, _backend = _make_gateway(tmp_path, audit_store=store)
    try:
        result = gateway.execute(
            "SELECT emailid FROM customers WHERE customer_id = :customer",
            "ADMIN",
            {"customer": "SYN-0"},
        )
        persisted = store.list_events()
        assert len(persisted) == 1
        assert persisted[0].outcome == "SUCCESS"
        assert persisted[0].query_id == result.query_id
        assert persisted[0].returned_rows == 1
        metadata = repr(persisted[0])
        assert "SELECT" not in metadata
        assert "SYN-0" not in metadata
        assert "@example.test" not in metadata
    finally:
        engine.dispose()
        store.close()


def test_cleanup_failure_records_only_error_and_disables_gateway(tmp_path, monkeypatch):
    from security.audit_store import AuditStore

    store = AuditStore(tmp_path / "synthetic-cleanup-audit.sqlite3")
    gateway, engine, backend = _make_gateway(tmp_path, audit_store=store)
    original_clear = backend.clear_query_guards

    def clear_then_fail(connection, state):
        original_clear(connection, state)
        raise RuntimeError("synthetic cleanup failure")

    monkeypatch.setattr(backend, "clear_query_guards", clear_then_fail)
    try:
        with pytest.raises(GatewayError) as error:
            gateway.execute("SELECT emailid FROM customers", "ADMIN")
        assert error.value.code == "QUERY_EXECUTION_ERROR"
        events = store.list_events()
        assert len(events) == 1
        assert events[0].outcome == "ERROR"
        assert events[0].denied_reason == "QUERY_EXECUTION_ERROR"
        assert gateway.audit_events[-1].outcome == "ERROR"

        monkeypatch.setattr(backend, "clear_query_guards", original_clear)
        with pytest.raises(GatewayError) as unavailable:
            gateway.execute("SELECT emailid FROM customers", "ADMIN")
        assert unavailable.value.code == "GATEWAY_UNAVAILABLE"
        assert [event.outcome for event in store.list_events()] == ["ERROR", "ERROR"]
    finally:
        engine.dispose()
        store.close()


def test_no_failure_path_writes_success_for_setup_execution_or_size_errors(tmp_path, monkeypatch):
    from security.audit_store import AuditStore

    # Setup failure.
    setup_dir = tmp_path / "setup"
    setup_dir.mkdir()
    store = AuditStore(setup_dir / "audit.sqlite3")
    gateway, engine, backend = _make_gateway(setup_dir, audit_store=store)
    monkeypatch.setattr(backend, "configure_read_only", lambda _raw: (_ for _ in ()).throw(RuntimeError("setup")))
    with pytest.raises(GatewayError):
        gateway.execute("SELECT emailid FROM customers", "ADMIN")
    assert [event.outcome for event in store.list_events()] == ["ERROR"]
    engine.dispose()
    store.close()
    monkeypatch.undo()

    # Bound-parameter execution failure.
    execution_dir = tmp_path / "execution"
    execution_dir.mkdir()
    store = AuditStore(execution_dir / "audit.sqlite3")
    gateway, engine, _backend = _make_gateway(execution_dir, audit_store=store)
    with pytest.raises(GatewayError):
        gateway.execute("SELECT emailid FROM customers WHERE customer_id = :customer", "ADMIN", {})
    assert [event.outcome for event in store.list_events()] == ["ERROR"]
    engine.dispose()
    store.close()

    # Row and aggregate-byte limits.
    for name, options in (("rows", {"max_rows": 1}), ("bytes", {"max_result_bytes": 80, "email_length": 50})):
        case_dir = tmp_path / name
        case_dir.mkdir()
        store = AuditStore(case_dir / "audit.sqlite3")
        gateway, engine, _backend = _make_gateway(case_dir, audit_store=store, **options)
        with pytest.raises(GatewayError):
            gateway.execute("SELECT emailid FROM customers", "ADMIN")
        assert [event.outcome for event in store.list_events()] == ["DENIED"]
        assert all(event.outcome != "SUCCESS" for event in store.list_events())
        engine.dispose()
        store.close()


@pytest.mark.parametrize("failed_stage", ["invalidation", "detachment", "engine_disposal", "raw_close", "all"])
def test_containment_failures_disable_gateway_and_prevent_gateway_reuse(tmp_path, monkeypatch, failed_stage):
    from sqlalchemy.engine import Connection

    gateway, engine, backend = _make_gateway(tmp_path)
    original_clear = backend.clear_query_guards

    def clear_then_fail(connection, state):
        original_clear(connection, state)
        raise RuntimeError("synthetic cleanup failure")

    def fail(*_args, **_kwargs):
        raise RuntimeError("synthetic containment failure")

    monkeypatch.setattr(backend, "clear_query_guards", clear_then_fail)
    if failed_stage in {"invalidation", "detachment", "engine_disposal", "raw_close", "all"}:
        monkeypatch.setattr(Connection, "invalidate", fail)
    if failed_stage in {"detachment", "engine_disposal", "raw_close", "all"}:
        monkeypatch.setattr(Connection, "detach", fail)
    if failed_stage in {"engine_disposal", "raw_close", "all"}:
        monkeypatch.setattr(engine, "dispose", fail)
    if failed_stage in {"raw_close", "all"}:
        monkeypatch.setattr(gateway, "_close_uncertain_driver_connection", fail)

    try:
        with pytest.raises(GatewayError) as rejected:
            gateway.execute("SELECT emailid FROM customers", "ADMIN")
        assert rejected.value.code == "QUERY_EXECUTION_ERROR"
        assert gateway._unusable is True
        with pytest.raises(GatewayError) as unavailable:
            gateway.execute("SELECT emailid FROM customers", "ADMIN")
        assert unavailable.value.code == "GATEWAY_UNAVAILABLE"
    finally:
        # Restore injected failures before releasing the synthetic engine.
        monkeypatch.undo()
        engine.dispose()


def test_successful_cleanup_allows_normal_pooled_connection_reuse(tmp_path):
    gateway, engine, _backend = _make_gateway(tmp_path)
    try:
        with engine.connect() as connection:
            pooled_raw = connection.connection.driver_connection
            original_limit = pooled_raw.getlimit(sqlite3.SQLITE_LIMIT_LENGTH)
        assert gateway.execute("SELECT emailid FROM customers", "ADMIN").rows
        with engine.connect() as connection:
            assert connection.connection.driver_connection is pooled_raw
            assert connection.connection.driver_connection.getlimit(sqlite3.SQLITE_LIMIT_LENGTH) == original_limit
    finally:
        engine.dispose()


def test_uncleared_guards_invalidate_connection_and_disable_gateway(tmp_path, monkeypatch):
    gateway, engine, backend = _make_gateway(tmp_path)
    with engine.connect() as connection:
        original_raw = connection.connection.driver_connection

    def fail_without_clearing(_connection, _state):
        raise RuntimeError("synthetic guard cleanup failure")

    monkeypatch.setattr(backend, "clear_query_guards", fail_without_clearing)
    try:
        with pytest.raises(GatewayError):
            gateway.execute("SELECT emailid FROM customers", "ADMIN")
        assert gateway._unusable is True
        with engine.connect() as connection:
            assert connection.connection.driver_connection is not original_raw
        with pytest.raises(GatewayError) as unavailable:
            gateway.execute("SELECT emailid FROM customers", "ADMIN")
        assert unavailable.value.code == "GATEWAY_UNAVAILABLE"
    finally:
        engine.dispose()
