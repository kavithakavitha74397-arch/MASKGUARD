"""FastAPI tests use only a synthetic in-memory banking database."""

from collections.abc import Iterator

import pytest
import sqlite3
from fastapi.testclient import TestClient
from sqlalchemy import Column, Integer, MetaData, String, Table, create_engine, insert
from sqlalchemy.pool import StaticPool

from api.auth import JWTSettings
from api.main import _ensure_separate_database_paths, create_app
from api.readiness import ReadinessCheck
from api.user_store import UserStore
from security.masking import REDACTED
from security.audit_store import AuditStore, AuditWriteError
from security.query_gateway import SQLQueryGateway


@pytest.fixture
def client(tmp_path) -> Iterator[TestClient]:
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    metadata = MetaData()
    customers = Table(
        "customers", metadata,
        Column("customer_id", String, primary_key=True),
        Column("emailid", String), Column("mob_no", String), Column("cust_nm", String),
        Column("gender", String),
    )
    accounts = Table(
        "accounts", metadata,
        Column("account_no", String, primary_key=True),
        Column("customer_id", String),
        Column("curr_bal", Integer),
    )
    metadata.create_all(engine)
    with engine.begin() as connection:
        connection.execute(insert(customers), [
            {"customer_id": "SYN-C-1", "emailid": "synthetic.person@example.test", "mob_no": "9876543210", "cust_nm": "Synthetic Person"}
        ])
        connection.execute(insert(accounts), [
            {"account_no": "SYN-A-1", "customer_id": "SYN-C-1", "curr_bal": 125000}
        ])
    findings = {
        "customers.customer_id": ("PII_HIGH",),
        "customers.emailid": ("PII_HIGH",),
        "customers.mob_no": ("PII_HIGH",),
        "customers.cust_nm": ("PII_HIGH",),
        "customers.gender": ("UNKNOWN_RESTRICTED",),
        "accounts.curr_bal": ("FINANCIAL_CONFIDENTIAL",),
    }
    gateway = SQLQueryGateway(engine=engine, findings=findings, tokenization_secret="synthetic-token-key-with-at-least-32-bytes")
    store = UserStore(tmp_path / "api-auth.sqlite3")
    store.bootstrap_demo_users(
        {role: f"Synthetic-{role}-Password-928!" for role in ("ADMIN", "SUPPORT_AGENT", "ANALYST", "AUDITOR")},
        environment="development", enabled=True,
    )
    audit_store = AuditStore(tmp_path / "api-audit.sqlite3")
    app = create_app(gateway=gateway, user_store=store, audit_store=audit_store, jwt_settings=JWTSettings("synthetic-api-jwt-secret-with-at-least-32-bytes"), query_rate_per_minute=30, login_rate_per_minute=10, max_request_bytes=65536)
    with TestClient(app) as test_client:
        yield test_client
    engine.dispose()


def login(client: TestClient, role: str) -> str:
    response = client.post("/auth/token", json={"username": f"demo_{'support' if role == 'SUPPORT_AGENT' else role.lower()}", "password": f"Synthetic-{role}-Password-928!"})
    assert response.status_code == 200
    assert "password" not in response.json()
    return response.json()["access_token"]


def test_health_is_minimal(client):
    assert client.get("/health").json() == {"status": "ok"}


def test_status_reports_authenticated_role_and_active_backend(client):
    token = login(client, "ANALYST")
    response = client.get("/status", headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 200
    body = response.json()
    assert body["role"] == "ANALYST"
    assert body["banking_backend"] == "sqlite"
    assert body["visible_table_count"] >= 1
    assert "PII_HIGH" in body["classification_summary"]
    assert "synthetic" in body["integrity_evidence"].casefold()


def test_schema_overview_requires_authentication_and_returns_policy_only(client):
    assert client.get("/schema").status_code == 401
    token = login(client, "SUPPORT_AGENT")
    response = client.get("/schema", headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 200
    assert response.json()["customers"]
    assert response.json()["customers"][0]["access"] in {"P", "K", "D"}
    assert "rows" not in response.json()


def test_scanner_and_readiness_are_admin_only_and_scanner_omits_samples(client, monkeypatch):
    from api import main as main_module

    monkeypatch.setattr(main_module, "inspect_readiness", lambda: [ReadinessCheck("synthetic", "PASS", "safe detail")])
    support_token = login(client, "SUPPORT_AGENT")
    admin_token = login(client, "ADMIN")
    support_headers = {"Authorization": f"Bearer {support_token}"}
    admin_headers = {"Authorization": f"Bearer {admin_token}"}

    assert client.get("/scanner", headers=support_headers).status_code == 403
    assert client.get("/readiness", headers=support_headers).status_code == 403
    scan = client.get("/scanner", headers=admin_headers)
    assert scan.status_code == 200
    assert scan.json()["available"] is False  # injected test findings contain no samples
    assert client.get("/readiness", headers=admin_headers).json() == [
        {"name": "synthetic", "status": "PASS", "detail": "safe detail"}
    ]


def test_database_path_collision_is_rejected_before_store_initialization(tmp_path):
    shared = tmp_path / "synthetic-shared.sqlite3"
    with pytest.raises(ValueError, match="must be separate"):
        _ensure_separate_database_paths(shared, shared, tmp_path / "audit.sqlite3")
    assert not shared.exists()


@pytest.mark.parametrize("role", ["ADMIN", "SUPPORT_AGENT", "ANALYST", "AUDITOR"])
def test_all_roles_authenticate_and_token_sets_role(client, role):
    token = login(client, role)
    response = client.get("/users/me", headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 200
    assert response.json()["role"] == role


def test_auditor_authentication_and_user_me_role(client):
    token = login(client, "AUDITOR")
    response = client.get("/users/me", headers={"Authorization": f"Bearer {token}"})

    assert response.status_code == 200
    assert response.json() == {"username": "demo_auditor", "role": "AUDITOR"}


def test_auditor_customer_data_is_masked_and_persistently_audited(client):
    token = login(client, "AUDITOR")
    response = client.post(
        "/query",
        headers={"Authorization": f"Bearer {token}"},
        json={"sql": "SELECT customer_id, cust_nm, emailid, mob_no FROM customers"},
    )

    assert response.status_code == 200
    body = response.json()
    assert body["masking_actions_by_column"] == {
        "customer_id": "TOKENIZE",
        "cust_nm": "TOKENIZE",
        "emailid": "EMAIL",
        "mob_no": "INDIAN_MOBILE",
    }
    row = body["rows"][0]
    assert row["customer_id"] != "SYN-C-1"
    assert row["cust_nm"] != "Synthetic Person"
    assert row["emailid"] != "synthetic.person@example.test"
    assert row["mob_no"] != "9876543210"

    admin_token = login(client, "ADMIN")
    events = client.get("/audit", headers={"Authorization": f"Bearer {admin_token}"}).json()
    event = next(item for item in events if item["query_id"] == body["query_id"])
    assert event["username"] == "demo_auditor"
    assert event["role"] == "AUDITOR"
    assert event["outcome"] == "SUCCESS"
    assert event["returned_rows"] == 1
    assert event["masking_actions"] == {
        "TOKENIZE": 2, "EMAIL": 1, "INDIAN_MOBILE": 1,
    }
    assert "Synthetic Person" not in repr(event)
    assert "synthetic.person@example.test" not in repr(event)


def test_auditor_financial_values_are_redacted(client):
    token = login(client, "AUDITOR")
    response = client.post(
        "/query",
        headers={"Authorization": f"Bearer {token}"},
        json={"sql": "SELECT curr_bal FROM accounts"},
    )

    assert response.status_code == 200
    assert response.json()["rows"] == [{"curr_bal": REDACTED}]
    assert response.json()["masking_actions_by_column"] == {"curr_bal": "REDACT"}


def test_auditor_unknown_restricted_column_is_denied_and_audited(client):
    token = login(client, "AUDITOR")
    response = client.post(
        "/query",
        headers={"Authorization": f"Bearer {token}"},
        json={"sql": "SELECT gender FROM customers"},
    )

    assert response.status_code == 400
    assert response.json() == {"detail": "Query was rejected or could not be completed"}
    admin_token = login(client, "ADMIN")
    events = client.get("/audit", headers={"Authorization": f"Bearer {admin_token}"}).json()
    event = next(item for item in events if item["role"] == "AUDITOR")
    assert event["outcome"] == "DENIED"
    assert event["denied_reason"] == "UNKNOWN_CLASSIFICATION"
    assert "gender" not in repr(event)
    assert "SELECT" not in repr(event)


@pytest.mark.parametrize(
    "sql,expected_reason",
    [
        ("DELETE FROM customers", "NOT_A_SELECT"),
        ("SELECT emailid FROM customers; DELETE FROM customers", "MULTIPLE_STATEMENTS"),
    ],
)
def test_auditor_mutations_and_non_select_are_denied_without_data_change(
    client, sql, expected_reason
):
    token = login(client, "AUDITOR")
    response = client.post(
        "/query",
        headers={"Authorization": f"Bearer {token}"},
        json={"sql": sql},
    )

    assert response.status_code == 400
    with client.app.state.gateway.engine.connect() as connection:
        assert connection.exec_driver_sql("SELECT COUNT(*) FROM customers").scalar_one() == 1

    admin_token = login(client, "ADMIN")
    events = client.get("/audit", headers={"Authorization": f"Bearer {admin_token}"}).json()
    event = next(
        item for item in events
        if item["role"] == "AUDITOR" and item["outcome"] == "DENIED"
    )
    assert event["denied_reason"] == expected_reason
    assert event["returned_rows"] == 0
    assert "DELETE FROM customers" not in repr(event)
    assert "SELECT emailid FROM customers" not in repr(event)


def test_auditor_cannot_read_audit_but_admin_can_retrieve_auditor_event(client):
    auditor_token = login(client, "AUDITOR")
    query_response = client.post(
        "/query",
        headers={"Authorization": f"Bearer {auditor_token}"},
        json={"sql": "SELECT emailid FROM customers"},
    )
    assert query_response.status_code == 200

    denied = client.get("/audit", headers={"Authorization": f"Bearer {auditor_token}"})
    assert denied.status_code == 403

    admin_token = login(client, "ADMIN")
    audit = client.get("/audit", headers={"Authorization": f"Bearer {admin_token}"})
    assert audit.status_code == 200
    event = next(
        item for item in audit.json()
        if item["query_id"] == query_response.json()["query_id"]
    )
    assert event["username"] == "demo_auditor"
    assert event["role"] == "AUDITOR"
    assert event["outcome"] == "SUCCESS"
    assert event["returned_rows"] == 1
    assert "synthetic.person@example.test" not in repr(event)


def test_missing_auth_rejected_for_query(client):
    assert client.post("/query", json={"sql": "SELECT emailid FROM customers"}).status_code == 401


def test_role_cannot_be_overridden_in_query_body(client):
    token = login(client, "ANALYST")
    response = client.post("/query", headers={"Authorization": f"Bearer {token}"}, json={"sql": "SELECT emailid FROM customers", "role": "ADMIN"})
    assert response.status_code == 422


def test_admin_gets_approved_customer_pii_and_other_roles_remain_masked(client):
    admin = login(client, "ADMIN")
    support = login(client, "SUPPORT_AGENT")
    analyst = login(client, "ANALYST")
    auditor = login(client, "AUDITOR")
    query = {"sql": "SELECT customer_id, emailid, mob_no, cust_nm FROM customers"}
    admin_result = client.post("/query", headers={"Authorization": f"Bearer {admin}"}, json=query)
    support_result = client.post("/query", headers={"Authorization": f"Bearer {support}"}, json={"sql": "SELECT emailid, mob_no FROM customers"})
    analyst_result = client.post("/query", headers={"Authorization": f"Bearer {analyst}"}, json=query)
    auditor_result = client.post("/query", headers={"Authorization": f"Bearer {auditor}"}, json=query)
    assert all(result.status_code == 200 for result in (admin_result, analyst_result, auditor_result))
    assert support_result.status_code == 200
    assert admin_result.json()["rows"][0] == {
        "customer_id": "SYN-C-1",
        "emailid": "synthetic.person@example.test",
        "mob_no": "9876543210",
        "cust_nm": "Synthetic Person",
    }
    for response in (analyst_result, auditor_result):
        row = response.json()["rows"][0]
        assert row["emailid"] != "synthetic.person@example.test"
        assert row["mob_no"] != "9876543210"
        assert row["cust_nm"] != "Synthetic Person"
    support_row = support_result.json()["rows"][0]
    assert support_row["emailid"] != "synthetic.person@example.test"
    assert support_row["mob_no"] != "9876543210"
    denied = client.post("/query", headers={"Authorization": f"Bearer {support}"}, json=query)
    assert denied.status_code == 400
    audit = client.get("/audit", headers={"Authorization": f"Bearer {admin}"})
    assert {event["role"] for event in audit.json()} == {"ADMIN", "SUPPORT_AGENT", "ANALYST", "AUDITOR"}


def test_admin_query_audit_records_authenticated_access_without_values(client):
    token = login(client, "ADMIN")
    response = client.post(
        "/query",
        headers={"Authorization": f"Bearer {token}"},
        json={"sql": "SELECT emailid FROM customers"},
    )
    assert response.status_code == 200
    audit = client.get("/audit", headers={"Authorization": f"Bearer {token}"})
    assert audit.status_code == 200
    event = audit.json()[0]
    assert event["username"] == "demo_admin"
    assert event["role"] == "ADMIN"
    assert event["outcome"] == "SUCCESS"
    assert event["masking_actions"] == {"FULL": 1}
    assert "synthetic.person@example.test" not in audit.text


def test_parameterized_query(client):
    token = login(client, "SUPPORT_AGENT")
    response = client.post("/query", headers={"Authorization": f"Bearer {token}"}, json={"sql": "SELECT emailid FROM customers WHERE customer_id = :customer_id", "parameters": {"customer_id": "SYN-C-1"}})
    assert response.status_code == 200
    assert response.json()["returned_rows"] == 1
    assert response.json()["masking_actions_by_column"] == {"emailid": "EMAIL"}


@pytest.mark.parametrize("sql", [
    "DELETE FROM customers", "UPDATE customers SET emailid='x'", "INSERT INTO customers VALUES('x','x','x','x')",
    "SELECT emailid FROM customers; SELECT mob_no FROM customers",
])
def test_gateway_rejects_writes_and_multiple_statements(client, sql):
    token = login(client, "ADMIN")
    response = client.post("/query", headers={"Authorization": f"Bearer {token}"}, json={"sql": sql})
    assert response.status_code == 400
    assert "synthetic.person" not in response.text


def test_unknown_classification_is_redacted(client):
    token = login(client, "SUPPORT_AGENT")
    response = client.post("/query", headers={"Authorization": f"Bearer {token}"}, json={"sql": "SELECT customer_id FROM customers"})
    assert response.status_code == 400


def test_audit_is_admin_only_and_sanitized(client):
    analyst = login(client, "ANALYST")
    client.post("/query", headers={"Authorization": f"Bearer {analyst}"}, json={"sql": "SELECT emailid FROM customers"})
    assert client.get("/audit", headers={"Authorization": f"Bearer {analyst}"}).status_code == 403
    admin = login(client, "ADMIN")
    audit = client.get("/audit", headers={"Authorization": f"Bearer {admin}"})
    assert audit.status_code == 200
    payload = audit.text
    assert "demo_analyst" in payload
    assert "synthetic.person@example.test" not in payload
    assert "access_token" not in payload.lower()
    assert "synthetic-api-jwt-secret" not in payload


def test_audit_records_denials_without_sql_or_private_values(client):
    admin = login(client, "ADMIN")
    response = client.post(
        "/query",
        headers={"Authorization": f"Bearer {admin}"},
        json={"sql": "SELECT emailid FROM customers; DELETE FROM customers"},
    )
    assert response.status_code == 400
    events = client.get("/audit", headers={"Authorization": f"Bearer {admin}"}).json()
    event = events[0]
    assert event["outcome"] == "DENIED"
    assert event["denied_reason"] == "MULTIPLE_STATEMENTS"
    assert event["returned_rows"] == 0
    assert "sql" not in event
    assert "synthetic.person@example.test" not in repr(event)


def test_column_denial_has_generic_error_and_safe_audit_record(client):
    support = login(client, "SUPPORT_AGENT")
    response = client.post(
        "/query", headers={"Authorization": f"Bearer {support}"},
        json={"sql": "SELECT customer_id FROM customers"},
    )
    assert response.status_code == 400
    assert response.json() == {"detail": "Query was rejected or could not be completed"}
    admin = login(client, "ADMIN")
    events = client.get("/audit", headers={"Authorization": f"Bearer {admin}"}).json()
    event = events[0]
    assert event["role"] == "SUPPORT_AGENT"
    assert event["outcome"] == "DENIED"
    assert event["denied_reason"] == "COLUMN_ACCESS_DENIED"
    assert "customer_id" not in repr(event)
    assert "SELECT" not in repr(event)


def test_persistent_audit_database_excludes_sql_parameters_and_result_values(client):
    admin = login(client, "ADMIN")
    private_value = "synthetic.person@example.test"
    response = client.post(
        "/query",
        headers={"Authorization": f"Bearer {admin}"},
        json={
            "sql": "SELECT emailid FROM customers WHERE customer_id = :private_value",
            "parameters": {"private_value": private_value},
        },
    )
    assert response.status_code == 200
    path = client.app.state.audit_store.database_path
    with sqlite3.connect(path) as connection:
        stored = repr(connection.execute("SELECT * FROM audit_events").fetchall())
    assert "SELECT emailid" not in stored
    assert private_value not in stored
    assert "Synthetic Person" not in stored


def test_audit_write_failure_returns_error_without_recursive_audit(client, monkeypatch):
    admin = login(client, "ADMIN")
    store = client.app.state.audit_store
    monkeypatch.setattr(store, "write_event", lambda event: (_ for _ in ()).throw(AuditWriteError("write failed")))
    response = client.post(
        "/query",
        headers={"Authorization": f"Bearer {admin}"},
        json={"sql": "SELECT emailid FROM customers"},
    )
    assert response.status_code == 500
    assert response.json() == {"detail": "Query execution failed"}
    assert client.app.state.gateway.audit_events == []


def test_audit_records_survive_api_application_restart(client):
    first_app = client.app
    first_token = login(client, "ADMIN")
    response = client.post(
        "/query",
        headers={"Authorization": f"Bearer {first_token}"},
        json={"sql": "SELECT emailid FROM customers"},
    )
    assert response.status_code == 200
    audit_path = first_app.state.audit_store.database_path
    engine = first_app.state.gateway.engine
    user_store = first_app.state.user_store
    jwt_settings = first_app.state.jwt_settings
    restarted_gateway = SQLQueryGateway(
        engine=engine,
        findings={
            "customers.customer_id": ("UNKNOWN_RESTRICTED",),
            "customers.emailid": ("PII_HIGH",),
            "customers.mob_no": ("PII_HIGH",),
            "customers.cust_nm": ("PII_HIGH",),
        },
    )
    restarted_app = create_app(
        gateway=restarted_gateway,
        user_store=user_store,
        audit_store=AuditStore(audit_path),
        jwt_settings=jwt_settings,
    )
    with TestClient(restarted_app) as restarted_client:
        token = login(restarted_client, "ADMIN")
        audit = restarted_client.get("/audit", headers={"Authorization": f"Bearer {token}"})
        assert audit.status_code == 200
        assert len(audit.json()) == 1
        assert audit.json()[0]["username"] == "demo_admin"
        assert audit.json()[0]["masking_actions"] == {"FULL": 1}
        assert "synthetic.person@example.test" not in audit.text


def test_gateway_errors_are_sanitized(client, monkeypatch):
    token = login(client, "ADMIN")
    def raise_private_error(*args, **kwargs):
        raise RuntimeError("synthetic.person@example.test secret raw error")
    monkeypatch.setattr(client.app.state.gateway, "execute", raise_private_error)
    response = client.post("/query", headers={"Authorization": f"Bearer {token}"}, json={"sql": "SELECT emailid FROM customers"})
    assert response.status_code == 500
    assert "synthetic.person" not in response.text
    assert "secret raw error" not in response.text


def test_rate_limit_and_request_body_limit(tmp_path):
    synthetic_engine = create_engine("sqlite://")
    gateway = SQLQueryGateway(engine=synthetic_engine, findings={})
    app = create_app(gateway=gateway, audit_store=AuditStore(tmp_path / "audit.sqlite3"), jwt_settings=JWTSettings("synthetic-api-jwt-secret-with-at-least-32-bytes"), user_store=UserStore(":memory:"), query_rate_per_minute=1, login_rate_per_minute=1, max_request_bytes=100)
    try:
        with TestClient(app) as local:
            assert local.post("/auth/token", json={"username": "demo_user", "password": "synthetic password"}).status_code == 401
            assert local.post("/auth/token", json={"username": "demo_user", "password": "synthetic password"}).status_code == 429
            assert local.post("/auth/token", content=b"{" + b" " * 150, headers={"content-type": "application/json"}).status_code == 413
    finally:
        synthetic_engine.dispose()
