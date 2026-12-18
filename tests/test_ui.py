"""Streamlit API-client tests; all responses are synthetic."""

from __future__ import annotations

import requests
import pytest
from pathlib import Path
from streamlit.testing.v1 import AppTest

from app.ui.client import (
    APIError, MaskguardAPIClient, available_pages, role_label, treatment_groups,
    validate_api_base_url,
)


class FakeResponse:
    def __init__(self, status_code: int, payload):
        self.status_code = status_code
        self.payload = payload

    def json(self):
        return self.payload


class FakeSession:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def request(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs))
        response = self.responses.pop(0)
        if isinstance(response, Exception):
            raise response
        return response


def test_authentication_fetches_role_from_backend_without_role_input():
    session = FakeSession([
        FakeResponse(200, {"access_token": "synthetic-token", "token_type": "bearer", "expires_in": 900}),
        FakeResponse(200, {"username": "demo_support", "role": "SUPPORT_AGENT"}),
    ])
    client = MaskguardAPIClient("https://maskguard.example.test", session=session)
    token, identity = client.authenticate("demo_support", "synthetic-password")

    assert token == "synthetic-token"
    assert identity == {"username": "demo_support", "role": "SUPPORT_AGENT"}
    assert session.calls[0][0:2] == ("POST", "https://maskguard.example.test/auth/token")
    assert session.calls[0][2]["json"] == {"username": "demo_support", "password": "synthetic-password"}
    assert "role" not in session.calls[0][2]["json"]
    assert session.calls[1][2]["headers"]["Authorization"] == "Bearer synthetic-token"
    assert not hasattr(client, "token")


def test_query_submits_named_parameters_and_receives_treatment_metadata():
    session = FakeSession([FakeResponse(200, {
        "query_id": "synthetic-query-id", "returned_rows": 1,
        "rows": [{"customer_id": "SYN-C-1", "emailid": "s***@example.test"}],
        "masking_actions_by_column": {"customer_id": "FULL", "emailid": "EMAIL"},
    })])
    client = MaskguardAPIClient("https://maskguard.example.test", session=session)
    result = client.query("synthetic-token", "SELECT customer_id, emailid FROM customers", {})

    assert result["rows"][0]["emailid"] == "s***@example.test"
    assert session.calls[0][1].endswith("/query")
    assert session.calls[0][2]["json"]["parameters"] == {}
    assert session.calls[0][2]["headers"]["Authorization"] == "Bearer synthetic-token"
    full, protected = treatment_groups(result["masking_actions_by_column"])
    assert full == ["customer_id"]
    assert protected == [("emailid", "EMAIL")]


def test_api_denials_are_displayed_generically_without_server_details():
    session = FakeSession([FakeResponse(400, {"detail": "secret SQL and private data must not be shown"})])
    client = MaskguardAPIClient("https://maskguard.example.test", session=session)
    with pytest.raises(APIError) as error:
        client.query("synthetic-token", "SELECT restricted_column FROM customers", {})
    assert error.value.status_code == 400
    assert "secret SQL" not in error.value.safe_message
    assert "private data" not in error.value.safe_message


def test_connection_failure_is_safe_and_does_not_include_transport_details():
    session = FakeSession([requests.ConnectionError("contains synthetic credential detail")])
    client = MaskguardAPIClient("https://maskguard.example.test", session=session)
    with pytest.raises(APIError) as error:
        client.current_user("synthetic-token")
    assert error.value.status_code == 0
    assert "synthetic credential detail" not in error.value.safe_message


def test_login_failure_message_does_not_expose_backend_details():
    session = FakeSession([FakeResponse(401, {"detail": "synthetic password verification internals"})])
    client = MaskguardAPIClient("https://maskguard.example.test", session=session)
    with pytest.raises(APIError) as error:
        client.authenticate("demo_user", "synthetic-password")
    assert error.value.safe_message == "Login failed. Check the username and password."
    assert "verification internals" not in error.value.safe_message


def test_admin_only_audit_navigation_and_backend_still_receives_token():
    assert available_pages("ADMIN") == (
        "Dashboard", "Database Overview", "Classification", "SQL Query",
        "Scanner Results", "Audit Log", "System Health",
    )
    for role in ("SUPPORT_AGENT", "ANALYST", "AUDITOR"):
        assert available_pages(role) == ("Dashboard", "Database Overview", "Classification", "SQL Query")

    session = FakeSession([FakeResponse(403, {"detail": "forbidden"})])
    client = MaskguardAPIClient("https://maskguard.example.test", session=session)
    with pytest.raises(APIError) as error:
        client.audit("synthetic-token")
    assert error.value.status_code == 403
    assert "forbidden" not in error.value.safe_message
    assert session.calls[0][0:2] == ("GET", "https://maskguard.example.test/audit")
    assert session.calls[0][2]["headers"]["Authorization"] == "Bearer synthetic-token"


def test_all_four_backend_roles_have_a_display_label():
    assert {role_label(role) for role in ("SUPPORT_AGENT", "ANALYST", "ADMIN", "AUDITOR")} == {
        "SUPPORT", "ANALYST", "ADMIN", "AUDITOR",
    }


@pytest.mark.parametrize("username,role,has_audit", [
    ("demo_support", "SUPPORT_AGENT", False),
    ("demo_analyst", "ANALYST", False),
    ("demo_admin", "ADMIN", True),
    ("demo_auditor", "AUDITOR", False),
])
def test_streamlit_login_flow_displays_the_backend_role(monkeypatch, username, role, has_audit):
    calls = []

    def fake_request(session, method, url, **kwargs):
        calls.append((method, url, kwargs))
        if url.endswith("/auth/token"):
            return FakeResponse(200, {"access_token": f"synthetic-{role.lower()}-token", "token_type": "bearer", "expires_in": 900})
        if url.endswith("/users/me"):
            return FakeResponse(200, {"username": username, "role": role})
        if url.endswith("/schema"):
            return FakeResponse(200, {"customers": [{"column": "emailid", "classification": "PII_HIGH", "access": "P"}]})
        if url.endswith("/status"):
            return FakeResponse(200, {"banking_backend": "sqlite", "classification_summary": {"PII_HIGH": 1}, "backend_verification": "synthetic test", "integrity_evidence": "synthetic test"})
        raise AssertionError("Unexpected API route in synthetic UI test")

    monkeypatch.setattr(requests.Session, "request", fake_request)
    path = Path(__file__).parents[1] / "app" / "ui" / "streamlit_app.py"
    app = AppTest.from_file(str(path)).run()
    app.text_input[1].set_value(username)
    app.text_input[2].set_value("synthetic-password")
    app.button[0].click().run()

    assert not app.exception
    assert app.session_state["maskguard_identity"] == {"username": username, "role": role}
    assert app.session_state["maskguard_access_token"] == f"synthetic-{role.lower()}-token"
    assert "synthetic-password" not in repr(app.session_state)
    assert any(call[1].endswith("/auth/token") for call in calls)
    assert any(call[1].endswith("/users/me") for call in calls)
    assert ("Audit Log" in app.radio[0].options) is has_audit


def test_streamlit_query_submits_to_api_and_displays_treatment(monkeypatch):
    calls = []

    def fake_request(session, method, url, **kwargs):
        calls.append((method, url, kwargs))
        if url.endswith("/auth/token"):
            return FakeResponse(200, {"access_token": "synthetic-analyst-token", "token_type": "bearer", "expires_in": 900})
        if url.endswith("/users/me"):
            return FakeResponse(200, {"username": "demo_analyst", "role": "ANALYST"})
        if url.endswith("/schema"):
            return FakeResponse(200, {"customers": [{"column": "emailid", "classification": "PII_HIGH", "access": "P"}]})
        if url.endswith("/status"):
            return FakeResponse(200, {"banking_backend": "sqlite", "classification_summary": {"PII_HIGH": 1}, "backend_verification": "synthetic test", "integrity_evidence": "synthetic test"})
        if url.endswith("/query"):
            return FakeResponse(200, {
                "query_id": "synthetic-query", "returned_rows": 1,
                "rows": [{"emailid": "tok_synthetic"}],
                "masking_actions_by_column": {"emailid": "TOKENIZE"},
            })
        raise AssertionError("Unexpected API route in synthetic UI test")

    monkeypatch.setattr(requests.Session, "request", fake_request)
    path = Path(__file__).parents[1] / "app" / "ui" / "streamlit_app.py"
    app = AppTest.from_file(str(path)).run()
    app.text_input[1].set_value("demo_analyst")
    app.text_input[2].set_value("synthetic-password")
    app.button[0].click().run()
    app.radio[0].set_value("SQL Query").run()
    query_button = next(button for button in app.button if button.label == "Run query")
    query_button.click().run(timeout=10)

    assert not app.exception
    assert any(call[1].endswith("/query") for call in calls)
    assert app.session_state["maskguard_last_query_response"]["rows"] == [{"emailid": "tok_synthetic"}]
    assert any("Protected by backend masking policy" in element.value for element in app.info)


def test_streamlit_admin_audit_view_loads_existing_endpoint(monkeypatch):
    calls = []

    def fake_request(session, method, url, **kwargs):
        calls.append((method, url, kwargs))
        if url.endswith("/auth/token"):
            return FakeResponse(200, {"access_token": "synthetic-admin-token", "token_type": "bearer", "expires_in": 900})
        if url.endswith("/users/me"):
            return FakeResponse(200, {"username": "demo_admin", "role": "ADMIN"})
        if url.endswith("/schema"):
            return FakeResponse(200, {"customers": [{"column": "emailid", "classification": "PII_HIGH", "access": "P"}]})
        if url.endswith("/status"):
            return FakeResponse(200, {"banking_backend": "sqlite", "classification_summary": {"PII_HIGH": 1}, "backend_verification": "synthetic test", "integrity_evidence": "synthetic test"})
        if url.endswith("/audit"):
            return FakeResponse(200, [{
                "timestamp": "2026-12-14T00:00:00+00:00", "username": "demo_support",
                "role": "SUPPORT_AGENT", "query_id": "synthetic-query-id",
                "query_fingerprint": "safe-fingerprint", "outcome": "DENIED",
                "returned_rows": 0, "masking_actions": {}, "denied_reason": "COLUMN_ACCESS_DENIED",
            }])
        raise AssertionError("Unexpected API route in synthetic UI test")

    monkeypatch.setattr(requests.Session, "request", fake_request)
    path = Path(__file__).parents[1] / "app" / "ui" / "streamlit_app.py"
    app = AppTest.from_file(str(path)).run()
    app.text_input[1].set_value("demo_admin")
    app.text_input[2].set_value("synthetic-password")
    app.button[0].click().run(timeout=10)
    app.radio[0].set_value("Audit Log").run(timeout=10)
    next(button for button in app.button if button.label == "Load or refresh audit records").click().run(timeout=10)

    assert not app.exception
    assert any(call[1].endswith("/audit") for call in calls)
    assert app.session_state["maskguard_audit_records"][0]["outcome"] == "DENIED"


@pytest.mark.parametrize("url", [
    "http://remote.example.test", "https://user:password@example.test", "https://example.test/path",
])
def test_remote_http_and_credentialed_api_origins_are_rejected(url):
    with pytest.raises(ValueError):
        MaskguardAPIClient(url)


@pytest.mark.parametrize("url", [
    "http://api:8000",
    "http://localhost:8000",
    "https://example.com",
])
def test_api_url_validation_accepts_compose_internal_local_and_https_origins(url):
    assert validate_api_base_url(url) == url


def test_api_url_validation_still_rejects_remote_http():
    with pytest.raises(ValueError, match="Use HTTPS"):
        validate_api_base_url("http://example.com")


@pytest.mark.parametrize("url", [
    "http://user:password@api:8000",
    "https://example.com/path",
    "https://example.com?token=synthetic",
    "https://example.com#section",
])
def test_api_url_validation_rejects_credentials_paths_queries_and_fragments(url):
    with pytest.raises(ValueError):
        validate_api_base_url(url)
