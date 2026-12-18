"""Small, testable HTTP client for the existing MASKGUARD API."""

from __future__ import annotations

from typing import Any, Mapping
from urllib.parse import urlsplit

import requests


ROLES = frozenset({"SUPPORT_AGENT", "ANALYST", "ADMIN", "AUDITOR"})


class APIError(RuntimeError):
    """Safe client error that never includes request bodies or credentials."""

    def __init__(self, status_code: int, message: str) -> None:
        self.status_code = status_code
        self.safe_message = message
        super().__init__(message)


def validate_api_base_url(value: str) -> str:
    """Require HTTPS remotely; permit plain HTTP only for local development."""
    candidate = value.strip().rstrip("/")
    parsed = urlsplit(candidate)
    if not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment or parsed.path:
        raise ValueError("Enter an API origin such as http://127.0.0.1:8000")
    local_hosts = {"localhost", "127.0.0.1", "::1", "api"}
    if parsed.scheme != "https" and not (parsed.scheme == "http" and parsed.hostname.casefold() in local_hosts):
        raise ValueError("Use HTTPS for remote API connections")
    return candidate


class MaskguardAPIClient:
    """Calls the existing API; it has no role selection or SQL execution path."""

    def __init__(self, base_url: str, *, session: Any | None = None, timeout: float = 10.0) -> None:
        self.base_url = validate_api_base_url(base_url)
        self._session = session or requests.Session()
        self.timeout = timeout

    @staticmethod
    def _error_message(status_code: int, *, login: bool = False) -> str:
        if login and status_code == 401:
            return "Login failed. Check the username and password."
        if status_code == 401:
            return "Your session is invalid or expired. Sign in again."
        if status_code == 403:
            return "Your account is not permitted to perform this action."
        if status_code == 400:
            return "The query was denied or is not supported for this role."
        if status_code == 413:
            return "The request or result exceeded the configured size limit."
        if status_code == 429:
            return "Too many requests. Wait briefly and try again."
        return f"MASKGUARD API request failed (HTTP {status_code})."

    def _request(
        self,
        method: str,
        path: str,
        *,
        token: str | None = None,
        payload: Mapping[str, Any] | None = None,
        login: bool = False,
    ) -> Any:
        headers = {"Accept": "application/json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        try:
            response = self._session.request(
                method,
                f"{self.base_url}{path}",
                headers=headers,
                json=dict(payload) if payload is not None else None,
                timeout=self.timeout,
            )
        except requests.RequestException:
            raise APIError(0, "Cannot connect to the MASKGUARD API. Check that the backend is running and the API URL is correct.") from None
        if not 200 <= response.status_code < 300:
            raise APIError(response.status_code, self._error_message(response.status_code, login=login)) from None
        try:
            return response.json()
        except (ValueError, AttributeError):
            raise APIError(response.status_code, "MASKGUARD returned an invalid response.") from None

    def authenticate(self, username: str, password: str) -> tuple[str, dict[str, str]]:
        """Log in, then trust the role returned by `/users/me`."""
        token_payload = self._request(
            "POST", "/auth/token", payload={"username": username, "password": password}, login=True
        )
        token = token_payload.get("access_token") if isinstance(token_payload, dict) else None
        if not isinstance(token, str) or not token:
            raise APIError(502, "MASKGUARD returned an invalid login response.")
        identity = self.current_user(token)
        return token, identity

    def current_user(self, token: str) -> dict[str, str]:
        identity = self._request("GET", "/users/me", token=token)
        if (
            not isinstance(identity, dict)
            or not isinstance(identity.get("username"), str)
            or identity.get("role") not in ROLES
        ):
            raise APIError(502, "MASKGUARD returned an invalid identity response.")
        return {"username": identity["username"], "role": identity["role"]}

    def query(self, token: str, sql: str, parameters: Mapping[str, Any], purpose: str | None = None) -> dict[str, Any]:
        payload = {"sql": sql, "parameters": dict(parameters)}
        if purpose is not None:
            payload["purpose"] = purpose
        response = self._request(
            "POST", "/query", token=token,
            payload=payload,
        )
        if not isinstance(response, dict) or not isinstance(response.get("rows"), list):
            raise APIError(502, "MASKGUARD returned an invalid query response.")
        return response

    def audit(self, token: str) -> list[dict[str, Any]]:
        response = self._request("GET", "/audit", token=token)
        if not isinstance(response, list) or any(not isinstance(item, dict) for item in response):
            raise APIError(502, "MASKGUARD returned an invalid audit response.")
        return response

    def schema(self, token: str) -> dict[str, list[dict[str, str]]]:
        response = self._request("GET", "/schema", token=token)
        if not isinstance(response, dict) or any(not isinstance(value, list) for value in response.values()):
            raise APIError(502, "MASKGUARD returned an invalid schema response.")
        return response

    def status(self, token: str) -> dict[str, Any]:
        response = self._request("GET", "/status", token=token)
        if not isinstance(response, dict):
            raise APIError(502, "MASKGUARD returned an invalid status response.")
        return response

    def scanner(self, token: str) -> dict[str, Any]:
        response = self._request("GET", "/scanner", token=token)
        if not isinstance(response, dict) or not isinstance(response.get("findings"), list):
            raise APIError(502, "MASKGUARD returned an invalid scanner response.")
        return response

    def readiness(self, token: str) -> list[dict[str, str]]:
        response = self._request("GET", "/readiness", token=token)
        if not isinstance(response, list) or any(not isinstance(item, dict) for item in response):
            raise APIError(502, "MASKGUARD returned an invalid readiness response.")
        return response


def treatment_groups(actions: Mapping[str, str]) -> tuple[list[str], list[tuple[str, str]]]:
    """Separate approved FULL outputs from all protected output treatments."""
    unmasked = sorted(name for name, action in actions.items() if action == "FULL")
    protected = sorted(
        ((name, action) for name, action in actions.items() if action != "FULL"),
        key=lambda item: item[0].casefold(),
    )
    return unmasked, protected


def role_label(role: str) -> str:
    return {
        "SUPPORT_AGENT": "SUPPORT",
        "ANALYST": "ANALYST",
        "ADMIN": "ADMIN",
        "AUDITOR": "AUDITOR",
    }.get(role, "UNKNOWN")


def role_description(role: str) -> str:
    return {
        "SUPPORT_AGENT": "Customer-support fields and approved exact lookups are available with masking. Other tables and columns are denied by the API.",
        "ANALYST": "Approved customer, transaction, account, branch, card, and loan fields are available under the API policy. Sensitive outputs remain protected.",
        "ADMIN": "Broad reviewed table access is available. Only four approved customer fields may be returned unmasked; financial values remain restricted.",
        "AUDITOR": "Review access spans approved tables, with PII and financial values still masked or redacted.",
    }.get(role, "The API controls all data access.")


def available_pages(role: str) -> tuple[str, ...]:
    """Presentation only; `/audit` independently checks authorization."""
    common = ("Dashboard", "Database Overview", "Classification", "SQL Query")
    return common + (("Scanner Results", "Audit Log", "System Health") if role == "ADMIN" else ())
