"""Synthetic JWT and user-store tests."""

from datetime import datetime, timedelta, timezone
import getpass
import sys
import warnings

import jwt
import pytest

import api.user_store as user_store_module
from api.auth import AuthenticationError, JWTSettings, create_access_token, verify_access_token
from api.user_store import DuplicateUserError, UserAuthorizationError, UserIdentity, UserStore


SECRET = "synthetic-phase5-signing-secret-32-bytes-minimum"


@pytest.fixture
def store(tmp_path):
    instance = UserStore(tmp_path / "auth.sqlite3")
    instance.bootstrap_demo_users(
        {role: f"Synthetic-{role}-Password-928!" for role in ("ADMIN", "SUPPORT_AGENT", "ANALYST", "AUDITOR")},
        environment="development",
        enabled=True,
    )
    return instance


@pytest.fixture
def settings():
    return JWTSettings(SECRET)


def test_password_authentication_and_duplicate_username(store):
    assert store.authenticate("demo_admin", "Synthetic-ADMIN-Password-928!").role == "ADMIN"
    assert store.authenticate("demo_admin", "incorrect synthetic password") is None
    assert store.authenticate("unknown_user", "incorrect synthetic password") is None
    with pytest.raises(ValueError):
        store.bootstrap_demo_users(
            {role: f"Synthetic-{role}-Password-928!" for role in ("ADMIN", "SUPPORT_AGENT", "ANALYST", "AUDITOR")},
            environment="development", enabled=True,
        )


def test_token_round_trip_checks_live_user_role(store, settings):
    user = store.get_user("demo_analyst")
    token = create_access_token(user, settings)
    assert verify_access_token(token, settings, store) == user


def test_expired_token_rejected(store, settings):
    expired = create_access_token(
        UserIdentity("demo_admin", "ADMIN"), settings,
        now=datetime.now(timezone.utc) - timedelta(minutes=20),
    )
    with pytest.raises(AuthenticationError):
        verify_access_token(expired, settings, store)


def test_invalid_signature_and_tampered_token_rejected(store, settings):
    token = create_access_token(store.get_user("demo_admin"), settings)
    wrong_settings = JWTSettings("different-synthetic-signing-secret-32-bytes")
    for value, config in ((token, wrong_settings), (token[:-1] + ("A" if token[-1] != "A" else "B"), settings)):
        with pytest.raises(AuthenticationError):
            verify_access_token(value, config, store)


def test_jwt_configuration_requires_strong_secret():
    with pytest.raises(ValueError):
        JWTSettings("short")
    with pytest.raises(ValueError):
        JWTSettings("replace-with-random-secret-at-least-32-bytes")


def test_roles_cannot_be_self_assigned(store):
    with pytest.raises(Exception):
        store.create_user("new_user", "Synthetic-new-user-password-928!", "ADMIN", actor=UserIdentity("demo_analyst", "ANALYST"))
    with pytest.raises(Exception):
        store.bootstrap_demo_users(
            {role: f"Synthetic-{role}-Password-928!" for role in ("ADMIN", "SUPPORT_AGENT", "ANALYST", "AUDITOR")},
            environment="production", enabled=True,
        )


def test_demo_bootstrap_validates_all_passwords_before_writing(tmp_path):
    store = UserStore(tmp_path / "fresh-auth.sqlite3")
    repeated = {role: "Synthetic-same-password-928!" for role in ("ADMIN", "SUPPORT_AGENT", "ANALYST", "AUDITOR")}
    with pytest.raises(ValueError, match="distinct"):
        store.bootstrap_demo_users(repeated, environment="development", enabled=True)
    assert all(store.get_user(username) is None for username in (
        "demo_admin", "demo_support", "demo_analyst", "demo_auditor",
    ))


def test_first_admin_provisioning_creates_argon2_admin_only_in_empty_store(tmp_path):
    store = UserStore(tmp_path / "fresh-auth.sqlite3")

    user = store.provision_first_admin("initial_admin", "Synthetic-first-admin-password-928!")

    assert user == UserIdentity("initial_admin", "ADMIN")
    assert store.authenticate("initial_admin", "Synthetic-first-admin-password-928!") == user
    with store._connect() as connection:
        password_hash = connection.execute(
            "SELECT password_hash FROM api_users WHERE username = ?", ("initial_admin",)
        ).fetchone()[0]
    assert password_hash.startswith("$argon2")
    assert password_hash != "Synthetic-first-admin-password-928!"


def test_first_admin_provisioning_refuses_second_attempt(tmp_path):
    store = UserStore(tmp_path / "fresh-auth.sqlite3")
    store.provision_first_admin("initial_admin", "Synthetic-first-admin-password-928!")

    with pytest.raises(UserAuthorizationError, match="empty user store"):
        store.provision_first_admin("second_admin", "Synthetic-second-admin-password-928!")
    assert store.get_user("second_admin") is None


@pytest.mark.parametrize("password", ["short", "", "x" * 1025])
def test_first_admin_provisioning_rejects_invalid_password_without_writing(tmp_path, password):
    store = UserStore(tmp_path / "fresh-auth.sqlite3")

    with pytest.raises(ValueError, match="Password must"):
        store.provision_first_admin("initial_admin", password)
    assert store.get_user("initial_admin") is None


def test_first_admin_provisioning_refuses_any_existing_account(tmp_path):
    store = UserStore(tmp_path / "fresh-auth.sqlite3")
    store.create_user(
        "existing_user", "Synthetic-existing-user-password-928!", "ANALYST",
        actor=UserIdentity("operator", "ADMIN"),
    )

    with pytest.raises(UserAuthorizationError, match="empty user store"):
        store.provision_first_admin("initial_admin", "Synthetic-first-admin-password-928!")
    assert store.get_user("initial_admin") is None


@pytest.fixture
def operator_store(tmp_path):
    instance = UserStore(tmp_path / "operator-auth.sqlite3")
    instance.provision_first_admin("maskguard_admin", "Synthetic-existing-admin-password-928!")
    return instance


@pytest.mark.parametrize("username,role", [
    ("demo_analyst", "ANALYST"),
    ("demo_support", "SUPPORT_AGENT"),
    ("demo_auditor", "AUDITOR"),
])
def test_operator_account_provisioning_authenticates_admin_and_hashes_new_password(operator_store, username, role):
    new_password = f"Synthetic-{role}-operator-password-928!"
    created = operator_store.provision_operator_account(
        username, role,
        admin_username="maskguard_admin",
        admin_password="Synthetic-existing-admin-password-928!",
        password=new_password,
    )

    assert created == UserIdentity(username, role)
    assert operator_store.get_user(username) == created
    assert operator_store.authenticate(username, new_password) == created
    with operator_store._connect() as connection:
        stored_hash = connection.execute(
            "SELECT password_hash FROM api_users WHERE username = ?", (username,)
        ).fetchone()[0]
    assert stored_hash.startswith("$argon2")
    assert stored_hash != new_password


def test_operator_provisioning_rejects_invalid_admin_credentials(operator_store):
    with pytest.raises(UserAuthorizationError, match="authentication failed"):
        operator_store.provision_operator_account(
            "demo_analyst", "ANALYST",
            admin_username="maskguard_admin",
            admin_password="Incorrect-synthetic-password-928!",
            password="Synthetic-new-analyst-password-928!",
        )
    assert operator_store.get_user("demo_analyst") is None


def test_operator_provisioning_refuses_duplicate_without_changing_existing_accounts(operator_store):
    operator_store.provision_operator_account(
        "demo_analyst", "ANALYST",
        admin_username="maskguard_admin",
        admin_password="Synthetic-existing-admin-password-928!",
        password="Synthetic-original-analyst-password-928!",
    )
    with operator_store._connect() as connection:
        admin_hash_before = connection.execute(
            "SELECT password_hash FROM api_users WHERE username = ?", ("maskguard_admin",)
        ).fetchone()[0]
        analyst_hash_before = connection.execute(
            "SELECT password_hash FROM api_users WHERE username = ?", ("demo_analyst",)
        ).fetchone()[0]

    with pytest.raises(DuplicateUserError):
        operator_store.provision_operator_account(
            "demo_analyst", "ANALYST",
            admin_username="maskguard_admin",
            admin_password="Synthetic-existing-admin-password-928!",
            password="Synthetic-replacement-analyst-password-928!",
        )

    with operator_store._connect() as connection:
        assert connection.execute(
            "SELECT password_hash FROM api_users WHERE username = ?", ("maskguard_admin",)
        ).fetchone()[0] == admin_hash_before
        assert connection.execute(
            "SELECT password_hash FROM api_users WHERE username = ?", ("demo_analyst",)
        ).fetchone()[0] == analyst_hash_before
    assert operator_store.get_user("maskguard_admin") == UserIdentity("maskguard_admin", "ADMIN")


@pytest.mark.parametrize("username,role", [
    ("demo_admin", "ADMIN"),
    ("other_analyst", "ANALYST"),
    ("demo_analyst", "SUPPORT_AGENT"),
    ("demo_support", "ANALYST"),
    ("demo_auditor", "ADMIN"),
    ("demo_reader", "READER"),
])
def test_operator_provisioning_rejects_unapproved_roles_and_combinations(operator_store, username, role):
    with pytest.raises((UserAuthorizationError, ValueError)):
        operator_store.provision_operator_account(
            username, role,
            admin_username="maskguard_admin",
            admin_password="Synthetic-existing-admin-password-928!",
            password="Synthetic-not-provisioned-password-928!",
        )
    assert operator_store.get_user(username) is None


def test_operator_provisioning_never_creates_demo_admin_and_preserves_admin(operator_store):
    for username, role in (("demo_analyst", "ANALYST"), ("demo_support", "SUPPORT_AGENT"), ("demo_auditor", "AUDITOR")):
        operator_store.provision_operator_account(
            username, role,
            admin_username="maskguard_admin",
            admin_password="Synthetic-existing-admin-password-928!",
            password=f"Synthetic-{role}-no-demo-admin-password-928!",
        )

    assert operator_store.get_user("maskguard_admin") == UserIdentity("maskguard_admin", "ADMIN")
    assert operator_store.get_user("demo_admin") is None
    with operator_store._connect() as connection:
        rows = connection.execute("SELECT username, role FROM api_users ORDER BY username").fetchall()
    assert [(row["username"], row["role"]) for row in rows] == [
        ("demo_analyst", "ANALYST"),
        ("demo_auditor", "AUDITOR"),
        ("demo_support", "SUPPORT_AGENT"),
        ("maskguard_admin", "ADMIN"),
    ]


def test_operator_cli_accepts_successful_hidden_password_input(operator_store, monkeypatch, capsys):
    monkeypatch.setattr(user_store_module, "UserStore", lambda: operator_store)
    monkeypatch.setattr(sys, "argv", [
        "api.user_store", "provision-account", "demo_analyst", "ANALYST",
    ])
    monkeypatch.setattr("builtins.input", lambda _prompt: "maskguard_admin")
    password_values = iter((
        "Synthetic-existing-admin-password-928!",
        "Synthetic-hidden-cli-password-928!",
        "Synthetic-hidden-cli-password-928!",
    ))
    monkeypatch.setattr("getpass.getpass", lambda _prompt: next(password_values))

    user_store_module.main()

    assert operator_store.get_user("demo_analyst") == UserIdentity("demo_analyst", "ANALYST")
    assert operator_store.authenticate("demo_analyst", "Synthetic-hidden-cli-password-928!") == UserIdentity("demo_analyst", "ANALYST")
    output = capsys.readouterr().out
    assert "Synthetic-" not in output


def test_hidden_password_reader_refuses_getpass_echo_fallback(monkeypatch):
    def fallback_with_warning(_prompt):
        warnings.warn("password input may be echoed", getpass.GetPassWarning)
        return "Synthetic-echoed-password-928!"

    monkeypatch.setattr("getpass.getpass", fallback_with_warning)

    with pytest.raises(user_store_module.HiddenInputUnavailable):
        user_store_module._read_hidden_password("Password: ")


def test_operator_cli_creates_no_account_when_hidden_input_is_unavailable(
    operator_store, monkeypatch, capsys,
):
    monkeypatch.setattr(user_store_module, "UserStore", lambda: operator_store)
    monkeypatch.setattr(sys, "argv", [
        "api.user_store", "provision-account", "demo_support", "SUPPORT_AGENT",
    ])
    monkeypatch.setattr("builtins.input", lambda _prompt: "maskguard_admin")

    def unavailable(_prompt):
        warnings.warn("password input may be echoed", getpass.GetPassWarning)
        return "Synthetic-echoed-password-928!"

    monkeypatch.setattr("getpass.getpass", unavailable)
    with pytest.raises(SystemExit, match="Hidden password input is unavailable; use an interactive terminal"):
        user_store_module.main()

    assert operator_store.get_user("demo_support") is None
    assert operator_store.get_user("maskguard_admin") == UserIdentity("maskguard_admin", "ADMIN")
    captured = capsys.readouterr()
    assert "Synthetic-" not in captured.out
    assert "Synthetic-" not in captured.err
