"""Separate SQLite credential store for API accounts.

This store is independent of the organizer banking database. Passwords are
only accepted at creation/login time and are persisted as Argon2 hashes.
"""

from __future__ import annotations

import os
import re
import sqlite3
import warnings
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping

from argon2 import PasswordHasher
from argon2.exceptions import VerificationError, VerifyMismatchError
from dotenv import load_dotenv


# Also supports `python -m api.user_store bootstrap-demo` from the project root.
load_dotenv()


ROLES = frozenset({"ADMIN", "SUPPORT_AGENT", "ANALYST", "AUDITOR"})
OPERATOR_ACCOUNTS = {
    "demo_analyst": "ANALYST",
    "demo_support": "SUPPORT_AGENT",
    "demo_auditor": "AUDITOR",
}
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,64}$")


@dataclass(frozen=True)
class UserIdentity:
    username: str
    role: str


class DuplicateUserError(ValueError):
    pass


class UserAuthorizationError(PermissionError):
    pass


class HiddenInputUnavailable(RuntimeError):
    """Raised when a password cannot be read with terminal echo disabled."""


class UserStore:
    def __init__(self, database_path: str | Path | None = None) -> None:
        configured = database_path or os.environ.get("MASKGUARD_AUTH_DB_PATH", "./maskguard_auth.sqlite3")
        self._in_memory = str(configured) == ":memory:"
        self.database_path = Path(configured).expanduser().resolve() if not self._in_memory else Path(":memory:")
        self._memory_connection: sqlite3.Connection | None = None
        banking_db = (
            Path(__file__).resolve().parents[1]
            / "B1_Smart_Data_Masking_PII"
            / "B1_Smart_Data_Masking_PII"
            / "sql"
            / "sqlite"
            / "saffron_bank.db"
        ).resolve()
        if self.database_path == banking_db:
            raise ValueError("Authentication database must be separate from banking data")
        self.hasher = PasswordHasher()
        self._dummy_hash = self.hasher.hash("MASKGUARD-DUMMY-VERIFICATION-ONLY")
        self.initialize()

    def _connect(self) -> sqlite3.Connection:
        if self._in_memory:
            if self._memory_connection is None:
                self._memory_connection = sqlite3.connect(":memory:", timeout=5, check_same_thread=False)
                self._memory_connection.row_factory = sqlite3.Row
            return self._memory_connection
        else:
            self.database_path.parent.mkdir(parents=True, exist_ok=True)
        connection = sqlite3.connect(str(self.database_path), timeout=5)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA busy_timeout = 5000")
        return connection

    def initialize(self) -> None:
        with self._connect() as connection:
            connection.execute(
                """CREATE TABLE IF NOT EXISTS api_users (
                    username TEXT PRIMARY KEY COLLATE NOCASE,
                    password_hash TEXT NOT NULL,
                    role TEXT NOT NULL CHECK (role IN ('ADMIN','SUPPORT_AGENT','ANALYST','AUDITOR')),
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                )"""
            )

    @staticmethod
    def _validated_username(username: str) -> str:
        if not isinstance(username, str) or not USERNAME_RE.fullmatch(username):
            raise ValueError("Username must be 3-64 letters, numbers, dots, underscores or hyphens")
        return username

    @staticmethod
    def _validated_role(role: str) -> str:
        normalized = role.upper() if isinstance(role, str) else ""
        if normalized not in ROLES:
            raise ValueError("Unsupported role")
        return normalized

    @staticmethod
    def _validated_password(password: str) -> str:
        if not isinstance(password, str) or len(password) < 12 or len(password) > 1024:
            raise ValueError("Password must contain at least 12 characters")
        return password

    def _insert_user(self, username: str, password: str, role: str) -> UserIdentity:
        username = self._validated_username(username)
        password = self._validated_password(password)
        role = self._validated_role(role)
        password_hash = self.hasher.hash(password)
        try:
            with self._connect() as connection:
                connection.execute(
                    "INSERT INTO api_users(username,password_hash,role) VALUES(?,?,?)",
                    (username, password_hash, role),
                )
        except sqlite3.IntegrityError:
            raise DuplicateUserError("Username already exists") from None
        return UserIdentity(username=username, role=role)

    def create_user(self, username: str, password: str, role: str, *, actor: UserIdentity) -> UserIdentity:
        """Create a user only when called by an authenticated ADMIN identity."""
        if not isinstance(actor, UserIdentity) or actor.role != "ADMIN":
            raise UserAuthorizationError("Only an administrator may create users")
        return self._insert_user(username, password, role)

    def provision_operator_account(
        self,
        username: str,
        role: str,
        *,
        admin_username: str,
        admin_password: str,
        password: str,
    ) -> UserIdentity:
        """Authenticate an existing ADMIN and create one allowlisted account."""
        expected_role = OPERATOR_ACCOUNTS.get(username)
        if expected_role is None or role != expected_role:
            raise UserAuthorizationError("Account is not an approved operator provisioning target")
        actor = self.authenticate(admin_username, admin_password)
        if actor is None or actor.role != "ADMIN":
            raise UserAuthorizationError("Administrator authentication failed")
        return self.create_user(username, password, role, actor=actor)

    def provision_first_admin(self, username: str, password: str) -> UserIdentity:
        """Atomically create the first ADMIN only while the user table is empty."""
        username = self._validated_username(username)
        password = self._validated_password(password)
        role = "ADMIN"
        password_hash = self.hasher.hash(password)
        try:
            with self._connect() as connection:
                # Serialize competing first-admin attempts before checking the
                # invariant. The check and insert share one transaction.
                connection.execute("BEGIN IMMEDIATE")
                count = connection.execute("SELECT COUNT(*) FROM api_users").fetchone()[0]
                if count != 0:
                    raise UserAuthorizationError("First administrator provisioning is allowed only for an empty user store")
                connection.execute(
                    "INSERT INTO api_users(username,password_hash,role) VALUES(?,?,?)",
                    (username, password_hash, role),
                )
        except sqlite3.IntegrityError:
            raise DuplicateUserError("Unable to provision the first administrator") from None
        return UserIdentity(username=username, role=role)

    def bootstrap_demo_users(
        self,
        passwords: Mapping[str, str] | None = None,
        *,
        environment: str | None = None,
        enabled: bool | None = None,
    ) -> list[UserIdentity]:
        """Explicit development bootstrap; requires four runtime passwords."""
        environment = environment if environment is not None else os.environ.get("MASKGUARD_ENV", "production")
        enabled = enabled if enabled is not None else os.environ.get("MASKGUARD_ENABLE_DEMO_BOOTSTRAP", "false").lower() == "true"
        if environment.lower() != "development" or not enabled:
            raise UserAuthorizationError("Demo bootstrap is disabled")
        env_names = {
            "ADMIN": "MASKGUARD_DEMO_ADMIN_PASSWORD",
            "SUPPORT_AGENT": "MASKGUARD_DEMO_SUPPORT_AGENT_PASSWORD",
            "ANALYST": "MASKGUARD_DEMO_ANALYST_PASSWORD",
            "AUDITOR": "MASKGUARD_DEMO_AUDITOR_PASSWORD",
        }
        supplied = dict(passwords or {})
        users = (
            ("demo_admin", "ADMIN"),
            ("demo_support", "SUPPORT_AGENT"),
            ("demo_analyst", "ANALYST"),
            ("demo_auditor", "AUDITOR"),
        )
        passwords_by_role: dict[str, str] = {}
        for username, role in users:
            password = supplied.get(role) or os.environ.get(env_names[role])
            if not password:
                raise ValueError(f"Missing configured password for {role}")
            self._validated_password(password)
            passwords_by_role[role] = password
        if len(set(passwords_by_role.values())) != len(users):
            raise ValueError("Demo account passwords must be distinct")

        return [
            self._insert_user(username, passwords_by_role[role], role)
            for username, role in users
        ]

    def get_user(self, username: str) -> UserIdentity | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT username, role FROM api_users WHERE username = ?", (username,)
            ).fetchone()
        return UserIdentity(row["username"], row["role"]) if row else None

    def authenticate(self, username: str, password: str) -> UserIdentity | None:
        if not isinstance(username, str) or not isinstance(password, str):
            return None
        with self._connect() as connection:
            row = connection.execute(
                "SELECT username, password_hash, role FROM api_users WHERE username = ?", (username,)
            ).fetchone()
        encoded = row["password_hash"] if row else self._dummy_hash
        try:
            valid = self.hasher.verify(encoded, password)
        except (VerificationError, VerifyMismatchError, ValueError):
            valid = False
        if not valid or row is None:
            return None
        return UserIdentity(row["username"], row["role"])


def main() -> None:
    """Run a supported account provisioning operation using environment config."""
    import argparse

    parser = argparse.ArgumentParser(description="MASKGUARD account provisioning")
    parser.add_argument("command", choices=("bootstrap-demo", "provision-first-admin", "provision-account"))
    parser.add_argument("username", nargs="?")
    parser.add_argument("role", nargs="?", choices=sorted(ROLES))
    args = parser.parse_args()
    try:
        store = UserStore()
        if args.command == "bootstrap-demo":
            store.bootstrap_demo_users()
            print("Four development demo accounts created; passwords were not displayed.")
        elif args.command == "provision-first-admin":
            username = input("First ADMIN username: ")
            password = _read_hidden_password("First ADMIN password: ")
            confirmation = _read_hidden_password("Confirm password: ")
            if password != confirmation:
                raise ValueError("Passwords do not match")
            user = store.provision_first_admin(username, password)
            print(f"First ADMIN account {user.username!r} provisioned.")
        else:
            if args.username is None or args.role is None:
                raise ValueError("A username and role are required")
            admin_username = input("Existing ADMIN username: ")
            admin_password = _read_hidden_password("Existing ADMIN password: ")
            password = _read_hidden_password("New account password: ")
            confirmation = _read_hidden_password("Confirm new account password: ")
            if password != confirmation:
                raise ValueError("Passwords do not match")
            user = store.provision_operator_account(
                args.username,
                args.role,
                admin_username=admin_username,
                admin_password=admin_password,
                password=password,
            )
            print(f"Account {user.username!r} with role {user.role} provisioned.")
    except HiddenInputUnavailable:
        raise SystemExit("Hidden password input is unavailable; use an interactive terminal.") from None
    except (ValueError, UserAuthorizationError, DuplicateUserError):
        # These errors intentionally contain no credential data.
        raise SystemExit("Account provisioning was refused; verify the username, password, and empty user store.") from None
    except sqlite3.Error:
        raise SystemExit("Account provisioning failed because the authentication database could not be updated.") from None


def _read_hidden_password(prompt: str) -> str:
    """Read a password only if getpass can guarantee terminal echo is off."""
    import getpass

    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            return getpass.getpass(prompt)
    except (getpass.GetPassWarning, OSError, EOFError):
        raise HiddenInputUnavailable("Hidden password input is unavailable") from None


if __name__ == "__main__":
    main()
