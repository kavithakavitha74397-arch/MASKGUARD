"""JWT creation and validation using one fixed HS256 algorithm."""

from __future__ import annotations

import os
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

import jwt

from api.user_store import UserIdentity, UserStore
from api.database_config import secret_from_environment


JWT_ALGORITHM = "HS256"
MIN_JWT_SECRET_BYTES = 32


class AuthenticationError(ValueError):
    """A deliberately non-specific authentication failure."""


@dataclass(frozen=True)
class JWTSettings:
    secret: str
    issuer: str = "maskguard"
    audience: str = "maskguard-api"
    access_minutes: int = 15

    def __post_init__(self) -> None:
        if not isinstance(self.secret, str) or len(self.secret.encode("utf-8")) < MIN_JWT_SECRET_BYTES:
            raise ValueError("JWT signing secret must contain at least 32 bytes")
        normalized_secret = self.secret.strip().lower()
        if (
            normalized_secret in {"replace-me", "change-me", "secret", "test"}
            or any(marker in normalized_secret for marker in ("replace-with", "placeholder", "your-secret"))
        ):
            raise ValueError("Configure a unique JWT signing secret")
        if not self.issuer or not self.audience:
            raise ValueError("JWT issuer and audience are required")
        if not 1 <= self.access_minutes <= 60:
            raise ValueError("JWT access lifetime must be between 1 and 60 minutes")

    @classmethod
    def from_environment(cls) -> "JWTSettings":
        secret = secret_from_environment("MASKGUARD_JWT_SECRET", "MASKGUARD_JWT_SECRET_FILE") or ""
        if not secret:
            raise ValueError("MASKGUARD_JWT_SECRET is required")
        try:
            minutes = int(os.environ.get("MASKGUARD_JWT_ACCESS_MINUTES", "15"))
        except ValueError:
            raise ValueError("Invalid JWT access lifetime configuration") from None
        return cls(
            secret=secret,
            issuer=os.environ.get("MASKGUARD_JWT_ISSUER", "maskguard"),
            audience=os.environ.get("MASKGUARD_JWT_AUDIENCE", "maskguard-api"),
            access_minutes=minutes,
        )


def create_access_token(user: UserIdentity, settings: JWTSettings, *, now: datetime | None = None) -> str:
    issued = now or datetime.now(timezone.utc)
    payload: dict[str, Any] = {
        "sub": user.username,
        "role": user.role,
        "iss": settings.issuer,
        "aud": settings.audience,
        "iat": issued,
        "exp": issued + timedelta(minutes=settings.access_minutes),
        "jti": secrets.token_urlsafe(18),
        "typ": "access",
    }
    return jwt.encode(payload, settings.secret, algorithm=JWT_ALGORITHM)


def verify_access_token(token: str, settings: JWTSettings, user_store: UserStore) -> UserIdentity:
    try:
        payload = jwt.decode(
            token,
            settings.secret,
            algorithms=[JWT_ALGORITHM],
            issuer=settings.issuer,
            audience=settings.audience,
            options={"require": ["sub", "role", "iss", "aud", "iat", "exp", "jti", "typ"]},
            leeway=0,
        )
        if payload.get("typ") != "access":
            raise AuthenticationError("Invalid credentials")
        username, role = payload.get("sub"), payload.get("role")
        if not isinstance(username, str) or not isinstance(role, str):
            raise AuthenticationError("Invalid credentials")
        user = user_store.get_user(username)
        if user is None or user.role != role:
            raise AuthenticationError("Invalid credentials")
        return user
    except AuthenticationError:
        raise
    except Exception:
        raise AuthenticationError("Invalid credentials") from None
