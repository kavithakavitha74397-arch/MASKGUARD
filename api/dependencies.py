"""Central authentication, authorization and rate-limit dependencies."""

from __future__ import annotations

import time
from collections import defaultdict, deque
from threading import Lock
from typing import Deque

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from api.auth import AuthenticationError, verify_access_token
from api.user_store import UserIdentity


bearer_scheme = HTTPBearer(auto_error=False)


async def current_user(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
) -> UserIdentity:
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required", headers={"WWW-Authenticate": "Bearer"})
    try:
        return verify_access_token(credentials.credentials, request.app.state.jwt_settings, request.app.state.user_store)
    except AuthenticationError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired credentials", headers={"WWW-Authenticate": "Bearer"}) from None


async def admin_user(user: UserIdentity = Depends(current_user)) -> UserIdentity:
    if user.role != "ADMIN":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Administrator access required")
    return user


class SlidingWindowLimiter:
    """In-memory per-identity request limiter. Counts are process-local."""

    def __init__(self, limit: int, window_seconds: int = 60) -> None:
        self.limit = limit
        self.window_seconds = window_seconds
        self._events: dict[str, Deque[float]] = defaultdict(deque)
        self._lock = Lock()

    def check(self, key: str) -> int | None:
        now = time.monotonic()
        with self._lock:
            events = self._events[key]
            while events and events[0] <= now - self.window_seconds:
                events.popleft()
            if len(events) >= self.limit:
                return max(1, int(self.window_seconds - (now - events[0])))
            events.append(now)
        return None


def enforce_limit(request: Request, key: str, limit_name: str) -> None:
    limiter: SlidingWindowLimiter = request.app.state.limiters[limit_name]
    retry = limiter.check(key)
    if retry is not None:
        raise HTTPException(status_code=429, detail="Request rate limit exceeded", headers={"Retry-After": str(retry)})
