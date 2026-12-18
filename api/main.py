"""FastAPI application exposing authenticated, masked read-only queries."""

from __future__ import annotations

import json
import os
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Awaitable, Callable

from dotenv import load_dotenv

from fastapi import Depends, FastAPI, HTTPException, Request, status
from fastapi.responses import JSONResponse

from api.auth import JWTSettings, create_access_token
from api.database_config import banking_backend_from_environment, database_url_from_environment
from api.dependencies import SlidingWindowLimiter, admin_user, current_user, enforce_limit
from api.readiness import inspect_readiness
from api.schemas import AuditResponse, HealthResponse, QueryRequest, QueryResponse, TokenRequest, TokenResponse, UserResponse
from api.user_store import UserIdentity, UserStore
from security.audit_store import AuditStore
from security.query_gateway import GatewayError, SQLQueryGateway
from security.query_gateway import DEFAULT_DATABASE


# Make local `.env` configuration work for direct Uvicorn and module starts.
# Existing process environment variables retain precedence.
load_dotenv()


def _ensure_separate_database_paths(database_path: str | Path | None, auth_path: str | Path, audit_path: str | Path) -> None:
    """Reject aliased local database files before auth/audit initialization.

    A PostgreSQL URL is not a filesystem path; PostgreSQL separation is
    enforced with a dedicated SELECT-only login and separate SQLite stores.
    """
    values = [auth_path, audit_path]
    if database_path is not None and "://" not in str(database_path):
        values.insert(0, database_path)
    paths = [Path(value).expanduser().resolve() for value in values]
    for index, left in enumerate(paths):
        for right in paths[index + 1:]:
            same_file = left == right
            if not same_file and left.exists() and right.exists():
                try:
                    same_file = os.path.samefile(left, right)
                except OSError:
                    same_file = False
            if same_file:
                raise ValueError("Organizer, authentication, and audit databases must be separate")


class RequestSizeLimitMiddleware:
    """ASGI middleware enforcing a body cap even without Content-Length."""

    def __init__(self, app: Any, max_bytes: int) -> None:
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope: dict[str, Any], receive: Callable[..., Awaitable[dict[str, Any]]], send: Callable[..., Awaitable[None]]) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        headers = dict(scope.get("headers", []))
        raw_length = headers.get(b"content-length")
        if raw_length:
            try:
                if int(raw_length) > self.max_bytes:
                    await self._too_large(send)
                    return
            except ValueError:
                await self._too_large(send)
                return
        body = bytearray()
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            body.extend(message.get("body", b""))
            if len(body) > self.max_bytes:
                await self._too_large(send)
                return
            if not message.get("more_body", False):
                break

        delivered = False

        async def replay() -> dict[str, Any]:
            nonlocal delivered
            if delivered:
                return {"type": "http.disconnect"}
            delivered = True
            return {"type": "http.request", "body": bytes(body), "more_body": False}

        await self.app(scope, replay, send)

    @staticmethod
    async def _too_large(send: Callable[..., Awaitable[None]]) -> None:
        content = json.dumps({"detail": "Request body too large"}).encode("utf-8")
        await send({"type": "http.response.start", "status": 413, "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(content)).encode())]})
        await send({"type": "http.response.body", "body": content})


def create_app(
    *,
    gateway: SQLQueryGateway | None = None,
    user_store: UserStore | None = None,
    audit_store: AuditStore | None = None,
    jwt_settings: JWTSettings | None = None,
    query_rate_per_minute: int | None = None,
    login_rate_per_minute: int | None = None,
    max_request_bytes: int | None = None,
) -> FastAPI:
    @asynccontextmanager
    async def lifespan(app: FastAPI):
        selected_backend = banking_backend_from_environment()
        database_url = database_url_from_environment() if selected_backend == "postgresql" else None
        database_path = os.environ.get("MASKGUARD_DATABASE_PATH") or str(DEFAULT_DATABASE)
        auth_path = os.environ.get("MASKGUARD_AUTH_DB_PATH", "./maskguard_auth.sqlite3")
        if app.state.user_store is not None and app.state.user_store.database_path != Path(":memory:"):
            auth_path = str(app.state.user_store.database_path)
        audit_path = os.environ.get("MASKGUARD_AUDIT_DB_PATH", "./maskguard_audit.sqlite3")
        _ensure_separate_database_paths(database_url or database_path, auth_path, audit_path)

        if app.state.jwt_settings is None:
            app.state.jwt_settings = JWTSettings.from_environment()
        if app.state.user_store is None:
            app.state.user_store = UserStore(auth_path)
        protected_paths: list[str] = [auth_path]
        if database_url is None:
            protected_paths.extend([str(DEFAULT_DATABASE), database_path])
        if app.state.gateway is not None and app.state.gateway.backend.dialect_name == "sqlite" and not app.state.gateway.database_path.startswith("<"):
            protected_paths.append(app.state.gateway.database_path)
        if app.state.audit_store is None:
            app.state.audit_store = AuditStore(audit_path, forbidden_paths=protected_paths)
        else:
            app.state.audit_store.ensure_separate(protected_paths)
        try:
            if app.state.gateway is None:
                if database_url:
                    app.state.gateway = SQLQueryGateway(database_url=database_url, audit_store=app.state.audit_store)
                else:
                    app.state.gateway = SQLQueryGateway(database_path=database_path, audit_store=app.state.audit_store)
            else:
                app.state.gateway.audit_store = app.state.audit_store
            yield
        finally:
            if app.state.owns_gateway and app.state.gateway is not None:
                app.state.gateway.close()
            if app.state.owns_audit_store and app.state.audit_store is not None:
                app.state.audit_store.close()

    app = FastAPI(title="MASKGUARD API", version="1.0.0", docs_url="/docs", redoc_url=None, lifespan=lifespan)
    app.add_middleware(RequestSizeLimitMiddleware, max_bytes=max_request_bytes or int(os.environ.get("MASKGUARD_MAX_REQUEST_BYTES", "65536")))
    app.state.gateway = gateway
    app.state.user_store = user_store
    app.state.audit_store = audit_store
    app.state.jwt_settings = jwt_settings
    app.state.owns_gateway = gateway is None
    app.state.owns_audit_store = audit_store is None
    app.state.limiters = {
        "query": SlidingWindowLimiter(query_rate_per_minute or int(os.environ.get("MASKGUARD_QUERY_RATE_PER_MINUTE", "30"))),
        "login": SlidingWindowLimiter(login_rate_per_minute or int(os.environ.get("MASKGUARD_LOGIN_RATE_PER_MINUTE", "10"))),
    }

    @app.exception_handler(Exception)
    async def safe_unexpected_error(request: Request, exc: Exception) -> JSONResponse:
        return JSONResponse(status_code=500, content={"detail": "Internal server error"})

    @app.get("/health", response_model=HealthResponse)
    async def health() -> HealthResponse:
        return HealthResponse()

    @app.post("/auth/token", response_model=TokenResponse)
    async def issue_token(body: TokenRequest, request: Request) -> TokenResponse:
        client = request.client.host if request.client else "unknown"
        enforce_limit(request, f"{client}:{body.username.casefold()}", "login")
        user = request.app.state.user_store.authenticate(body.username, body.password)
        if user is None:
            raise HTTPException(status_code=401, detail="Invalid username or password", headers={"WWW-Authenticate": "Bearer"})
        token = create_access_token(user, request.app.state.jwt_settings)
        return TokenResponse(access_token=token, expires_in=request.app.state.jwt_settings.access_minutes * 60)

    @app.get("/users/me", response_model=UserResponse)
    async def who_am_i(user: UserIdentity = Depends(current_user)) -> UserResponse:
        return UserResponse(username=user.username, role=user.role)

    @app.get("/schema")
    async def schema_overview(request: Request, user: UserIdentity = Depends(current_user)) -> dict[str, Any]:
        return request.app.state.gateway.schema_overview(user.role)

    @app.get("/status")
    async def system_status(request: Request, user: UserIdentity = Depends(current_user)) -> dict[str, Any]:
        gateway = request.app.state.gateway
        visible_schema = gateway.schema_overview(user.role)
        classifications: dict[str, int] = {}
        for columns in visible_schema.values():
            for column in columns:
                for label in column["classification"].split(","):
                    classifications[label] = classifications.get(label, 0) + 1
        return {
            "role": user.role,
            "banking_backend": gateway.backend.dialect_name,
            "visible_table_count": len(visible_schema),
            "visible_column_count": sum(len(columns) for columns in visible_schema.values()),
            "classification_summary": classifications,
            "backend_verification": "SQLite contract tests recorded; live selected database is not implied" if gateway.backend.dialect_name == "sqlite" else "Live PostgreSQL contract requires protected test database",
            "integrity_evidence": "Synthetic fixture report only; active database is not fingerprinted",
        }

    @app.get("/scanner")
    async def scanner_summary(request: Request, user: UserIdentity = Depends(admin_user)) -> dict[str, Any]:
        del user
        return request.app.state.gateway.scanner_summary()

    @app.get("/readiness")
    async def readiness_summary(user: UserIdentity = Depends(admin_user)) -> list[dict[str, str]]:
        del user
        return [
            {"name": item.name, "status": item.status, "detail": item.detail}
            for item in inspect_readiness()
        ]

    @app.post("/query", response_model=QueryResponse)
    async def query(body: QueryRequest, request: Request, user: UserIdentity = Depends(current_user)) -> QueryResponse:
        enforce_limit(request, user.username.casefold(), "query")
        try:
            result = request.app.state.gateway.execute(
                body.sql, user.role, body.parameters, user_identifier=user.username, purpose=body.purpose,
            )
        except GatewayError as error:
            status_code = 504 if error.code == "QUERY_TIMEOUT" else 413 if error.code in {"ROW_LIMIT_EXCEEDED", "RESULT_SIZE_LIMIT_EXCEEDED"} else 400
            raise HTTPException(status_code=status_code, detail="Query was rejected or could not be completed") from None
        except Exception:
            raise HTTPException(status_code=500, detail="Query execution failed") from None
        return QueryResponse(
            query_id=result.query_id,
            returned_rows=len(result.rows),
            rows=result.rows,
            masking_actions_by_column=result.masking_actions_by_column,
            policy_rule_id=result.policy_rule_id,
            decision_reason=result.decision_reason,
        )

    @app.get("/audit", response_model=list[AuditResponse])
    async def audit(request: Request, user: UserIdentity = Depends(admin_user)) -> list[AuditResponse]:
        del user
        events = request.app.state.audit_store.list_events()
        return [
            AuditResponse(
                event_id=event.event_id,
                timestamp=event.timestamp,
                username=event.user_identifier,
                role=event.role,
                query_id=event.query_id,
                query_fingerprint=event.query_fingerprint,
                outcome=event.outcome,
                returned_rows=event.returned_rows,
                masking_actions=dict(event.masking_actions),
                denied_reason=event.denied_reason,
                purpose=event.purpose,
                policy_rule_id=event.policy_rule_id,
                decision_reason=event.decision_reason,
                event_hash=event.event_hash,
                backend=event.backend,
            )
            for event in events
        ]

    return app


app = create_app()
