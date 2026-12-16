"""Validated request and response models for the REST API."""

from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class TokenRequest(StrictModel):
    username: str = Field(min_length=3, max_length=64)
    password: str = Field(min_length=1, max_length=1024)


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int


class UserResponse(BaseModel):
    username: str
    role: str


class QueryRequest(StrictModel):
    sql: str = Field(min_length=1, max_length=100_000)
    parameters: dict[str, Any] = Field(default_factory=dict)


class QueryResponse(BaseModel):
    query_id: str
    returned_rows: int
    rows: list[dict[str, Any]]
    # Additive metadata lets clients label protected versus approved FULL
    # values without reproducing gateway policy or inspecting cell contents.
    masking_actions_by_column: dict[str, str] = Field(default_factory=dict)


class AuditResponse(BaseModel):
    timestamp: str
    username: str | None
    role: str
    query_id: str
    query_fingerprint: str
    outcome: str
    returned_rows: int
    masking_actions: dict[str, int]
    denied_reason: str | None


class HealthResponse(BaseModel):
    status: str = "ok"
