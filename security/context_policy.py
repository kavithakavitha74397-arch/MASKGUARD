"""Deterministic business-purpose constraints layered over role policy."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ContextDecision:
    allowed: bool
    rule_id: str
    reason: str
    purpose: str


PURPOSE_TABLES = {
    "general_read": None,
    "customer_support": frozenset({"customers", "accounts", "branches", "cards"}),
    "risk_analytics": frozenset({"customers", "accounts", "cards", "loan_applications", "transactions"}),
    "audit_review": frozenset({"customers", "accounts", "branches", "cards", "international_customers", "kyc_records", "loan_applications", "support_tickets", "transactions"}),
}
PURPOSE_ROLES = {
    "general_read": frozenset({"ADMIN", "ANALYST", "SUPPORT_AGENT", "AUDITOR"}),
    "customer_support": frozenset({"ADMIN", "SUPPORT_AGENT"}),
    "risk_analytics": frozenset({"ADMIN", "ANALYST"}),
    "audit_review": frozenset({"ADMIN", "AUDITOR"}),
}


def decide_context(role: str, tables: set[str], purpose: str | None) -> ContextDecision:
    """Purpose may further constrain a role but can never grant role access."""
    if purpose is None or not purpose.strip():
        return ContextDecision(True, "CTX_MISSING_BASELINE", "Purpose is missing; baseline role and masking policy applies without purpose-based expansion.", "unspecified")
    normalized = purpose.strip().casefold()
    if normalized not in PURPOSE_TABLES:
        return ContextDecision(False, "CTX_PURPOSE_UNSUPPORTED", "Purpose is not in the supported allowlist.", normalized)
    if role not in PURPOSE_ROLES[normalized]:
        return ContextDecision(False, "CTX_ROLE_PURPOSE_DENIED", "Authenticated role is not approved for this purpose.", normalized)
    permitted_tables = PURPOSE_TABLES[normalized]
    if permitted_tables is not None and any(table.casefold() not in permitted_tables for table in tables):
        return ContextDecision(False, "CTX_TABLE_PURPOSE_DENIED", "Requested table is outside the purpose scope.", normalized)
    return ContextDecision(True, f"CTX_{normalized.upper()}", "Purpose scope passed; baseline role and column policy still applies.", normalized)
