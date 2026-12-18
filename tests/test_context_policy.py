import pytest
from sqlalchemy import create_engine

from security.context_policy import decide_context
from security.database import SQLiteBackend
from security.query_gateway import GatewayError, SQLQueryGateway


@pytest.mark.parametrize("role,purpose,table", [
    ("SUPPORT_AGENT", "customer_support", "customers"),
    ("ANALYST", "risk_analytics", "transactions"),
    ("AUDITOR", "audit_review", "kyc_records"),
])
def test_valid_purpose_and_role_scope(role, purpose, table):
    decision = decide_context(role, {table}, purpose)
    assert decision.allowed
    assert decision.rule_id.startswith("CTX_")


def test_missing_and_unsupported_purpose_are_explicit():
    missing = decide_context("ANALYST", {"customers"}, None)
    assert missing.allowed
    assert missing.rule_id == "CTX_MISSING_BASELINE"
    assert "without purpose-based expansion" in missing.reason
    unsupported = decide_context("ANALYST", {"customers"}, "free text please")
    assert not unsupported.allowed
    assert unsupported.rule_id == "CTX_PURPOSE_UNSUPPORTED"


def test_role_restriction_overrides_declared_purpose():
    decision = decide_context("SUPPORT_AGENT", {"customers"}, "risk_analytics")
    assert not decision.allowed
    assert decision.rule_id == "CTX_ROLE_PURPOSE_DENIED"


def test_context_does_not_bypass_base_column_policy_and_records_reason(tmp_path):
    from security.audit_store import AuditStore

    engine = create_engine("sqlite://")
    with engine.begin() as connection:
        connection.exec_driver_sql("CREATE TABLE customers (customer_id TEXT, emailid TEXT)")
        connection.exec_driver_sql("INSERT INTO customers VALUES ('SYN-C-1', 'fictional@example.test')")
    audit = AuditStore(tmp_path / "context-audit.sqlite3")
    gateway = SQLQueryGateway(engine=engine, backend=SQLiteBackend(), audit_store=audit, findings={
        "customers.customer_id": ("PII_HIGH",), "customers.emailid": ("PII_HIGH",),
    })
    try:
        with pytest.raises(GatewayError) as denied:
            gateway.execute("SELECT customer_id FROM customers", "SUPPORT_AGENT", purpose="customer_support")
        assert denied.value.code == "COLUMN_ACCESS_DENIED"
        allowed = gateway.execute("SELECT emailid FROM customers", "SUPPORT_AGENT", purpose="customer_support")
        assert allowed.policy_rule_id == "CTX_CUSTOMER_SUPPORT"
        assert "baseline role and column policy still applies" in allowed.decision_reason
        persisted = audit.list_events()[1]
        assert persisted.purpose == "customer_support"
        assert persisted.policy_rule_id == "CTX_CUSTOMER_SUPPORT"
        assert persisted.backend == "sqlite"
        assert persisted.event_hash and audit.verify_chain()
        with pytest.raises(GatewayError) as spoofed:
            gateway.execute("SELECT emailid FROM customers", "SUPPORT_AGENT", purpose="admin_override")
        assert spoofed.value.code == "CTX_PURPOSE_UNSUPPORTED"
    finally:
        engine.dispose()
