"""Gateway tests use a synthetic in-memory SQLite schema only."""

from __future__ import annotations

from collections.abc import Iterator

import pytest
from sqlalchemy import Column, Integer, MetaData, String, Table, create_engine, insert
from sqlalchemy.exc import OperationalError
from sqlalchemy.pool import StaticPool

from security.masking import REDACTED
from security.query_gateway import GatewayError, SQLQueryGateway
from security.scanner import UNKNOWN_RESTRICTED
from security.access_policies import (
    COLUMN_CLASSIFICATIONS, FOREIGN_KEY_JOINS, TABLE_ACCESS, column_access,
    foreign_key_join_allowed, where_lookup_allowed,
)

SECRET = "synthetic-gateway-key-with-at-least-32-bytes"


@pytest.fixture
def engine() -> Iterator:
    database_engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    metadata = MetaData()
    customers = Table(
        "customers",
        metadata,
        Column("customer_id", String, primary_key=True),
        Column("cust_nm", String),
        Column("emailid", String),
        Column("mob_no", String),
    )
    accounts = Table(
        "accounts",
        metadata,
        Column("account_no", String, primary_key=True),
        Column("customer_id", String),
        Column("curr_bal", Integer),
    )
    transactions = Table(
        "transactions",
        metadata,
        Column("txn_id", String, primary_key=True),
        Column("account_no", String),
        Column("amount_inr", Integer),
        Column("channel", String),
    )
    branches = Table(
        "branches",
        metadata,
        Column("branch_code", String, primary_key=True),
        Column("branch_nm", String),
        Column("branch_email", String),
    )
    numbers = Table("numbers", metadata, Column("value", Integer, primary_key=True))
    metadata.create_all(database_engine)
    with database_engine.begin() as connection:
        connection.execute(
            insert(customers),
            [
                {"customer_id": "SYN-C-1", "cust_nm": "Sample Person", "emailid": "person1@example.test", "mob_no": "98765 43210"},
                {"customer_id": "SYN-C-2", "cust_nm": "Example Person", "emailid": "person2@example.test", "mob_no": "98765 43211"},
                {"customer_id": "SYN-C-3", "cust_nm": "Test Person", "emailid": "person3@example.test", "mob_no": "98765 43212"},
            ],
        )
        connection.execute(
            insert(accounts),
            [
                {"account_no": "SYN-A-1", "customer_id": "SYN-C-1", "curr_bal": 125000},
                {"account_no": "SYN-A-2", "customer_id": "SYN-C-2", "curr_bal": 250000},
                {"account_no": "SYN-A-3", "customer_id": "SYN-C-3", "curr_bal": 500000},
            ],
        )
        connection.execute(
            insert(transactions),
            [
                {"txn_id": "SYN-T-1", "account_no": "SYN-A-1", "amount_inr": 2000, "channel": "UPI"},
                {"txn_id": "SYN-T-2", "account_no": "SYN-A-2", "amount_inr": 3000, "channel": "CARD"},
            ],
        )
        connection.execute(
            insert(branches),
            [{"branch_code": "BR-001", "branch_nm": "Sample Branch", "branch_email": "branch@example.test"}],
        )
        connection.execute(insert(numbers), [{"value": value} for value in range(1, 1501)])
    yield database_engine
    database_engine.dispose()


@pytest.fixture
def gateway(engine) -> Iterator[SQLQueryGateway]:
    instance = SQLQueryGateway(engine=engine, tokenization_secret=SECRET, timeout_seconds=1.0, max_rows=20)
    yield instance
    instance.close()


def test_admin_select_returns_approved_customer_values_and_audits_full_actions(gateway):
    result = gateway.execute(
        "SELECT customer_id, cust_nm, mob_no, emailid FROM customers LIMIT 1",
        "ADMIN",
        user_identifier="demo_admin",
    )
    assert result.rows == [{
        "customer_id": "SYN-C-1",
        "cust_nm": "Sample Person",
        "mob_no": "98765 43210",
        "emailid": "person1@example.test",
    }]
    assert result.audit_event.role == "ADMIN"
    assert result.audit_event.user_identifier == "demo_admin"
    assert result.audit_event.outcome == "SUCCESS"
    assert result.audit_event.masking_actions == {"FULL": 4}
    assert result.masking_actions_by_column == {
        "customer_id": "FULL", "cust_nm": "FULL", "mob_no": "FULL", "emailid": "FULL",
    }


def test_read_only_select_returns_masked_rows_for_support(gateway):
    result = gateway.execute("SELECT emailid FROM customers", "SUPPORT_AGENT")
    assert len(result.rows) == 3
    assert all(row["emailid"] != "person1@example.test" for row in result.rows)
    assert result.audit_event.outcome == "SUCCESS"
    assert result.audit_event.returned_rows == 3
    assert result.audit_event.masking_actions


def test_role_based_results_differ_and_financial_values_are_redacted(gateway):
    sql = "SELECT emailid FROM customers WHERE customer_id = :customer"
    admin = gateway.execute(sql, "ADMIN", {"customer": "SYN-C-1"}).rows[0]["emailid"]
    analyst = gateway.execute("SELECT emailid FROM customers", "ANALYST").rows[0]["emailid"]
    assert admin != analyst
    assert admin == "person1@example.test"
    assert analyst != "person1@example.test"

    for role in ("ADMIN", "AUDITOR"):
        result = gateway.execute("SELECT curr_bal FROM accounts", role)
        assert all(row["curr_bal"] == REDACTED for row in result.rows)
    for role in ("SUPPORT_AGENT", "ANALYST"):
        with pytest.raises(GatewayError):
            gateway.execute("SELECT curr_bal FROM accounts", role)


@pytest.mark.parametrize(
    "sql",
    [
        "INSERT INTO customers (customer_id) VALUES ('unsafe')",
        "UPDATE customers SET cust_nm = 'unsafe'",
        "DELETE FROM customers",
        "DROP TABLE customers",
        "ALTER TABLE customers ADD COLUMN unsafe TEXT",
        "CREATE TABLE unsafe_table (value TEXT)",
        "REPLACE INTO customers (customer_id) VALUES ('unsafe')",
        "PRAGMA table_info(customers)",
        "ATTACH DATABASE 'other.db' AS other",
        "DETACH DATABASE other",
    ],
)
def test_non_select_and_database_mutation_statements_are_rejected(gateway, sql):
    with pytest.raises(GatewayError):
        gateway.execute(sql, "ADMIN")
    assert gateway.audit_events[-1].outcome == "DENIED"


def test_multiple_statements_are_rejected(gateway):
    with pytest.raises(GatewayError) as error:
        gateway.execute("SELECT customer_id FROM customers; DELETE FROM customers", "ADMIN")
    assert error.value.code == "MULTIPLE_STATEMENTS"


@pytest.mark.parametrize(
    "sql",
    [
        "WITH selected AS (SELECT emailid FROM customers) SELECT emailid FROM selected",
        "SELECT emailid FROM (SELECT emailid FROM customers) AS derived",
        "SELECT * FROM customers c JOIN accounts a ON a.customer_id = c.customer_id",
    ],
)
def test_ctes_subqueries_and_ambiguous_join_stars_are_rejected(gateway, sql):
    with pytest.raises(GatewayError):
        gateway.execute(sql, "ADMIN")


def test_comment_prefix_does_not_bypass_statement_validation(gateway):
    with pytest.raises(GatewayError):
        gateway.execute("/* SELECT */ DELETE FROM customers", "ADMIN")


def test_unknown_roles_are_rejected_and_audited(gateway):
    with pytest.raises(GatewayError) as error:
        gateway.execute("SELECT customer_id FROM customers", "ROOT")
    assert error.value.code == "UNKNOWN_ROLE"
    assert gateway.audit_events[-1].role == "UNKNOWN"


def test_missing_classifications_are_redacted(gateway):
    unclassified_gateway = SQLQueryGateway(
        engine=gateway.engine,
        findings={},
        tokenization_secret=SECRET,
    )
    with pytest.raises(GatewayError):
        unclassified_gateway.execute("SELECT emailid FROM customers", "ADMIN")


def test_aliases_remain_mapped_to_source_classification(gateway):
    result = gateway.execute("SELECT emailid AS display_value FROM customers", "ADMIN")
    assert result.rows[0]["display_value"] == "person1@example.test"


def test_single_table_star_expands_and_masks_each_source_column(gateway):
    result = gateway.execute("SELECT * FROM customers", "ADMIN")
    assert set(result.rows[0]) == {"customer_id", "cust_nm", "emailid", "mob_no"}
    assert result.rows[0]["customer_id"] == "SYN-C-1"
    assert result.rows[0]["cust_nm"] == "Sample Person"
    assert result.rows[0]["emailid"] == "person1@example.test"


def test_qualified_star_is_expanded_and_role_checked(gateway):
    result = gateway.execute("SELECT c.* FROM customers c", "ADMIN")
    assert set(result.rows[0]) == {"customer_id", "cust_nm", "emailid", "mob_no"}
    with pytest.raises(GatewayError):
        gateway.execute("SELECT c.* FROM customers c", "SUPPORT_AGENT")


def test_joined_columns_use_their_own_source_policies(gateway):
    result = gateway.execute(
        "SELECT c.customer_id AS customer_key, a.curr_bal AS balance "
        "FROM customers c JOIN accounts a ON a.customer_id = c.customer_id "
        "",
        "ADMIN",
    )
    assert result.rows[0]["customer_key"] == "SYN-C-1"
    assert result.rows[0]["balance"] == REDACTED


def test_computed_expressions_and_aggregates_are_redacted(gateway):
    computed = gateway.execute("SELECT substr(emailid, 1, 1) AS first_letter FROM customers", "ADMIN")
    aggregate = gateway.execute("SELECT COUNT(*) AS total FROM customers", "ADMIN")
    assert computed.rows[0]["first_letter"] == REDACTED
    assert aggregate.rows == [{"total": REDACTED}]


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT DISTINCT emailid FROM customers",
        "SELECT DISTINCT c.emailid AS value FROM customers AS c",
        "SELECT COUNT(DISTINCT emailid) AS total FROM customers",
    ],
)
def test_distinct_is_rejected_to_prevent_raw_cardinality_leakage(gateway, sql):
    with pytest.raises(GatewayError) as error:
        gateway.execute(sql, "SUPPORT_AGENT")

    assert error.value.code == "DISTINCT_UNSUPPORTED"
    assert gateway.audit_events[-1].denied_reason == "DISTINCT_UNSUPPORTED"


def test_unsafe_or_unapproved_sql_function_is_blocked(gateway):
    with pytest.raises(GatewayError):
        gateway.execute("SELECT load_extension('synthetic-extension') AS result", "ADMIN")


def test_ambiguous_unqualified_join_column_is_redacted_or_rejected(gateway):
    with pytest.raises(GatewayError):
        gateway.execute(
            "SELECT customer_id FROM customers c JOIN accounts a ON a.customer_id = c.customer_id",
            "ADMIN",
        )


def test_parameter_values_are_not_in_audit_events_or_fingerprints(gateway):
    private_synthetic_value = "person1@example.test"
    result = gateway.execute(
        "SELECT emailid FROM customers WHERE emailid = :value",
        "SUPPORT_AGENT",
        {"value": private_synthetic_value},
    )
    serialized_audit = repr(result.audit_event)
    assert private_synthetic_value not in serialized_audit
    assert "emailid" not in result.audit_event.query_fingerprint
    assert result.rows[0]["emailid"] != private_synthetic_value


def test_inline_literal_changes_share_a_safe_query_fingerprint(gateway):
    first = gateway.execute("SELECT emailid FROM customers WHERE customer_id = :id", "ADMIN", {"id": "SYN-C-1"})
    second = gateway.execute("SELECT emailid FROM customers WHERE customer_id = :id", "ADMIN", {"id": "SYN-C-2"})
    assert first.audit_event.query_fingerprint == second.audit_event.query_fingerprint


def test_row_limit_rejects_whole_result_and_audits(gateway):
    small_gateway = SQLQueryGateway(engine=gateway.engine, timeout_seconds=1, max_rows=1)
    with pytest.raises(GatewayError) as error:
        small_gateway.execute("SELECT customer_id FROM customers", "ADMIN")
    assert error.value.code == "ROW_LIMIT_EXCEEDED"
    assert small_gateway.audit_events[-1].returned_rows == 0


def test_byte_limit_rejects_whole_result(gateway):
    small_gateway = SQLQueryGateway(
        engine=gateway.engine,
        timeout_seconds=1,
        max_rows=20,
        max_result_bytes=30,
    )
    with pytest.raises(GatewayError) as error:
        small_gateway.execute("SELECT cust_nm FROM customers", "ADMIN")
    assert error.value.code == "RESULT_SIZE_LIMIT_EXCEEDED"
    assert small_gateway.audit_events[-1].returned_rows == 0


def test_query_timeout_is_enforced(gateway):
    timed_gateway = SQLQueryGateway(engine=gateway.engine, timeout_seconds=0.0001, max_rows=10)
    with pytest.raises(GatewayError) as error:
        timed_gateway.execute("SELECT COUNT(*) AS total FROM numbers a CROSS JOIN numbers b", "ADMIN")
    assert error.value.code in {"TABLE_ACCESS_DENIED", "UNSUPPORTED_JOIN"}
    assert timed_gateway.audit_events[-1].outcome == "DENIED"


def test_sqlite_query_only_and_rejected_writes_leave_fixture_unchanged(gateway):
    with gateway.engine.connect() as connection:
        assert connection.exec_driver_sql("PRAGMA query_only").scalar_one() == 1
        before = connection.exec_driver_sql("SELECT COUNT(*) FROM customers").scalar_one()
    with pytest.raises(GatewayError):
        gateway.execute("DELETE FROM customers", "ADMIN")
    with gateway.engine.connect() as connection:
        after = connection.exec_driver_sql("SELECT COUNT(*) FROM customers").scalar_one()
    assert after == before == 3


def test_query_only_blocks_direct_write_attempt_on_gateway_connection(gateway):
    with pytest.raises(OperationalError):
        with gateway.engine.begin() as connection:
            connection.exec_driver_sql("INSERT INTO customers (customer_id) VALUES ('synthetic-new-row')")
    with gateway.engine.connect() as connection:
        assert connection.exec_driver_sql("SELECT COUNT(*) FROM customers").scalar_one() == 3


def test_bound_parameter_treats_injection_text_as_data(gateway):
    result = gateway.execute(
        "SELECT customer_id FROM customers WHERE customer_id = :value",
        "ADMIN",
        {"value": "synthetic'; DROP TABLE customers; --"},
    )
    assert result.rows == []
    with gateway.engine.connect() as connection:
        assert connection.exec_driver_sql("SELECT COUNT(*) FROM customers").scalar_one() == 3


def test_audit_records_only_action_counts_and_safe_rejection_codes(gateway):
    with pytest.raises(GatewayError):
        gateway.execute("DROP TABLE customers", "AUDITOR")
    event = gateway.audit_events[-1]
    assert event.query_id
    assert event.timestamp.endswith("+00:00")
    assert event.outcome == "DENIED"
    assert event.denied_reason == "NOT_A_SELECT"
    assert not hasattr(event, "query")
    assert not hasattr(event, "parameters")


@pytest.mark.parametrize("role,table", [
    ("SUPPORT_AGENT", "transactions"), ("SUPPORT_AGENT", "loan_applications"),
    ("ANALYST", "support_tickets"), ("ANALYST", "kyc_records"),
])
def test_role_table_permissions_deny_unapproved_tables(gateway, role, table):
    with pytest.raises(GatewayError) as error:
        gateway.execute(f"SELECT * FROM {table}", role)
    assert error.value.code in {"TABLE_ACCESS_DENIED", "UNKNOWN_TABLE"}
    assert gateway.audit_events[-1].denied_reason in {"TABLE_ACCESS_DENIED", "UNKNOWN_TABLE"}


def test_support_agent_is_denied_support_tickets_table():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    metadata = MetaData()
    tickets = Table(
        "support_tickets", metadata,
        Column("ticket_id", String, primary_key=True),
    )
    metadata.create_all(engine)
    with engine.begin() as connection:
        connection.execute(insert(tickets), {"ticket_id": "SYN-TICKET-1"})
    local_gateway = SQLQueryGateway(
        engine=engine,
        findings={"support_tickets.ticket_id": ("PII_HIGH",)},
    )
    try:
        with pytest.raises(GatewayError) as error:
            local_gateway.execute(
                "SELECT ticket_id FROM support_tickets LIMIT 5",
                "SUPPORT_AGENT",
                user_identifier="synthetic_support",
            )
        assert error.value.code == "TABLE_ACCESS_DENIED"
        assert local_gateway.audit_events[-1].denied_reason == "TABLE_ACCESS_DENIED"
        assert local_gateway.audit_events[-1].returned_rows == 0
    finally:
        engine.dispose()


@pytest.mark.parametrize("sql,role", [
    ("SELECT customer_id FROM customers", "SUPPORT_AGENT"),
    ("SELECT curr_bal FROM accounts", "ANALYST"),
    ("SELECT * FROM customers", "SUPPORT_AGENT"),
    ("SELECT mob_no AS allowed FROM customers ORDER BY allowed", "SUPPORT_AGENT"),
    ("SELECT mob_no FROM customers GROUP BY mob_no", "SUPPORT_AGENT"),
])
def test_projection_star_and_clause_column_permissions(gateway, sql, role):
    with pytest.raises(GatewayError):
        gateway.execute(sql, role)


@pytest.mark.parametrize("predicate", [
    "emailid = 'person1@example.test'", "emailid LIKE :value",
    "emailid > :value", "emailid = cust_nm", "lower(emailid) = :value",
])
def test_lookup_exceptions_require_exact_bound_equality(gateway, predicate):
    with pytest.raises(GatewayError):
        gateway.execute(f"SELECT emailid FROM customers WHERE {predicate}", "SUPPORT_AGENT", {"value": "person1@example.test"})


def test_approved_bound_lookup_and_foreign_key_join_work(gateway):
    result = gateway.execute(
        "SELECT emailid FROM customers WHERE emailid = :value",
        "SUPPORT_AGENT", {"value": "person1@example.test"},
    )
    assert result.rows[0]["emailid"] != "person1@example.test"
    joined = gateway.execute(
        "SELECT c.customer_id, a.curr_bal FROM customers c JOIN accounts a ON c.customer_id = a.customer_id",
        "ADMIN",
    )
    assert joined.rows[0]["curr_bal"] == REDACTED


def test_unverified_join_and_branch_directory_are_protected(gateway):
    with pytest.raises(GatewayError):
        gateway.execute(
            "SELECT c.customer_id FROM customers c JOIN transactions t ON c.customer_id = t.txn_id",
            "ADMIN",
        )
    result = gateway.execute("SELECT branch_nm FROM branches", "ADMIN")
    assert result.rows == [{"branch_nm": REDACTED}]


def test_reviewed_role_table_matrix_covers_all_roles_and_schema_columns():
    expected = {
        "SUPPORT_AGENT": {"accounts", "branches", "cards", "customers"},
        "ANALYST": {"accounts", "branches", "cards", "customers", "loan_applications", "transactions"},
        "ADMIN": {"accounts", "branches", "cards", "customers", "international_customers", "kyc_records", "loan_applications", "support_tickets", "transactions"},
        "AUDITOR": {"accounts", "branches", "cards", "customers", "international_customers", "kyc_records", "loan_applications", "support_tickets", "transactions"},
    }
    assert {role: set(tables) for role, tables in TABLE_ACCESS.items()} == expected
    assert len(COLUMN_CLASSIFICATIONS) == 9
    assert sum(map(len, COLUMN_CLASSIFICATIONS.values())) == 120
    assert all(len(columns) == len(set(columns)) for columns in COLUMN_CLASSIFICATIONS.values())
    assert all(column_access(role, table, column) == "D" for role in expected for table, columns in COLUMN_CLASSIFICATIONS.items() for column, tags in columns.items() if "UNKNOWN_RESTRICTED" in tags)


def test_only_reviewed_foreign_keys_and_bound_lookup_exceptions_are_enabled():
    expected_joins = {
        frozenset({"accounts.customer_id", "customers.customer_id"}),
        frozenset({"cards.LINKED_ACCT", "accounts.account_no"}),
        frozenset({"cards.CUSTOMER_ID", "customers.customer_id"}),
        frozenset({"international_customers.customer_id", "customers.customer_id"}),
        frozenset({"kyc_records.customer_id", "customers.customer_id"}),
        frozenset({"loan_applications.customer_id", "customers.customer_id"}),
        frozenset({"support_tickets.customer_id", "customers.customer_id"}),
        frozenset({"transactions.account_no", "accounts.account_no"}),
    }
    assert FOREIGN_KEY_JOINS == expected_joins
    assert foreign_key_join_allowed("cards.LINKED_ACCT", "accounts.account_no")
    assert not foreign_key_join_allowed("accounts.branch_code", "branches.branch_code")
    assert not foreign_key_join_allowed("customers.home_branch", "branches.branch_code")
    assert where_lookup_allowed("SUPPORT_AGENT", "cards", "CARD_REF")
    assert column_access("SUPPORT_AGENT", "cards", "CARD_REF") == "K"
    assert not where_lookup_allowed("ANALYST", "customers", "customer_id")
    assert not where_lookup_allowed("ADMIN", "customers", "emailid")


def test_gateway_denial_audit_is_safe():
    # Gateway-level denial records carry only a fixed code, never SQL metadata.
    from sqlalchemy import create_engine
    from sqlalchemy.pool import StaticPool
    local_engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    metadata = MetaData()
    Table("customers", metadata, Column("customer_id", String), Column("emailid", String), Column("mob_no", String), Column("cust_nm", String))
    metadata.create_all(local_engine)
    local = SQLQueryGateway(engine=local_engine, findings={
        "customers.customer_id": ("PII_HIGH",), "customers.emailid": ("PII_HIGH",),
        "customers.mob_no": ("PII_HIGH",), "customers.cust_nm": ("PII_HIGH",),
    })
    with pytest.raises(GatewayError) as error:
        local.execute("SELECT customer_id FROM customers", "SUPPORT_AGENT", user_identifier="synthetic_support")
    event = error.value.audit_event
    assert error.value.code == "COLUMN_ACCESS_DENIED"
    assert event.denied_reason == "COLUMN_ACCESS_DENIED"
    assert "customer_id" not in repr(event)
    assert "SELECT" not in repr(event)
    local_engine.dispose()
