"""Role-based table and column access policy for the nine-table BFSI schema.

Access grants permit projection only; masking remains a separate mandatory
step. Unknown or mismatched classifications are denied before execution.
"""

from __future__ import annotations

from types import MappingProxyType


TABLE_ACCESS = MappingProxyType({
    "SUPPORT_AGENT": frozenset({"accounts", "branches", "cards", "customers"}),
    "ANALYST": frozenset({
        "accounts", "branches", "cards", "customers", "loan_applications", "transactions",
    }),
    "ADMIN": frozenset({
        "accounts", "branches", "cards", "customers", "international_customers",
        "kyc_records", "loan_applications", "support_tickets", "transactions",
    }),
    "AUDITOR": frozenset({
        "accounts", "branches", "cards", "customers", "international_customers",
        "kyc_records", "loan_applications", "support_tickets", "transactions",
    }),
})

# This is the reviewed 120-column inventory and classification snapshot. New,
# missing, or differently classified columns fail closed until reviewed.
_CLASS_BY_TAG = {
    "P": ("PII_HIGH",),
    "F": ("FINANCIAL_CONFIDENTIAL",),
    "O": ("ORGANIZATIONAL_CONFIDENTIAL",),
    "PF": ("PII_HIGH", "FINANCIAL_CONFIDENTIAL"),
    "UR": ("UNKNOWN_RESTRICTED",),
}

_COLUMN_TAG_CODES = {
    "accounts": {
        "account_no": "PF", "customer_id": "P", "branch_code": "UR", "ifsc": "UR",
        "acct_type": "F", "curr_bal": "F", "open_dt": "UR", "acct_status": "F",
        "nominee_nm": "P", "nominee_rel": "UR", "od_limit_inr": "F", "int_rate_pct": "F",
        "extra_info": "UR", "last_txn_dt": "UR",
    },
    "branches": {
        "branch_code": "O", "ifsc": "O", "branch_nm": "O", "addr": "O", "city": "O",
        "state": "O", "pincode": "O", "branch_phone": "O", "branch_email": "O",
        "region": "UR", "opened_on": "UR",
    },
    "cards": {
        "CARD_REF": "P", "CUSTOMER_ID": "P", "LINKED_ACCT": "P", "CARD_NO": "PF",
        "CARD_NETWORK": "UR", "CARD_TYPE": "UR", "CARD_VARIANT": "UR", "NAME_ON_CARD": "P",
        "EXP_MM": "F", "EXP_YYYY": "F", "CREDIT_LIMIT": "F", "OUTSTANDING_AMT": "F",
        "CARD_STATUS": "F", "ISSUED_ON": "UR",
    },
    "customers": {
        "customer_id": "P", "cust_nm": "P", "gender": "UR", "dob_dt": "P", "mob_no": "P",
        "emailid": "P", "addr_line1": "P", "addr_line2": "P", "city": "P", "state": "P",
        "pincode": "P", "pita_nm": "P", "alt_mob": "P", "occupation": "UR", "segment": "UR",
        "risk_cat": "F", "home_branch": "UR", "customer_since": "UR", "preferred_lang": "UR",
        "last_login_ts": "P",
    },
    "international_customers": {
        "customer_id": "P", "ssn": "P", "us_addr": "P", "us_city": "P", "us_state": "P",
        "us_zip": "P", "us_phone": "P", "residency_status": "UR", "fatca_flag": "UR",
        "tax_form": "UR", "tin_country": "UR", "fatca_reported_on": "UR",
    },
    "kyc_records": {
        "kyc_id": "P", "customer_id": "P", "pan_no": "P", "aadhaar_no": "P",
        "ovd_type": "UR", "kyc_status": "UR", "kyc_mode": "UR", "verified_on": "UR",
        "verified_by": "UR", "next_review_dt": "UR", "kyc_meta": "P",
    },
    "loan_applications": {
        "app_id": "P", "customer_id": "P", "loan_type": "F", "applied_on": "UR",
        "amt_requested_inr": "F", "tenure_mths": "F", "declared_income_inr": "F",
        "employer_nm": "P", "emp_type": "UR", "credit_score": "F", "decision": "F",
        "sanctioned_amt_inr": "F", "roi_pct": "F", "col_7": "P", "remarks": "P",
    },
    "support_tickets": {
        "ticket_id": "P", "customer_id": "P", "created_ts": "UR", "channel": "UR",
        "category": "UR", "priority": "UR", "ticket_text": "PF", "notes": "PF",
        "status": "UR", "resolved_ts": "UR", "assigned_to": "UR",
    },
    "transactions": {
        "txn_id": "P", "account_no": "PF", "txn_ts": "F", "amount_inr": "F", "dr_cr": "F",
        "channel": "F", "counterparty": "P", "narration": "P", "ref_no": "P", "rrn": "P",
        "bal_after": "F", "txn_status": "F",
    },
}

COLUMN_CLASSIFICATIONS = MappingProxyType({
    table: MappingProxyType({column.casefold(): frozenset(_CLASS_BY_TAG[code]) for column, code in columns.items()})
    for table, columns in _COLUMN_TAG_CODES.items()
})

# P means projection may be considered, K means an explicitly approved lookup
# or FK key only. All other columns are denied for that role.
_SUPPORT_PROJECTION = {
    "customers": {"mob_no", "emailid", "alt_mob"},
    "accounts": {"account_no"},
    "branches": {"ifsc", "branch_nm", "addr", "city", "state", "pincode", "branch_phone", "branch_email"},
    "cards": {"CARD_NO"},
}
_SUPPORT_KEYS = {
    "customers": {"customer_id"},
    "accounts": {"customer_id"},
    "cards": {"CARD_REF", "CUSTOMER_ID", "LINKED_ACCT"},
}

_ANALYST_PROJECTION = {
    "branches": {"branch_code", "ifsc", "branch_nm", "addr", "city", "state", "pincode", "branch_phone", "branch_email"},
    "customers": {
        "customer_id", "cust_nm", "dob_dt", "mob_no", "emailid", "addr_line1", "addr_line2",
        "city", "state", "pincode", "pita_nm", "alt_mob", "last_login_ts",
    },
    "accounts": {"customer_id", "nominee_nm"},
    "cards": {"CARD_REF", "CUSTOMER_ID", "LINKED_ACCT", "NAME_ON_CARD"},
    "loan_applications": {"app_id", "customer_id", "employer_nm", "col_7", "remarks"},
    "transactions": {"txn_id", "counterparty", "narration", "ref_no", "rrn"},
}
_ANALYST_KEYS = {
    "accounts": {"account_no"},
    "transactions": {"account_no"},
}

_ROLE_PROJECTION = {
    "SUPPORT_AGENT": _SUPPORT_PROJECTION,
    "ANALYST": _ANALYST_PROJECTION,
}
_ROLE_KEYS = {
    "SUPPORT_AGENT": _SUPPORT_KEYS,
    "ANALYST": _ANALYST_KEYS,
}

_WHERE_LOOKUPS = {
    "SUPPORT_AGENT": frozenset({
        "customers.customer_id", "customers.mob_no", "customers.emailid", "customers.alt_mob",
        "accounts.account_no", "cards.CARD_REF",
    }),
    "ANALYST": frozenset(),
    "ADMIN": frozenset({"customers.customer_id"}),
    "AUDITOR": frozenset({"customers.customer_id"}),
}

# Only these actual foreign-key relationships are join-authorized. Entries
# with an unknown endpoint are intentionally omitted and therefore denied.
FOREIGN_KEY_JOINS = frozenset({
    frozenset({"accounts.customer_id", "customers.customer_id"}),
    frozenset({"cards.LINKED_ACCT", "accounts.account_no"}),
    frozenset({"cards.CUSTOMER_ID", "customers.customer_id"}),
    frozenset({"international_customers.customer_id", "customers.customer_id"}),
    frozenset({"kyc_records.customer_id", "customers.customer_id"}),
    frozenset({"loan_applications.customer_id", "customers.customer_id"}),
    frozenset({"support_tickets.customer_id", "customers.customer_id"}),
    frozenset({"transactions.account_no", "accounts.account_no"}),
})


def column_access(role: str, table: str, column: str) -> str:
    """Return P, K, or D for one source column, independently of masking."""
    table_key, column_key = table.casefold(), column.casefold()
    expected = COLUMN_CLASSIFICATIONS.get(table_key, {}).get(column_key)
    if expected is None:
        return "D"
    if "UNKNOWN_RESTRICTED" in expected:
        return "D"
    if table_key not in TABLE_ACCESS.get(role, frozenset()):
        return "D"
    role_projection = _ROLE_PROJECTION.get(role)
    if role_projection is None:  # ADMIN and AUDITOR: all statically classified columns only.
        return "P"
    if column_key in {name.casefold() for name in role_projection.get(table_key, set())}:
        return "P"
    role_keys = _ROLE_KEYS.get(role, {})
    if column_key in {name.casefold() for name in role_keys.get(table_key, set())}:
        return "K"
    return "D"


def expected_classification(table: str, column: str) -> frozenset[str] | None:
    return COLUMN_CLASSIFICATIONS.get(table.casefold(), {}).get(column.casefold())


def where_lookup_allowed(role: str, table: str, column: str) -> bool:
    return f"{table}.{column}".casefold() in {
        item.casefold() for item in _WHERE_LOOKUPS.get(role, frozenset())
    }


def foreign_key_join_allowed(left: str, right: str) -> bool:
    pair = frozenset({left.casefold(), right.casefold()})
    return any({name.casefold() for name in candidate} == set(pair) for candidate in FOREIGN_KEY_JOINS)
