"""Explicit default-deny masking policies for MASKGUARD roles.

Classification policies apply when no exact table/field rule exists. Exact
field rules select a treatment for a known field. Only the explicitly approved
ADMIN customer fields listed in ADMIN_FULL_PII_FIELDS grant raw PII access.
Unknown roles and classifications are handled as redaction by the masking
engine.
"""

FULL = "FULL"
PARTIAL = "PARTIAL"
REDACT = "REDACT"
TOKENIZE = "TOKENIZE"
EMAIL = "EMAIL"
INDIAN_MOBILE = "INDIAN_MOBILE"
PAN = "PAN"
AADHAAR = "AADHAAR"
CARD = "CARD"

ROLES = ("ADMIN", "SUPPORT_AGENT", "ANALYST", "AUDITOR")
CLASSIFICATIONS = (
    "PII_HIGH",
    "FINANCIAL_CONFIDENTIAL",
    "ORGANIZATIONAL_CONFIDENTIAL",
    "UNKNOWN_RESTRICTED",
)
PII_HIGH = "PII_HIGH"
FINANCIAL_CONFIDENTIAL = "FINANCIAL_CONFIDENTIAL"
ORGANIZATIONAL_CONFIDENTIAL = "ORGANIZATIONAL_CONFIDENTIAL"
UNKNOWN_RESTRICTED = "UNKNOWN_RESTRICTED"

# Approved customer PII fields available in full to ADMIN only. Keep this
# allowlist narrow; all other PII continues through the existing role policies.
ADMIN_FULL_PII_FIELDS = frozenset({
    "customers.customer_id",
    "customers.cust_nm",
    "customers.mob_no",
    "customers.emailid",
})

# Sensitive classifications default to redaction. Public branch-directory
# fields and explicitly masked contact/identifier fields are listed below.
CLASSIFICATION_POLICIES: dict[str, dict[str, str]] = {
    "ADMIN": {
        "PII_HIGH": TOKENIZE,
        "FINANCIAL_CONFIDENTIAL": REDACT,
        "ORGANIZATIONAL_CONFIDENTIAL": REDACT,
        "UNKNOWN_RESTRICTED": REDACT,
    },
    "SUPPORT_AGENT": {
        "PII_HIGH": REDACT,
        "FINANCIAL_CONFIDENTIAL": REDACT,
        "ORGANIZATIONAL_CONFIDENTIAL": REDACT,
        "UNKNOWN_RESTRICTED": REDACT,
    },
    "ANALYST": {
        "PII_HIGH": TOKENIZE,
        "FINANCIAL_CONFIDENTIAL": REDACT,
        "ORGANIZATIONAL_CONFIDENTIAL": REDACT,
        "UNKNOWN_RESTRICTED": REDACT,
    },
    "AUDITOR": {
        "PII_HIGH": TOKENIZE,
        "FINANCIAL_CONFIDENTIAL": REDACT,
        "ORGANIZATIONAL_CONFIDENTIAL": REDACT,
        "UNKNOWN_RESTRICTED": REDACT,
    },
}

# These role/table/field rules grant only a purpose-specific mask. Every other
# field follows its classification policy; fields without classifications are
# redacted before these overrides are considered.
FIELD_POLICIES: dict[str, dict[str, str]] = {
    "ADMIN": {
        "customers.customer_id": FULL,
        "customers.cust_nm": FULL,
        "customers.emailid": FULL,
        "customers.mob_no": FULL,
        "customers.alt_mob": INDIAN_MOBILE,
        "cards.card_no": CARD,
        "kyc_records.pan_no": PAN,
        "kyc_records.aadhaar_no": AADHAAR,
        "branches.branch_code": TOKENIZE,
        "branches.branch_nm": REDACT,
        "branches.addr": REDACT,
        "branches.city": REDACT,
        "branches.state": REDACT,
        "branches.pincode": REDACT,
        "branches.ifsc": REDACT,
        "branches.branch_phone": INDIAN_MOBILE,
        "branches.branch_email": EMAIL,
        "accounts.curr_bal": REDACT,
        "accounts.od_limit_inr": REDACT,
        "cards.credit_limit": REDACT,
        "cards.outstanding_amt": REDACT,
        "transactions.amount_inr": REDACT,
        "transactions.bal_after": REDACT,
        "loan_applications.amt_requested_inr": REDACT,
        "loan_applications.declared_income_inr": REDACT,
        "loan_applications.sanctioned_amt_inr": REDACT,
    },
    "SUPPORT_AGENT": {
        "customers.emailid": EMAIL,
        "customers.mob_no": INDIAN_MOBILE,
        "customers.alt_mob": INDIAN_MOBILE,
        "accounts.account_no": PARTIAL,
        "cards.card_no": CARD,
        "branches.branch_nm": REDACT,
        "branches.addr": REDACT,
        "branches.city": REDACT,
        "branches.state": REDACT,
        "branches.pincode": REDACT,
        "branches.ifsc": REDACT,
        "branches.branch_phone": INDIAN_MOBILE,
        "branches.branch_email": EMAIL,
        "accounts.curr_bal": REDACT,
        "accounts.od_limit_inr": REDACT,
        "cards.credit_limit": REDACT,
        "cards.outstanding_amt": REDACT,
        "transactions.amount_inr": REDACT,
        "transactions.bal_after": REDACT,
        "loan_applications.amt_requested_inr": REDACT,
        "loan_applications.declared_income_inr": REDACT,
        "loan_applications.sanctioned_amt_inr": REDACT,
    },
    "ANALYST": {
        "branches.branch_code": TOKENIZE,
        "branches.branch_nm": REDACT,
        "branches.addr": REDACT,
        "branches.city": REDACT,
        "branches.state": REDACT,
        "branches.pincode": REDACT,
        "branches.ifsc": REDACT,
        "branches.branch_phone": INDIAN_MOBILE,
        "branches.branch_email": EMAIL,
        "accounts.curr_bal": REDACT,
        "accounts.od_limit_inr": REDACT,
        "cards.credit_limit": REDACT,
        "cards.outstanding_amt": REDACT,
        "transactions.amount_inr": REDACT,
        "transactions.bal_after": REDACT,
        "loan_applications.amt_requested_inr": REDACT,
        "loan_applications.declared_income_inr": REDACT,
        "loan_applications.sanctioned_amt_inr": REDACT,
    },
    "AUDITOR": {
        "customers.emailid": EMAIL,
        "customers.mob_no": INDIAN_MOBILE,
        "customers.alt_mob": INDIAN_MOBILE,
        "cards.card_no": CARD,
        "kyc_records.pan_no": PAN,
        "kyc_records.aadhaar_no": AADHAAR,
        "branches.branch_code": TOKENIZE,
        "branches.branch_nm": REDACT,
        "branches.addr": REDACT,
        "branches.city": REDACT,
        "branches.state": REDACT,
        "branches.pincode": REDACT,
        "branches.ifsc": REDACT,
        "branches.branch_phone": INDIAN_MOBILE,
        "branches.branch_email": EMAIL,
        "accounts.curr_bal": REDACT,
        "accounts.od_limit_inr": REDACT,
        "cards.credit_limit": REDACT,
        "cards.outstanding_amt": REDACT,
        "transactions.amount_inr": REDACT,
        "transactions.bal_after": REDACT,
        "loan_applications.amt_requested_inr": REDACT,
        "loan_applications.declared_income_inr": REDACT,
        "loan_applications.sanctioned_amt_inr": REDACT,
    },
}
