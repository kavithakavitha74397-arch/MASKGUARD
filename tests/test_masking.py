"""Synthetic unit tests for the reusable role-based masking engine."""

from copy import deepcopy

import pytest

from security.masking import (
    REDACTED,
    full_redaction,
    mask_aadhaar,
    mask_card_number,
    mask_email,
    mask_indian_mobile,
    mask_pan,
    mask_row,
    mask_rows,
    partial_mask,
    tokenize_value,
    tokenization_secret_from_environment,
)
from security.masking_policies import (
    CLASSIFICATION_POLICIES,
    FINANCIAL_CONFIDENTIAL,
    ORGANIZATIONAL_CONFIDENTIAL,
    PII_HIGH,
    UNKNOWN_RESTRICTED,
)

SECRET = "synthetic-test-secret-with-32-bytes-minimum"


@pytest.mark.parametrize(
    ("input_value", "expected"),
    [(None, None), ("", ""), ("synthetic", REDACTED), (123, REDACTED)],
)
def test_full_redaction_handles_values_safely(input_value, expected):
    assert full_redaction(input_value) == expected


def test_partial_mask_retains_only_requested_suffix():
    assert partial_mask("ABCDEFGH") == "****EFGH"
    assert partial_mask("AB", visible=1) == "*B"
    assert partial_mask("AB", visible=0) == "**"
    assert partial_mask(1234) == REDACTED


def test_email_masking_and_malformed_values():
    assert mask_email("sample.person@example.test") == "s************@example.test"
    assert mask_email("not-an-email") == REDACTED
    assert mask_email(None) is None
    assert mask_email(123) == REDACTED


def test_indian_mobile_masking_and_malformed_values():
    assert mask_indian_mobile("+91 98765 43210").endswith("3210")
    assert mask_indian_mobile("98765-43210").endswith("3210")
    assert "98765" not in mask_indian_mobile("98765 43210")
    assert mask_indian_mobile("12345 12345") == REDACTED
    assert mask_indian_mobile("+1 212 555 0184") == REDACTED


def test_pan_masking_and_malformed_values():
    assert mask_pan("ABCDE1234F") == "*********F"
    assert mask_pan("BADPAN") == REDACTED
    assert mask_pan(None) is None


def test_aadhaar_masking_formatted_unformatted_and_malformed_values():
    assert mask_aadhaar("123456789012") == "********9012"
    assert mask_aadhaar("1234 5678 9012") == "**** **** 9012"
    assert mask_aadhaar("1234-5678") == REDACTED
    assert mask_aadhaar([]) == REDACTED


def test_card_masking_validates_luhn_and_format():
    assert mask_card_number("4111 1111 1111 1111") == "**** **** **** 1111"
    assert mask_card_number("4111111111111112") == REDACTED
    assert mask_card_number("not a card") == REDACTED
    assert mask_card_number(None) is None


def test_hmac_tokenization_is_consistent_scoped_and_secret_protected():
    one = tokenize_value("synthetic-id-123", SECRET, context="customers.customer_id")
    two = tokenize_value("synthetic-id-123", SECRET, context="customers.customer_id")
    other_secret = tokenize_value("synthetic-id-123", "different-secret-which-is-at-least-32-bytes", context="customers.customer_id")
    other_context = tokenize_value("synthetic-id-123", SECRET, context="accounts.account_no")
    assert one == two
    assert one.startswith("tok_")
    assert one != other_secret
    assert one != other_context
    assert "synthetic-id-123" not in one
    assert tokenize_value("synthetic-id-123", None) == REDACTED
    assert tokenize_value("synthetic-id-123", "short") == REDACTED


@pytest.mark.parametrize("method", [mask_email, mask_indian_mobile, mask_pan, mask_aadhaar, mask_card_number])
def test_specialized_masks_preserve_none_and_empty(method):
    assert method(None) is None
    assert method("") == ""


@pytest.mark.parametrize(
    ("role", "expected_name", "expected_financial"),
    [
        ("ADMIN", "token", "redacted"),
        ("SUPPORT_AGENT", "redacted", "redacted"),
        ("ANALYST", "token", "redacted"),
        ("AUDITOR", "token", "redacted"),
    ],
)
def test_role_policies_cover_each_classification(role, expected_name, expected_financial):
    row = {"name": "synthetic-person", "balance": "123456.78", "branch": "Sample branch", "opaque": "unknown"}
    classes = {
        "name": PII_HIGH,
        "balance": FINANCIAL_CONFIDENTIAL,
        "branch": ORGANIZATIONAL_CONFIDENTIAL,
        "opaque": UNKNOWN_RESTRICTED,
    }
    masked = mask_row(row, "example", role, classes, tokenization_secret=SECRET)
    if expected_name == "token":
        assert masked["name"].startswith("tok_")
    else:
        assert masked["name"] == REDACTED
    assert masked["balance"] == ("*****6.78" if expected_financial == "partial" else REDACTED)
    assert masked["branch"] == REDACTED
    assert masked["opaque"] == REDACTED


def test_field_specific_role_policies_use_purpose_built_masks():
    row = {"emailid": "sample.person@example.test", "mob_no": "98765 43210"}
    classes = {"emailid": PII_HIGH, "mob_no": PII_HIGH}
    support = mask_row(row, "customers", "SUPPORT_AGENT", classes)
    assert support["emailid"].startswith("s")
    assert "98765" not in support["mob_no"]


def test_unknown_role_classification_and_missing_field_policy_fail_closed():
    row = {"known": "secret-value", "unknown": "other-value", "missing": "third-value"}
    assert all(value == REDACTED for value in mask_row(row, "table", "ROOT", {"known": PII_HIGH}).values())
    result = mask_row(row, "table", "ADMIN", {"known": "UNRECOGNIZED_TAG", "unknown": PII_HIGH})
    assert result == {"known": REDACTED, "unknown": REDACTED, "missing": REDACTED}


def test_admin_and_auditor_financial_fields_are_redacted():
    cases = {
        "accounts": {"curr_bal": "9281.65", "od_limit_inr": "50000.00"},
        "cards": {"credit_limit": "75000.00", "outstanding_amt": "1200.00"},
        "transactions": {"amount_inr": "2500.00", "bal_after": "9000.00"},
        "loan_applications": {
            "amt_requested_inr": "150000.00",
            "declared_income_inr": "60000.00",
            "sanctioned_amt_inr": "100000.00",
        },
    }
    for role in ("ADMIN", "AUDITOR"):
        for table, row in cases.items():
            tags = {column: FINANCIAL_CONFIDENTIAL for column in row}
            masked = mask_row(row, table, role, tags)
            assert all(value == REDACTED for value in masked.values())


def test_public_branch_directory_allowlist_and_internal_fields():
    public_row = {"branch_nm": "Sample Branch", "addr": "12 Example Road", "city": "Example City", "ifsc": "EXAM0001234"}
    public_tags = {field: ORGANIZATIONAL_CONFIDENTIAL for field in public_row}
    internal_row = {"branch_code": "BR-001", "branch_email": "internal@example.test", "branch_phone": "+91 98765 43210"}
    internal_tags = {field: ORGANIZATIONAL_CONFIDENTIAL for field in internal_row}

    for role in CLASSIFICATION_POLICIES:
        public = mask_row(public_row, "branches", role, public_tags)
        internal = mask_row(internal_row, "branches", role, internal_tags, tokenization_secret=SECRET)
        assert public == {field: REDACTED for field in public_row}
        assert internal["branch_email"] != internal_row["branch_email"]
        assert internal["branch_phone"] != internal_row["branch_phone"]
        if role == "SUPPORT_AGENT":
            assert internal["branch_code"] == REDACTED
        else:
            assert internal["branch_code"].startswith("tok_")


def test_unknown_organizational_fields_are_redacted_for_every_role():
    row = {"internal_contact": "internal-only"}
    for role in CLASSIFICATION_POLICIES:
        assert mask_row(row, "branches", role, {"internal_contact": ORGANIZATIONAL_CONFIDENTIAL})[
            "internal_contact"
        ] == REDACTED


def test_no_role_can_return_raw_pii_even_with_public_field_override():
    row = {"addr": "12 Example Road"}
    tags = {"addr": [ORGANIZATIONAL_CONFIDENTIAL, PII_HIGH]}
    for role in CLASSIFICATION_POLICIES:
        assert mask_row(row, "branches", role, tags, tokenization_secret=SECRET)["addr"] != row["addr"]


def test_admin_receives_raw_values_only_for_approved_customer_pii_fields():
    approved = {
        "customer_id": "synthetic-customer-123",
        "cust_nm": "Synthetic Person",
        "emailid": "synthetic.person@example.test",
        "mob_no": "98765 43210",
    }
    tags = {field: PII_HIGH for field in approved}
    assert mask_row(approved, "customers", "ADMIN", tags) == approved


def test_other_roles_keep_customer_pii_masking():
    approved = {
        "customer_id": "synthetic-customer-123",
        "cust_nm": "Synthetic Person",
        "emailid": "synthetic.person@example.test",
        "mob_no": "98765 43210",
    }
    tags = {field: PII_HIGH for field in approved}
    for role in ("SUPPORT_AGENT", "ANALYST", "AUDITOR"):
        masked = mask_row(approved, "customers", role, tags, tokenization_secret=SECRET)
        assert all(masked[field] != value for field, value in approved.items())
    assert mask_row(approved, "customers", "SUPPORT_AGENT", tags)["customer_id"] == REDACTED


def test_admin_full_pii_allowlist_does_not_override_unknown_or_mixed_classifications():
    row = {
        "customer_id": "synthetic-customer-123",
        "cust_nm": "Synthetic Person",
        "emailid": "synthetic.person@example.test",
        "mob_no": "98765 43210",
    }
    assert all(
        value == REDACTED
        for value in mask_row(row, "customers", "ADMIN", {field: UNKNOWN_RESTRICTED for field in row}).values()
    )
    mixed = {field: (PII_HIGH, FINANCIAL_CONFIDENTIAL) for field in row}
    assert all(value == REDACTED for value in mask_row(row, "customers", "ADMIN", mixed).values())


def test_admin_full_pii_allowlist_does_not_apply_to_other_customer_columns():
    row = {"alt_mob": "98765 43210"}
    masked = mask_row(row, "customers", "ADMIN", {"alt_mob": PII_HIGH})
    assert masked["alt_mob"] != row["alt_mob"]


def test_pii_full_guard_remains_for_non_allowlisted_fields_and_roles():
    pii_cases = (
        ("cards", "CARD_NO", "4111111111111111"),
        ("kyc_records", "pan_no", "ABCDE1234F"),
        ("kyc_records", "aadhaar_no", "123456789012"),
    )
    for role in CLASSIFICATION_POLICIES:
        for table, field, raw_value in pii_cases:
            masked = mask_row(
                {field: raw_value},
                table,
                role,
                {field: PII_HIGH},
                tokenization_secret=SECRET,
            )
            assert masked[field] != raw_value
    for role in ("SUPPORT_AGENT", "ANALYST", "AUDITOR"):
        for field, raw_value in (("emailid", "synthetic.person@example.test"), ("mob_no", "98765 43210")):
            masked = mask_row({field: raw_value}, "customers", role, {field: PII_HIGH}, tokenization_secret=SECRET)
            assert masked[field] != raw_value


def test_missing_tokenization_secret_fails_closed():
    masked = mask_row({"customer_id": "synthetic-id"}, "customers", "ANALYST", {"customer_id": PII_HIGH})
    assert masked["customer_id"] == REDACTED


def test_token_secret_is_read_from_runtime_environment(monkeypatch):
    monkeypatch.setenv("MASKGUARD_TOKENIZATION_KEY", SECRET)
    assert tokenization_secret_from_environment() == SECRET


def test_tokenization_placeholder_is_not_accepted_as_a_secret(monkeypatch):
    monkeypatch.setenv("MASKGUARD_TOKENIZATION_KEY", "replace-with-random-tokenization-key-at-least-32-bytes")
    assert tokenization_secret_from_environment() is None
    masked = mask_row(
        {"customer_id": "synthetic-id"}, "customers", "ANALYST",
        {"customer_id": PII_HIGH}, tokenization_secret=tokenization_secret_from_environment(),
    )
    assert masked["customer_id"] == REDACTED


def test_none_and_empty_values_are_preserved_in_rows():
    row = {"emailid": None, "mob_no": "", "unknown": None}
    classes = {"emailid": PII_HIGH, "mob_no": PII_HIGH, "unknown": UNKNOWN_RESTRICTED}
    masked = mask_row(row, "customers", "SUPPORT_AGENT", classes)
    assert masked == row
    assert masked is not row


def test_rows_are_copied_and_batch_masking_does_not_mutate_input():
    rows = [{"customer_id": "synthetic-customer-1"}, {"customer_id": "synthetic-customer-2"}]
    original = deepcopy(rows)
    masked = mask_rows(rows, "customers", "ANALYST", {"customer_id": PII_HIGH}, SECRET)
    assert rows == original
    assert masked is not rows
    assert all(output is not source for output, source in zip(masked, rows))
    assert all(row["customer_id"].startswith("tok_") for row in masked)


def test_scanner_finding_objects_can_be_used_as_classifications():
    from security.scanner import scan_column

    finding = scan_column("customers", "emailid", "VARCHAR(80)")
    masked = mask_row({"emailid": "sample.person@example.test"}, "customers", "SUPPORT_AGENT", [finding])
    assert masked["emailid"].startswith("s")


def test_declared_roles_have_explicit_classification_policies():
    assert set(CLASSIFICATION_POLICIES) == {"ADMIN", "SUPPORT_AGENT", "ANALYST", "AUDITOR"}
    for role_policy in CLASSIFICATION_POLICIES.values():
        assert set(role_policy) == {
            "PII_HIGH", "FINANCIAL_CONFIDENTIAL", "ORGANIZATIONAL_CONFIDENTIAL", "UNKNOWN_RESTRICTED"
        }
