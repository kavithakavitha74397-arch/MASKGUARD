"""Synthetic fixtures for MASKGUARD's sensitive-data detection rules."""

from security.scanner import (
    FINANCIAL_CONFIDENTIAL,
    ORGANIZATIONAL_CONFIDENTIAL,
    PII_HIGH,
    UNKNOWN_RESTRICTED,
    SchemaScan,
    detect_value_patterns,
    render_markdown_report,
    scan_column,
)
from scripts.evaluate_classifier import FIXTURES, render_evaluation


def test_detects_pan_pattern():
    assert "PAN" in detect_value_patterns("ABCDE1234F")


def test_detects_formatted_and_contextual_unformatted_aadhaar():
    assert "AADHAAR" in detect_value_patterns("1234 5678 9012")
    assert "AADHAAR" in detect_value_patterns("123456789012", context="aadhaar_no")
    assert "AADHAAR" in detect_value_patterns("Aadhaar number: 123456789012")


def test_rejects_ambiguous_unformatted_aadhaar_candidates():
    generic_reference = "123456789012"
    assert "AADHAAR" not in detect_value_patterns(generic_reference)
    assert "AADHAAR" not in detect_value_patterns(generic_reference, context="rrn")
    assert "AADHAAR" not in detect_value_patterns("+91 98765 43210")
    assert "AADHAAR" not in detect_value_patterns("4111 1111 1111 1111", context="card_no")


def test_detects_card_after_normalizing_format_without_flagging_random_digits():
    assert "CARD" in detect_value_patterns("4111 1111 1111 1111", context="card_no")
    assert "CARD" not in detect_value_patterns("1234567890123456", context="amount")


def test_detects_email_and_customer_phone():
    email = scan_column("customers", "emailid", "VARCHAR(80)", ["person@example.test"])
    phone = scan_column("customers", "mob_no", "VARCHAR(20)", ["+91 98765 43210"])
    assert PII_HIGH in email.tags
    assert PII_HIGH in phone.tags
    assert "EMAIL" in detect_value_patterns("person@example.test")
    assert "INDIAN_MOBILE" in detect_value_patterns("+91 98765 43210")
    assert "US_PHONE" in detect_value_patterns("+1 (212) 555-0184")


def test_ssn_structure_accepts_valid_and_rejects_invalid_ranges():
    assert "SSN" in detect_value_patterns("123-45-6789")
    invalid_values = (
        "000-45-6789",  # area 000
        "666-45-6789",  # area 666
        "900-45-6789",  # area 900 or higher is invalid
        "999-45-6789",
        "123-00-6789",  # group 00
        "123-45-0000",  # serial 0000
    )
    assert all("SSN" not in detect_value_patterns(value) for value in invalid_values)


def test_branch_location_and_contacts_are_organizational_not_customer_pii():
    branch_columns = (
        ("addr", "Ground Floor, 12 Sample Road"),
        ("city", "Sample City"),
        ("state", "Sample State"),
        ("pincode", "123456"),
        ("branch_phone", "+91 98765 43210"),
        ("branch_email", "branch@example.test"),
    )
    for column, value in branch_columns:
        finding = scan_column("branches", column, "VARCHAR(80)", [value])
        assert ORGANIZATIONAL_CONFIDENTIAL in finding.tags
        assert PII_HIGH not in finding.tags


def test_financial_rules_are_specific_to_table_and_column_semantics():
    cases = (
        ("accounts", "od_limit_inr"),
        ("cards", "EXP_MM"),
        ("cards", "EXP_YYYY"),
        ("cards", "CARD_STATUS"),
        ("transactions", "txn_ts"),
        ("transactions", "channel"),
        ("loan_applications", "tenure_mths"),
    )
    for table, column in cases:
        finding = scan_column(table, column, "TEXT")
        assert FINANCIAL_CONFIDENTIAL in finding.tags
    # `channel` in a support ticket is not automatically financial.
    assert scan_column("support_tickets", "channel", "TEXT").tags == (UNKNOWN_RESTRICTED,)


def test_free_text_with_multiple_patterns_gets_both_sensitivity_tags():
    text = "Contact person@example.test at +91 98765 43210; SSN 123-45-6789; card 4111111111111111; INR 250.00."
    finding = scan_column("support_tickets", "ticket_text", "TEXT", [text])
    assert PII_HIGH in finding.tags
    assert FINANCIAL_CONFIDENTIAL in finding.tags
    assert "sample pattern matched EMAIL format" in finding.reasons
    assert "sample pattern matched INDIAN_MOBILE format" in finding.reasons
    assert "sample pattern matched SSN format" in finding.reasons
    assert "sample pattern matched CARD format" in finding.reasons
    assert "sample text contained a currency-marked monetary amount" in finding.reasons


def test_unknown_columns_remain_fail_closed():
    finding = scan_column("example", "future_field_17", "VARCHAR(12)", ["opaque placeholder"])
    assert finding.tags == (UNKNOWN_RESTRICTED,)
    assert finding.status == "RESTRICTED_REVIEW"


def test_findings_and_report_never_include_raw_sensitive_values():
    synthetic_email = "private.person@example.test"
    finding = scan_column("customers", "emailid", "VARCHAR(80)", [synthetic_email])
    scan = SchemaScan(
        database_path="synthetic-fixture.db",
        findings=(finding,),
        table_row_counts={"customers": 1},
        sample_limit_per_table=1,
    )
    report = render_markdown_report(scan, test_summary="synthetic test")
    assert synthetic_email not in repr(finding)
    assert synthetic_email not in report
    assert "EMAIL" in report


def test_report_shows_database_filename_without_local_path_or_username():
    synthetic_windows_path = r"C:\Users\SyntheticUser\Private\Organizer\saffron_bank.db"
    scan = SchemaScan(
        database_path=synthetic_windows_path,
        findings=(),
        table_row_counts={},
        sample_limit_per_table=1,
    )

    report = render_markdown_report(scan)

    assert "saffron_bank.db" in report
    assert r"C:\Users\SyntheticUser\Private\Organizer" not in report
    assert "SyntheticUser" not in report


def test_labeled_synthetic_evaluation_reports_metrics_without_sample_values():
    report = render_evaluation()
    assert f"Evaluated columns: **{len(FIXTURES)}**" in report
    assert "Precision (TP/(TP+FP))" in report
    assert "Recall (TP/(TP+FN))" in report
    assert "Accuracy ((TP+TN)/all decisions)" in report
    assert "column name indicates email address" in report
    assert "fictional@example.test" not in report
    assert "+91 98765 43210" not in report
