"""Rule-based, fail-closed detection for sensitive database columns.

The scanner stores column metadata and short reasons only. It never includes
sample values in a finding or generated report.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import PureWindowsPath
from typing import Any, Iterable

from sqlalchemy import MetaData, Table, inspect, select
from sqlalchemy.engine import Engine

from security.database.sqlite import SQLiteBackend

PII_HIGH = "PII_HIGH"
FINANCIAL_CONFIDENTIAL = "FINANCIAL_CONFIDENTIAL"
ORGANIZATIONAL_CONFIDENTIAL = "ORGANIZATIONAL_CONFIDENTIAL"
UNKNOWN_RESTRICTED = "UNKNOWN_RESTRICTED"

_FREE_TEXT_COLUMNS = {
    "ticket_text", "notes", "narration", "remarks", "extra_info", "kyc_meta",
}

_BRANCH_ORGANIZATIONAL_COLUMNS: dict[str, str] = {
    "branch_code": "branch identifier is organizational, not a customer identifier",
    "ifsc": "IFSC identifies an organizational bank branch",
    "branch_nm": "branch name identifies an organizational location",
    "addr": "branch address is an organizational site address",
    "city": "branch city is an organizational location",
    "state": "branch state is an organizational location",
    "pincode": "branch postal code is an organizational location",
    "branch_phone": "branch phone is an organizational contact number",
    "branch_email": "branch email is an organizational contact address",
}

_TABLE_FINANCIAL_COLUMNS: dict[tuple[str, str], str] = {
    ("accounts", "od_limit_inr"): "overdraft limit is a customer-specific credit facility",
    ("cards", "exp_mm"): "expiry month is card lifecycle metadata and is sensitive with the card record",
    ("cards", "exp_yyyy"): "expiry year is card lifecycle metadata and is sensitive with the card record",
    ("cards", "card_status"): "card status reveals an actionable payment-card lifecycle state",
    ("transactions", "txn_ts"): "transaction timestamp reveals account activity patterns",
    ("transactions", "channel"): "transaction channel reveals how account activity occurred",
    ("loan_applications", "tenure_mths"): "loan tenure is a customer-specific contract term",
}

# Schema rules use tokens rather than exact column names so that legacy names
# such as mob_no and curr_bal are covered alongside conventional names.
_PII_RULES: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(^|_)(email|emailid|mail)(_|$)"), "column name indicates email address"),
    (re.compile(r"(^|_)(phone|mobile|mob_no|alt_mob|branch_phone|us_phone|tel)(_|$)"), "column name indicates phone number"),
    (re.compile(r"(^|_)(pan|pan_no|aadhaar|aadhar|ssn|sin)(_|$)"), "column name indicates a government identity number"),
    (re.compile(r"(^|_)(card_no|card_number|card_ref|card_reference)(_|$)"), "column name indicates card identifier"),
    (re.compile(r"(^|_)(account_no|acct_no|account_number|linked_acct)(_|$)"), "column name indicates account identifier"),
    (re.compile(r"(^|_)(customer_id|cust_id|client_id|kyc_id|ticket_id|app_id|txn_id|ref_no|rrn)(_|$)"), "column name indicates a linkable record identifier"),
    (re.compile(r"(^|_)(name|cust_nm|pita_nm|nominee_nm|name_on_card|employer_nm)(_|$)"), "column name indicates a person's name or employer"),
    (re.compile(r"(^|_)(addr|address|addr_line1|addr_line2|us_addr|city|state|pincode|zip|us_zip|dob|birth)(_|$)"), "column name indicates personal location or birth data"),
    (re.compile(r"(^|_)(last_login_ts)(_|$)"), "column name indicates customer activity timestamp"),
)

_FINANCIAL_RULES: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(^|_)(curr_bal|bal_after|balance|account_balance)(_|$)"), "column name indicates account balance"),
    (re.compile(r"(^|_)(account_no|acct_no|account_number|card_no|card_number)(_|$)"), "column name indicates a financial account or payment credential"),
    (re.compile(r"(^|_)(credit_limit|outstanding_amt)(_|$)"), "column name indicates credit exposure"),
    (re.compile(r"(^|_)(amount|amt|income|salary|sanctioned_amt|declared_income)(_|$)"), "column name indicates a monetary amount or income"),
    (re.compile(r"(^|_)(credit_score|risk_cat|risk_score)(_|$)"), "column name indicates creditworthiness or risk"),
    (re.compile(r"(^|_)(int_rate_pct|roi_pct|interest_rate|rate)(_|$)"), "column name indicates an interest or pricing rate"),
    (re.compile(r"(^|_)(acct_type|acct_status|loan_type|decision|dr_cr|txn_status)(_|$)"), "column name indicates financial product or activity context"),
)

_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("PAN", re.compile(r"(?<![A-Z0-9])[A-Z]{5}[0-9]{4}[A-Z](?![A-Z0-9])", re.IGNORECASE)),
    # Formatted Aadhaar candidates use three 4-digit groups. Unformatted
    # candidates are handled separately with context/label checks.
    ("AADHAAR", re.compile(r"(?<!\d)(?<!\d{4}[ -])\d{4}[ -]\d{4}[ -]\d{4}(?!\d|[ -]\d)")),
    ("SSN", re.compile(r"(?<!\d)(?P<area>\d{3})[- ]?(?P<group>\d{2})[- ]?(?P<serial>\d{4})(?!\d)")),
    ("EMAIL", re.compile(r"(?i)(?<![\w.+-])[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}(?![\w.-])")),
    # India mobile numbers must be ten digits beginning 6-9, optionally +91.
    ("INDIAN_MOBILE", re.compile(r"(?<!\d)(?:\+91[ -]?)?[6-9]\d{4}[ -]?\d{5}(?!\d)")),
    # US patterns require a +1 country code, parentheses, or separators. This
    # avoids treating arbitrary ten digit numeric values as US phone numbers.
    ("US_PHONE", re.compile(r"(?<!\w)(?:\+1[ .-]?)?(?:\([2-9]\d{2}\)[ .-]?|[2-9]\d{2}[ .-])[2-9]\d{2}[ .-]?\d{4}(?!\d)")),
)

_FINANCIAL_TEXT_PATTERN = re.compile(
    r"(?i)(?:₹|\bINR\b|\bRs\.?\s*)\s*[0-9][0-9,]*(?:\.[0-9]{1,2})?|"
    r"[0-9][0-9,]*(?:\.[0-9]{1,2})?\s*(?:INR\b|Rs\.?\b)"
)
_AADHAAR_LABEL_PATTERN = re.compile(
    r"(?i)\b(?:aadhaar|aadhar)(?:[_ ]?(?:no|number))?\D{0,12}(\d{12})\b"
)
_CARD_CANDIDATE_PATTERN = re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)")


@dataclass(frozen=True)
class ColumnFinding:
    """Safe-to-report result for a single database column."""

    table: str
    column: str
    data_type: str
    tags: tuple[str, ...]
    confidence: str
    reasons: tuple[str, ...]
    status: str
    samples_inspected: int


@dataclass(frozen=True)
class SchemaScan:
    """Complete scan summary; contains no sampled data values."""

    database_path: str
    findings: tuple[ColumnFinding, ...]
    table_row_counts: dict[str, int]
    sample_limit_per_table: int
    database_dialect: str = "sqlite"

    @property
    def table_names(self) -> tuple[str, ...]:
        return tuple(self.table_row_counts)


def normalize_digits(value: str) -> str:
    """Remove formatting characters from a potential card number."""
    return "".join(character for character in value if character.isdigit())


def _passes_luhn(digits: str) -> bool:
    if not 13 <= len(digits) <= 19 or len(set(digits)) == 1:
        return False
    total = 0
    parity = len(digits) % 2
    for index, char in enumerate(digits):
        number = int(char)
        if index % 2 == parity:
            number *= 2
            if number > 9:
                number -= 9
        total += number
    return total % 10 == 0


def _valid_ssn_match(match: re.Match[str]) -> bool:
    """Reject structurally invalid US SSNs after matching their digit layout."""
    area = int(match.group("area"))
    group = int(match.group("group"))
    serial = int(match.group("serial"))
    return area not in {0, 666} and area < 900 and group != 0 and serial != 0


def detect_value_patterns(value: Any, *, context: str = "") -> tuple[str, ...]:
    """Return pattern labels found in text without returning the matched value.

    Card detection is intentionally stricter than digit-length checking:
    formatted digits are normalized, then validated with Luhn. In general text
    that resembles a PAN, Aadhaar, or card number is scanned as a string.
    """
    if value is None:
        return ()
    text_value = str(value)
    found: list[str] = []
    for name, pattern in _PATTERNS:
        matches = list(pattern.finditer(text_value))
        if name == "SSN":
            if any(_valid_ssn_match(match) for match in matches):
                found.append(name)
        elif matches:
            found.append(name)

    # Unseparated 12-digit values are ambiguous with account/reference numbers.
    # Accept them only in an Aadhaar-named column or when explicitly labeled
    # in text; the schema rule independently classifies aadhaar_no columns.
    if re.search(r"(?i)aadhaar|aadhar", context) or _AADHAAR_LABEL_PATTERN.search(text_value):
        if re.search(r"(?<!\d)\d{12}(?!\d)", text_value):
            found.append("AADHAAR")

    # A card-like value is considered only in a column named for a card or
    # free text, and must pass Luhn. Arbitrary numeric/financial columns are
    # never classified as card numbers based on length alone.
    lowered_context = context.lower()
    card_context = "card" in lowered_context or lowered_context in _FREE_TEXT_COLUMNS
    labeled_card_in_text = bool(re.search(r"(?i)\b(card|credit card|debit card)\b", text_value))
    if card_context or labeled_card_in_text:
        card_candidates = (normalize_digits(match.group()) for match in _CARD_CANDIDATE_PATTERN.finditer(text_value))
        if any(_passes_luhn(candidate) for candidate in card_candidates):
            found.append("CARD")
    return tuple(dict.fromkeys(found))


def scan_column(
    table: str,
    column: str,
    data_type: str,
    sample_values: Iterable[Any] = (),
) -> ColumnFinding:
    """Classify a column from its name/type and representative values."""
    normalized_name = column.lower()
    normalized_table = table.lower()
    pii_reasons: list[str] = []
    financial_reasons: list[str] = []
    organizational_reasons: list[str] = []
    pattern_reasons: set[str] = set()
    has_financial_text = False

    is_branch_table = normalized_table == "branches"
    if is_branch_table:
        org_reason = _BRANCH_ORGANIZATIONAL_COLUMNS.get(normalized_name)
        if org_reason:
            organizational_reasons.append(f"branch schema: {org_reason}")
    else:
        for pattern, reason in _PII_RULES:
            if pattern.search(normalized_name):
                pii_reasons.append(reason)
    for pattern, reason in _FINANCIAL_RULES:
        if pattern.search(normalized_name):
            financial_reasons.append(reason)
    table_financial_reason = _TABLE_FINANCIAL_COLUMNS.get((normalized_table, normalized_name))
    if table_financial_reason:
        financial_reasons.append(f"table and column semantics: {table_financial_reason}")

    values = tuple(sample_values)
    for value in values:
        for detected in detect_value_patterns(value, context=normalized_name):
            if is_branch_table and detected in {"EMAIL", "INDIAN_MOBILE", "US_PHONE"}:
                organizational_reasons.append(f"sample pattern matched organizational {detected.lower()} format")
                continue
            pattern_reasons.add(detected)
        if normalized_name in _FREE_TEXT_COLUMNS and value is not None and _FINANCIAL_TEXT_PATTERN.search(str(value)):
            has_financial_text = True

    if pattern_reasons:
        pii_reasons.extend(f"sample pattern matched {pattern} format" for pattern in sorted(pattern_reasons))
        if "CARD" in pattern_reasons:
            financial_reasons.append("sample pattern matched a Luhn-valid card credential")
    if has_financial_text:
        financial_reasons.append("sample text contained a currency-marked monetary amount")

    tags: list[str] = []
    if organizational_reasons:
        tags.append(ORGANIZATIONAL_CONFIDENTIAL)
    if pii_reasons:
        tags.append(PII_HIGH)
    if financial_reasons:
        tags.append(FINANCIAL_CONFIDENTIAL)

    reasons = tuple(dict.fromkeys(organizational_reasons + pii_reasons + financial_reasons))
    if tags:
        confidence = "HIGH" if any(
            "column name indicates"
            in reason or reason.startswith(("branch schema:", "table and column semantics:"))
            for reason in reasons
        ) else "MEDIUM"
        status = "CLASSIFIED"
    else:
        tags = [UNKNOWN_RESTRICTED]
        reasons = ("No deterministic sensitivity rule matched; fail closed pending review",)
        confidence = "LOW"
        status = "RESTRICTED_REVIEW"

    return ColumnFinding(
        table=table,
        column=column,
        data_type=str(data_type),
        tags=tuple(tags),
        confidence=confidence,
        reasons=reasons,
        status=status,
        samples_inspected=len(values),
    )


def create_read_only_engine(database_path: str) -> Engine:
    """Create a SQLAlchemy SQLite engine with URI-level read-only access."""
    return SQLiteBackend().create_engine(database_path)


def scan_database(engine: Engine, *, sample_size: int = 20, database_path: str = "") -> SchemaScan:
    """Inspect all tables with SQLAlchemy, sampling values without retaining them."""
    if sample_size < 1:
        raise ValueError("sample_size must be at least 1")
    inspector = inspect(engine)
    metadata = MetaData()
    findings: list[ColumnFinding] = []
    row_counts: dict[str, int] = {}

    with engine.connect() as connection:
        for table_name in inspector.get_table_names():
            table = Table(table_name, metadata, autoload_with=connection)
            # COUNT is read-only and uses reflected identifiers, not user SQL.
            from sqlalchemy import func
            row_counts[table_name] = int(connection.execute(select(func.count()).select_from(table)).scalar_one())
            primary_key = list(table.primary_key.columns)
            sample_query = select(table)
            sample_query = sample_query.order_by(*primary_key) if primary_key else sample_query.order_by(table.c[0])
            sample_rows = connection.execute(sample_query.limit(sample_size)).mappings().all()
            for column_info in inspector.get_columns(table_name):
                column_name = column_info["name"]
                samples = (row[column_name] for row in sample_rows)
                findings.append(scan_column(table_name, column_name, column_info["type"], samples))

    return SchemaScan(
        database_path=database_path,
        findings=tuple(findings),
        table_row_counts=row_counts,
        sample_limit_per_table=sample_size,
        database_dialect=engine.dialect.name,
    )


def render_markdown_report(scan: SchemaScan, *, test_summary: str = "Not run") -> str:
    """Render scan results without including sample values."""
    database_filename = (
        "PostgreSQL database (connection credentials omitted)"
        if scan.database_dialect == "postgresql"
        else PureWindowsPath(scan.database_path).name or "unknown database"
    )
    access_mode = (
        "PostgreSQL transaction read-only (dedicated SELECT-only database role required)"
        if scan.database_dialect == "postgresql"
        else "SQLite URI read-only (`mode=ro`)"
    )
    lines = [
        "# MASKGUARD Sensitive Data Detection Report",
        "",
        "## Scope and safety",
        "",
        f"- Database: `{database_filename}`",
        f"- Access mode: {access_mode}.",
        "- Detection is deterministic and rule-based; sample values are not stored or printed.",
        "- Unknown or unmatched columns receive `UNKNOWN_RESTRICTED` and must not be treated as safe.",
        "",
        "## Scan summary",
        "",
        f"- Tables inspected: **{len(scan.table_names)}**",
        f"- Columns inspected: **{len(scan.findings)}**",
        f"- Total database records across inspected tables: **{sum(scan.table_row_counts.values()):,}**",
        f"- Pattern sample limit: **up to {scan.sample_limit_per_table} rows per table** (ordered by primary key where available).",
        "- Row counts are full-table counts; content-pattern findings are based only on the bounded sample and do not claim full-database coverage.",
        "",
        "| Table | Rows |",
        "|---|---:|",
    ]
    lines.extend(f"| `{table}` | {count:,} |" for table, count in scan.table_row_counts.items())
    lines.extend([
        "",
        "## Detected sensitive columns",
        "",
        "| Table.column | Tags | Confidence | Reason |",
        "|---|---|---|---|",
    ])
    detected = [finding for finding in scan.findings if finding.status == "CLASSIFIED"]
    for finding in detected:
        reason = "; ".join(finding.reasons).replace("|", "\\|")
        lines.append(f"| `{finding.table}.{finding.column}` | {', '.join(f'`{tag}`' for tag in finding.tags)} | {finding.confidence} | {reason} |")
    if not detected:
        lines.append("| — | — | — | No deterministic matches |")
    lines.extend([
        "",
        "## Unclassified and restricted columns",
        "",
        "These columns had no matching sensitivity rule in the inspected schema and sample. They are marked `UNKNOWN_RESTRICTED`, not safe. Review them before any data release.",
        "",
        "| Table.column | SQL type | Confidence | Reason |",
        "|---|---|---|---|",
    ])
    restricted = [finding for finding in scan.findings if finding.status != "CLASSIFIED"]
    for finding in restricted:
        reason = "; ".join(finding.reasons).replace("|", "\\|")
        lines.append(f"| `{finding.table}.{finding.column}` | {finding.data_type} | {finding.confidence} | {reason} |")
    if not restricted:
        lines.append("| — | — | — | All columns matched explicit rules |")
    lines.extend([
        "",
        "## Pattern coverage and treatment notes",
        "",
        "- PAN: `AAAAA9999A`-style pattern. Aadhaar: formatted 4-4-4 candidates are recognized; unformatted 12-digit values require an Aadhaar column context or an explicit Aadhaar label in text. Generic references are not enough.",
        "- SSN: 3-2-4 digit layout plus structural checks. Area 000, 666, and 900–999, group 00, and serial 0000 are rejected. The organizer sample's synthetic 900–999 area numbers therefore do not count as structurally valid SSNs; the `ssn` column remains PII tagged from its schema name.",
        "- Card numbers: formatting characters are removed before a 13–19 digit Luhn check. A number is considered only in a card-named column, known free-text field, or text explicitly labeled as a card. Arbitrary numeric values are not treated as card numbers.",
        "- Email, Indian mobile, and US phone patterns are checked in sample strings. Phone matching requires Indian mobile structure or US formatting/country-code cues to reduce numeric false positives.",
        "- Financial rules use column semantics for balances, credit exposure, transaction/loan/income amounts, credit scores, interest rates, and financial activity context.",
        "- A column may receive both `PII_HIGH` and `FINANCIAL_CONFIDENTIAL` when rules identify both types of risk.",
        "- Confidence is HIGH for schema-name matches and MEDIUM for sample-pattern-only matches. `UNKNOWN_RESTRICTED` is LOW confidence and fail-closed.",
        "",
        "## Organizational versus customer information",
        "",
        "Branch columns `branch_code`, `ifsc`, `branch_nm`, `addr`, `city`, `state`, `pincode`, `branch_phone`, and `branch_email` receive `ORGANIZATIONAL_CONFIDENTIAL`, not customer `PII_HIGH`. Phone and email patterns in those columns are treated as organizational contacts. This keeps operational location/contact data reviewable without conflating it with customer records.",
        "Branch `region` and `opened_on` have no specific sensitivity rule and remain `UNKNOWN_RESTRICTED` pending review. Customer address, phone, email, and identity columns continue to receive `PII_HIGH` where schema or patterns support it.",
        "",
        "## Reviewed financial fields",
        "",
        "| Table.column | Classification rationale |",
        "|---|---|",
        "| `accounts.od_limit_inr` | `FINANCIAL_CONFIDENTIAL`: customer-specific overdraft credit facility. |",
        "| `cards.EXP_MM`, `cards.EXP_YYYY` | `FINANCIAL_CONFIDENTIAL`: expiry metadata is sensitive in a linked card record. |",
        "| `cards.CARD_STATUS` | `FINANCIAL_CONFIDENTIAL`: exposes actionable card lifecycle state. |",
        "| `transactions.txn_ts`, `transactions.channel` | `FINANCIAL_CONFIDENTIAL`: transaction timing and channel reveal account activity patterns. `channel` is scoped to transactions and does not automatically classify ticket channels. |",
        "| `loan_applications.tenure_mths` | `FINANCIAL_CONFIDENTIAL`: customer-specific loan contract term. |",
        "These fields are table-aware rules, not broad matches on generic words such as `channel` or every date/integer column.",
        "",
        "## Limitations",
        "",
        "- This is a bounded sample scan, not proof that a value never appears in a column. Rare or malformed values may be missed (false negatives).",
        "- Regular expressions may match unrelated text (false positives), especially in unstructured text. Card Luhn/context checks reduce but do not eliminate this risk.",
        "- Free-text and JSON fields can contain new or obfuscated identifiers beyond the listed patterns. Unknown columns remain restricted; pattern absence does not establish safety.",
        "- Classification is a technical signal, not a role policy or authorization decision.",
        "",
        "## Test results",
        "",
        test_summary,
        "",
    ])
    return "\n".join(lines)
