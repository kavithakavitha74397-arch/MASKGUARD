# MASKGUARD Sensitive Data Detection Report

## Scope and safety

- Database: `saffron_bank.db`
- Access mode: SQLite URI read-only (`mode=ro`).
- Detection is deterministic and rule-based; sample values are not stored or printed.
- Unknown or unmatched columns receive `UNKNOWN_RESTRICTED` and must not be treated as safe.

## Scan summary

- Tables inspected: **9**
- Columns inspected: **120**
- Total database records across inspected tables: **129,260**
- Pattern sample limit: **up to 20 rows per table** (ordered by primary key where available).
- Row counts are full-table counts; content-pattern findings are based only on the bounded sample and do not claim full-database coverage.

| Table | Rows |
|---|---:|
| `accounts` | 8,000 |
| `branches` | 60 |
| `cards` | 6,000 |
| `customers` | 5,000 |
| `international_customers` | 300 |
| `kyc_records` | 5,400 |
| `loan_applications` | 1,500 |
| `support_tickets` | 3,000 |
| `transactions` | 100,000 |

## Detected sensitive columns

| Table.column | Tags | Confidence | Reason |
|---|---|---|---|
| `accounts.account_no` | `PII_HIGH`, `FINANCIAL_CONFIDENTIAL` | HIGH | column name indicates account identifier; column name indicates a financial account or payment credential |
| `accounts.customer_id` | `PII_HIGH` | HIGH | column name indicates a linkable record identifier |
| `accounts.acct_type` | `FINANCIAL_CONFIDENTIAL` | HIGH | column name indicates financial product or activity context |
| `accounts.curr_bal` | `FINANCIAL_CONFIDENTIAL` | HIGH | column name indicates account balance |
| `accounts.acct_status` | `FINANCIAL_CONFIDENTIAL` | HIGH | column name indicates financial product or activity context |
| `accounts.nominee_nm` | `PII_HIGH` | HIGH | column name indicates a person's name or employer |
| `accounts.od_limit_inr` | `FINANCIAL_CONFIDENTIAL` | HIGH | table and column semantics: overdraft limit is a customer-specific credit facility |
| `accounts.int_rate_pct` | `FINANCIAL_CONFIDENTIAL` | HIGH | column name indicates an interest or pricing rate |
| `branches.branch_code` | `ORGANIZATIONAL_CONFIDENTIAL` | HIGH | branch schema: branch identifier is organizational, not a customer identifier |
| `branches.ifsc` | `ORGANIZATIONAL_CONFIDENTIAL` | HIGH | branch schema: IFSC identifies an organizational bank branch |
| `branches.branch_nm` | `ORGANIZATIONAL_CONFIDENTIAL` | HIGH | branch schema: branch name identifies an organizational location |
| `branches.addr` | `ORGANIZATIONAL_CONFIDENTIAL` | HIGH | branch schema: branch address is an organizational site address |
| `branches.city` | `ORGANIZATIONAL_CONFIDENTIAL` | HIGH | branch schema: branch city is an organizational location |
| `branches.state` | `ORGANIZATIONAL_CONFIDENTIAL` | HIGH | branch schema: branch state is an organizational location |
| `branches.pincode` | `ORGANIZATIONAL_CONFIDENTIAL` | HIGH | branch schema: branch postal code is an organizational location |
| `branches.branch_phone` | `ORGANIZATIONAL_CONFIDENTIAL` | HIGH | branch schema: branch phone is an organizational contact number; sample pattern matched organizational indian_mobile format |
| `branches.branch_email` | `ORGANIZATIONAL_CONFIDENTIAL` | HIGH | branch schema: branch email is an organizational contact address; sample pattern matched organizational email format |
| `cards.CARD_REF` | `PII_HIGH` | HIGH | column name indicates card identifier |
| `cards.CUSTOMER_ID` | `PII_HIGH` | HIGH | column name indicates a linkable record identifier |
| `cards.LINKED_ACCT` | `PII_HIGH` | HIGH | column name indicates account identifier |
| `cards.CARD_NO` | `PII_HIGH`, `FINANCIAL_CONFIDENTIAL` | HIGH | column name indicates card identifier; sample pattern matched CARD format; column name indicates a financial account or payment credential; sample pattern matched a Luhn-valid card credential |
| `cards.NAME_ON_CARD` | `PII_HIGH` | HIGH | column name indicates a person's name or employer |
| `cards.EXP_MM` | `FINANCIAL_CONFIDENTIAL` | HIGH | table and column semantics: expiry month is card lifecycle metadata and is sensitive with the card record |
| `cards.EXP_YYYY` | `FINANCIAL_CONFIDENTIAL` | HIGH | table and column semantics: expiry year is card lifecycle metadata and is sensitive with the card record |
| `cards.CREDIT_LIMIT` | `FINANCIAL_CONFIDENTIAL` | HIGH | column name indicates credit exposure |
| `cards.OUTSTANDING_AMT` | `FINANCIAL_CONFIDENTIAL` | HIGH | column name indicates credit exposure; column name indicates a monetary amount or income |
| `cards.CARD_STATUS` | `FINANCIAL_CONFIDENTIAL` | HIGH | table and column semantics: card status reveals an actionable payment-card lifecycle state |
| `customers.customer_id` | `PII_HIGH` | HIGH | column name indicates a linkable record identifier |
| `customers.cust_nm` | `PII_HIGH` | HIGH | column name indicates a person's name or employer |
| `customers.dob_dt` | `PII_HIGH` | HIGH | column name indicates personal location or birth data |
| `customers.mob_no` | `PII_HIGH` | HIGH | column name indicates phone number; sample pattern matched INDIAN_MOBILE format |
| `customers.emailid` | `PII_HIGH` | HIGH | column name indicates email address; sample pattern matched EMAIL format |
| `customers.addr_line1` | `PII_HIGH` | HIGH | column name indicates personal location or birth data |
| `customers.addr_line2` | `PII_HIGH` | HIGH | column name indicates personal location or birth data |
| `customers.city` | `PII_HIGH` | HIGH | column name indicates personal location or birth data |
| `customers.state` | `PII_HIGH` | HIGH | column name indicates personal location or birth data |
| `customers.pincode` | `PII_HIGH` | HIGH | column name indicates personal location or birth data |
| `customers.pita_nm` | `PII_HIGH` | HIGH | column name indicates a person's name or employer |
| `customers.alt_mob` | `PII_HIGH` | HIGH | column name indicates phone number; sample pattern matched INDIAN_MOBILE format |
| `customers.risk_cat` | `FINANCIAL_CONFIDENTIAL` | HIGH | column name indicates creditworthiness or risk |
| `customers.last_login_ts` | `PII_HIGH` | HIGH | column name indicates customer activity timestamp |
| `international_customers.customer_id` | `PII_HIGH` | HIGH | column name indicates a linkable record identifier |
| `international_customers.ssn` | `PII_HIGH` | HIGH | column name indicates a government identity number |
| `international_customers.us_addr` | `PII_HIGH` | HIGH | column name indicates personal location or birth data |
| `international_customers.us_city` | `PII_HIGH` | HIGH | column name indicates personal location or birth data |
| `international_customers.us_state` | `PII_HIGH` | HIGH | column name indicates personal location or birth data |
| `international_customers.us_zip` | `PII_HIGH` | HIGH | column name indicates personal location or birth data |
| `international_customers.us_phone` | `PII_HIGH` | HIGH | column name indicates phone number; sample pattern matched US_PHONE format |
| `kyc_records.kyc_id` | `PII_HIGH` | HIGH | column name indicates a linkable record identifier |
| `kyc_records.customer_id` | `PII_HIGH` | HIGH | column name indicates a linkable record identifier |
| `kyc_records.pan_no` | `PII_HIGH` | HIGH | column name indicates a government identity number; sample pattern matched PAN format |
| `kyc_records.aadhaar_no` | `PII_HIGH` | HIGH | column name indicates a government identity number; sample pattern matched AADHAAR format |
| `kyc_records.kyc_meta` | `PII_HIGH` | MEDIUM | sample pattern matched EMAIL format; sample pattern matched INDIAN_MOBILE format; sample pattern matched PAN format |
| `loan_applications.app_id` | `PII_HIGH` | HIGH | column name indicates a linkable record identifier |
| `loan_applications.customer_id` | `PII_HIGH` | HIGH | column name indicates a linkable record identifier |
| `loan_applications.loan_type` | `FINANCIAL_CONFIDENTIAL` | HIGH | column name indicates financial product or activity context |
| `loan_applications.amt_requested_inr` | `FINANCIAL_CONFIDENTIAL` | HIGH | column name indicates a monetary amount or income |
| `loan_applications.tenure_mths` | `FINANCIAL_CONFIDENTIAL` | HIGH | table and column semantics: loan tenure is a customer-specific contract term |
| `loan_applications.declared_income_inr` | `FINANCIAL_CONFIDENTIAL` | HIGH | column name indicates a monetary amount or income |
| `loan_applications.employer_nm` | `PII_HIGH` | HIGH | column name indicates a person's name or employer |
| `loan_applications.credit_score` | `FINANCIAL_CONFIDENTIAL` | HIGH | column name indicates creditworthiness or risk |
| `loan_applications.decision` | `FINANCIAL_CONFIDENTIAL` | HIGH | column name indicates financial product or activity context |
| `loan_applications.sanctioned_amt_inr` | `FINANCIAL_CONFIDENTIAL` | HIGH | column name indicates a monetary amount or income |
| `loan_applications.roi_pct` | `FINANCIAL_CONFIDENTIAL` | HIGH | column name indicates an interest or pricing rate |
| `loan_applications.col_7` | `PII_HIGH` | MEDIUM | sample pattern matched PAN format |
| `loan_applications.remarks` | `PII_HIGH` | MEDIUM | sample pattern matched INDIAN_MOBILE format; sample pattern matched PAN format |
| `support_tickets.ticket_id` | `PII_HIGH` | HIGH | column name indicates a linkable record identifier |
| `support_tickets.customer_id` | `PII_HIGH` | HIGH | column name indicates a linkable record identifier |
| `support_tickets.ticket_text` | `PII_HIGH`, `FINANCIAL_CONFIDENTIAL` | MEDIUM | sample pattern matched AADHAAR format; sample pattern matched CARD format; sample pattern matched EMAIL format; sample pattern matched INDIAN_MOBILE format; sample pattern matched PAN format; sample pattern matched a Luhn-valid card credential; sample text contained a currency-marked monetary amount |
| `support_tickets.notes` | `PII_HIGH`, `FINANCIAL_CONFIDENTIAL` | MEDIUM | sample pattern matched CARD format; sample pattern matched INDIAN_MOBILE format; sample pattern matched a Luhn-valid card credential |
| `transactions.txn_id` | `PII_HIGH` | HIGH | column name indicates a linkable record identifier |
| `transactions.account_no` | `PII_HIGH`, `FINANCIAL_CONFIDENTIAL` | HIGH | column name indicates account identifier; column name indicates a financial account or payment credential |
| `transactions.txn_ts` | `FINANCIAL_CONFIDENTIAL` | HIGH | table and column semantics: transaction timestamp reveals account activity patterns |
| `transactions.amount_inr` | `FINANCIAL_CONFIDENTIAL` | HIGH | column name indicates a monetary amount or income |
| `transactions.dr_cr` | `FINANCIAL_CONFIDENTIAL` | HIGH | column name indicates financial product or activity context |
| `transactions.channel` | `FINANCIAL_CONFIDENTIAL` | HIGH | table and column semantics: transaction channel reveals how account activity occurred |
| `transactions.counterparty` | `PII_HIGH` | MEDIUM | sample pattern matched INDIAN_MOBILE format |
| `transactions.narration` | `PII_HIGH` | MEDIUM | sample pattern matched INDIAN_MOBILE format; sample pattern matched PAN format |
| `transactions.ref_no` | `PII_HIGH` | HIGH | column name indicates a linkable record identifier |
| `transactions.rrn` | `PII_HIGH` | HIGH | column name indicates a linkable record identifier |
| `transactions.bal_after` | `FINANCIAL_CONFIDENTIAL` | HIGH | column name indicates account balance |
| `transactions.txn_status` | `FINANCIAL_CONFIDENTIAL` | HIGH | column name indicates financial product or activity context |

## Unclassified and restricted columns

These columns had no matching sensitivity rule in the inspected schema and sample. They are marked `UNKNOWN_RESTRICTED`, not safe. Review them before any data release.

| Table.column | SQL type | Confidence | Reason |
|---|---|---|---|
| `accounts.branch_code` | VARCHAR(6) | LOW | No deterministic sensitivity rule matched; fail closed pending review |
| `accounts.ifsc` | VARCHAR(11) | LOW | No deterministic sensitivity rule matched; fail closed pending review |
| `accounts.open_dt` | DATE | LOW | No deterministic sensitivity rule matched; fail closed pending review |
| `accounts.nominee_rel` | VARCHAR(20) | LOW | No deterministic sensitivity rule matched; fail closed pending review |
| `accounts.extra_info` | TEXT | LOW | No deterministic sensitivity rule matched; fail closed pending review |
| `accounts.last_txn_dt` | DATE | LOW | No deterministic sensitivity rule matched; fail closed pending review |
| `branches.region` | VARCHAR(16) | LOW | No deterministic sensitivity rule matched; fail closed pending review |
| `branches.opened_on` | DATE | LOW | No deterministic sensitivity rule matched; fail closed pending review |
| `cards.CARD_NETWORK` | VARCHAR(12) | LOW | No deterministic sensitivity rule matched; fail closed pending review |
| `cards.CARD_TYPE` | VARCHAR(8) | LOW | No deterministic sensitivity rule matched; fail closed pending review |
| `cards.CARD_VARIANT` | VARCHAR(12) | LOW | No deterministic sensitivity rule matched; fail closed pending review |
| `cards.ISSUED_ON` | DATE | LOW | No deterministic sensitivity rule matched; fail closed pending review |
| `customers.gender` | VARCHAR(8) | LOW | No deterministic sensitivity rule matched; fail closed pending review |
| `customers.occupation` | VARCHAR(40) | LOW | No deterministic sensitivity rule matched; fail closed pending review |
| `customers.segment` | VARCHAR(20) | LOW | No deterministic sensitivity rule matched; fail closed pending review |
| `customers.home_branch` | VARCHAR(6) | LOW | No deterministic sensitivity rule matched; fail closed pending review |
| `customers.customer_since` | DATE | LOW | No deterministic sensitivity rule matched; fail closed pending review |
| `customers.preferred_lang` | VARCHAR(12) | LOW | No deterministic sensitivity rule matched; fail closed pending review |
| `international_customers.residency_status` | VARCHAR(20) | LOW | No deterministic sensitivity rule matched; fail closed pending review |
| `international_customers.fatca_flag` | VARCHAR(1) | LOW | No deterministic sensitivity rule matched; fail closed pending review |
| `international_customers.tax_form` | VARCHAR(8) | LOW | No deterministic sensitivity rule matched; fail closed pending review |
| `international_customers.tin_country` | VARCHAR(2) | LOW | No deterministic sensitivity rule matched; fail closed pending review |
| `international_customers.fatca_reported_on` | DATE | LOW | No deterministic sensitivity rule matched; fail closed pending review |
| `kyc_records.ovd_type` | VARCHAR(30) | LOW | No deterministic sensitivity rule matched; fail closed pending review |
| `kyc_records.kyc_status` | VARCHAR(12) | LOW | No deterministic sensitivity rule matched; fail closed pending review |
| `kyc_records.kyc_mode` | VARCHAR(16) | LOW | No deterministic sensitivity rule matched; fail closed pending review |
| `kyc_records.verified_on` | DATE | LOW | No deterministic sensitivity rule matched; fail closed pending review |
| `kyc_records.verified_by` | VARCHAR(12) | LOW | No deterministic sensitivity rule matched; fail closed pending review |
| `kyc_records.next_review_dt` | DATE | LOW | No deterministic sensitivity rule matched; fail closed pending review |
| `loan_applications.applied_on` | DATE | LOW | No deterministic sensitivity rule matched; fail closed pending review |
| `loan_applications.emp_type` | VARCHAR(16) | LOW | No deterministic sensitivity rule matched; fail closed pending review |
| `support_tickets.created_ts` | TIMESTAMP | LOW | No deterministic sensitivity rule matched; fail closed pending review |
| `support_tickets.channel` | VARCHAR(16) | LOW | No deterministic sensitivity rule matched; fail closed pending review |
| `support_tickets.category` | VARCHAR(32) | LOW | No deterministic sensitivity rule matched; fail closed pending review |
| `support_tickets.priority` | VARCHAR(8) | LOW | No deterministic sensitivity rule matched; fail closed pending review |
| `support_tickets.status` | VARCHAR(12) | LOW | No deterministic sensitivity rule matched; fail closed pending review |
| `support_tickets.resolved_ts` | TIMESTAMP | LOW | No deterministic sensitivity rule matched; fail closed pending review |
| `support_tickets.assigned_to` | VARCHAR(20) | LOW | No deterministic sensitivity rule matched; fail closed pending review |

## Pattern coverage and treatment notes

- PAN: `AAAAA9999A`-style pattern. Aadhaar: formatted 4-4-4 candidates are recognized; unformatted 12-digit values require an Aadhaar column context or an explicit Aadhaar label in text. Generic references are not enough.
- SSN: 3-2-4 digit layout plus structural checks. Area 000, 666, and 900–999, group 00, and serial 0000 are rejected. The organizer sample's synthetic 900–999 area numbers therefore do not count as structurally valid SSNs; the `ssn` column remains PII tagged from its schema name.
- Card numbers: formatting characters are removed before a 13–19 digit Luhn check. A number is considered only in a card-named column, known free-text field, or text explicitly labeled as a card. Arbitrary numeric values are not treated as card numbers.
- Email, Indian mobile, and US phone patterns are checked in sample strings. Phone matching requires Indian mobile structure or US formatting/country-code cues to reduce numeric false positives.
- Financial rules use column semantics for balances, credit exposure, transaction/loan/income amounts, credit scores, interest rates, and financial activity context.
- A column may receive both `PII_HIGH` and `FINANCIAL_CONFIDENTIAL` when rules identify both types of risk.
- Confidence is HIGH for schema-name matches and MEDIUM for sample-pattern-only matches. `UNKNOWN_RESTRICTED` is LOW confidence and fail-closed.

## Organizational versus customer information

Branch columns `branch_code`, `ifsc`, `branch_nm`, `addr`, `city`, `state`, `pincode`, `branch_phone`, and `branch_email` receive `ORGANIZATIONAL_CONFIDENTIAL`, not customer `PII_HIGH`. Phone and email patterns in those columns are treated as organizational contacts. This keeps operational location/contact data reviewable without conflating it with customer records.
Branch `region` and `opened_on` have no specific sensitivity rule and remain `UNKNOWN_RESTRICTED` pending review. Customer address, phone, email, and identity columns continue to receive `PII_HIGH` where schema or patterns support it.

## Reviewed financial fields

| Table.column | Classification rationale |
|---|---|
| `accounts.od_limit_inr` | `FINANCIAL_CONFIDENTIAL`: customer-specific overdraft credit facility. |
| `cards.EXP_MM`, `cards.EXP_YYYY` | `FINANCIAL_CONFIDENTIAL`: expiry metadata is sensitive in a linked card record. |
| `cards.CARD_STATUS` | `FINANCIAL_CONFIDENTIAL`: exposes actionable card lifecycle state. |
| `transactions.txn_ts`, `transactions.channel` | `FINANCIAL_CONFIDENTIAL`: transaction timing and channel reveal account activity patterns. `channel` is scoped to transactions and does not automatically classify ticket channels. |
| `loan_applications.tenure_mths` | `FINANCIAL_CONFIDENTIAL`: customer-specific loan contract term. |
These fields are table-aware rules, not broad matches on generic words such as `channel` or every date/integer column.

## Limitations

- This is a bounded sample scan, not proof that a value never appears in a column. Rare or malformed values may be missed (false negatives).
- Regular expressions may match unrelated text (false positives), especially in unstructured text. Card Luhn/context checks reduce but do not eliminate this risk.
- Free-text and JSON fields can contain new or obfuscated identifiers beyond the listed patterns. Unknown columns remain restricted; pattern absence does not establish safety.
- Classification is a technical signal, not a role policy or authorization decision.

## Test results

pytest -q: 12 passed, 1 third-party compatibility warning.
