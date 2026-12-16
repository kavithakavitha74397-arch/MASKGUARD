# MASKGUARD Phase 1: Database Schema Analysis

## Scope and method

This report documents read-only schema analysis of the organizer-provided BFSI-01 Saffron Bank SQLite database. SQLAlchemy's SQLite dialect was used to inspect table names, column types, primary-key and foreign-key metadata, row counts, and two sample rows per table. The connection used SQLite URI `mode=ro`; no data, schema, or organizer files were changed. The rebuild script was not run.

The requested path `organizer_dataset/sql/sqlite/saffron_bank.db` is not present in this workspace. The database inspected is the organizer pack found at:

`B1_Smart_Data_Masking_PII/B1_Smart_Data_Masking_PII/sql/sqlite/saffron_bank.db`

The organizer pack README identifies its records as synthetic. The displayed sample observations below are deliberately described by format or content rather than copied as full identifiers. Synthetic status does not change the recommended handling of these values in a real gateway.

## Database inventory

| Table | Rows | Columns | Primary key |
|---|---:|---:|---|
| `accounts` | 8,000 | 14 | `account_no` |
| `branches` | 60 | 11 | `branch_code` |
| `cards` | 6,000 | 14 | `CARD_REF` |
| `customers` | 5,000 | 20 | `customer_id` |
| `international_customers` | 300 | 12 | `customer_id` |
| `kyc_records` | 5,400 | 11 | `kyc_id` |
| `loan_applications` | 1,500 | 15 | `app_id` |
| `support_tickets` | 3,000 | 11 | `ticket_id` |
| `transactions` | 100,000 | 12 | `txn_id` |
| **Total table records** | **129,260** | **120** | **9 tables** |

## Schema details

Types below are those reported by SQLAlchemy from the SQLite schema. `NOT NULL`/`NULL` reflects SQLite column nullability metadata. Primary keys and foreign keys are listed separately.

### `accounts` — 8,000 rows

| Column | SQLite type | Null? | Key / notes |
|---|---|---|---|
| `account_no` | VARCHAR(16) | No | PK |
| `customer_id` | VARCHAR(16) | No | FK → `customers.customer_id` |
| `branch_code` | VARCHAR(6) | No | FK → `branches.branch_code` |
| `ifsc` | VARCHAR(11) | No | |
| `acct_type` | VARCHAR(12) | No | |
| `curr_bal` | DECIMAL(15, 2) | No | |
| `open_dt` | DATE | No | |
| `acct_status` | VARCHAR(10) | No | |
| `nominee_nm` | VARCHAR(80) | Yes | |
| `nominee_rel` | VARCHAR(20) | Yes | |
| `od_limit_inr` | DECIMAL(15, 2) | Yes | |
| `int_rate_pct` | DECIMAL(5, 2) | No | |
| `extra_info` | TEXT | Yes | |
| `last_txn_dt` | DATE | Yes | |

Sample inspection showed numeric-looking account identifiers stored as text, customer and branch references, INR balances, and optional nominee details. Treat `extra_info` as unclassified free text until its contents are profiled.

### `branches` — 60 rows

| Column | SQLite type | Null? | Key / notes |
|---|---|---|---|
| `branch_code` | VARCHAR(6) | No | PK |
| `ifsc` | VARCHAR(11) | No | |
| `branch_nm` | VARCHAR(80) | No | |
| `addr` | VARCHAR(160) | No | |
| `city` | VARCHAR(40) | No | |
| `state` | VARCHAR(40) | No | |
| `pincode` | VARCHAR(6) | No | |
| `branch_phone` | VARCHAR(20) | No | |
| `branch_email` | VARCHAR(80) | No | |
| `region` | VARCHAR(16) | No | |
| `opened_on` | DATE | No | |

Sample inspection showed branch addresses, Indian-format phone numbers, and `saffronbank.example` email addresses. These are branch contact details, rather than customer contact details. Consider protecting them as operational contact data; they do not necessarily fit `PII_HIGH`.

### `cards` — 6,000 rows

| Column | SQLite type | Null? | Key / notes |
|---|---|---|---|
| `CARD_REF` | VARCHAR(16) | No | PK |
| `CUSTOMER_ID` | VARCHAR(16) | No | FK → `customers.customer_id` |
| `LINKED_ACCT` | VARCHAR(16) | Yes | FK → `accounts.account_no` |
| `CARD_NO` | VARCHAR(19) | No | |
| `CARD_NETWORK` | VARCHAR(12) | No | |
| `CARD_TYPE` | VARCHAR(8) | No | |
| `CARD_VARIANT` | VARCHAR(12) | No | |
| `NAME_ON_CARD` | VARCHAR(26) | No | |
| `EXP_MM` | INTEGER | No | |
| `EXP_YYYY` | INTEGER | No | |
| `CREDIT_LIMIT` | DECIMAL(15, 2) | Yes | |
| `OUTSTANDING_AMT` | DECIMAL(15, 2) | Yes | |
| `CARD_STATUS` | VARCHAR(12) | No | |
| `ISSUED_ON` | DATE | No | |

Sample values included 16-digit card numbers with and without spaces, cardholder names, linked account identifiers, and nullable credit/amount fields.

### `customers` — 5,000 rows

| Column | SQLite type | Null? | Key / notes |
|---|---|---|---|
| `customer_id` | VARCHAR(16) | No | PK |
| `cust_nm` | VARCHAR(80) | No | |
| `gender` | VARCHAR(8) | Yes | |
| `dob_dt` | DATE | No | |
| `mob_no` | VARCHAR(20) | No | |
| `emailid` | VARCHAR(80) | Yes | |
| `addr_line1` | VARCHAR(120) | No | |
| `addr_line2` | VARCHAR(120) | Yes | |
| `city` | VARCHAR(40) | No | |
| `state` | VARCHAR(40) | No | |
| `pincode` | VARCHAR(6) | No | |
| `pita_nm` | VARCHAR(80) | Yes | Father's name |
| `alt_mob` | VARCHAR(20) | Yes | |
| `occupation` | VARCHAR(40) | Yes | |
| `segment` | VARCHAR(20) | No | |
| `risk_cat` | VARCHAR(8) | No | |
| `home_branch` | VARCHAR(6) | No | FK → `branches.branch_code` |
| `customer_since` | DATE | No | |
| `preferred_lang` | VARCHAR(12) | Yes | |
| `last_login_ts` | TIMESTAMP | Yes | |

Sample inspection confirmed person names, dates of birth, Indian mobile formats, `.example` email addresses, street addresses, and a father's name. `risk_cat`, `segment`, and login time may also be sensitive in combination with an identifiable customer.

### `international_customers` — 300 rows

| Column | SQLite type | Null? | Key / notes |
|---|---|---|---|
| `customer_id` | VARCHAR(16) | No | PK; FK → `customers.customer_id` |
| `ssn` | VARCHAR(11) | No | |
| `us_addr` | VARCHAR(120) | No | |
| `us_city` | VARCHAR(40) | No | |
| `us_state` | VARCHAR(2) | No | |
| `us_zip` | VARCHAR(10) | No | |
| `us_phone` | VARCHAR(24) | Yes | |
| `residency_status` | VARCHAR(20) | No | |
| `fatca_flag` | VARCHAR(1) | No | |
| `tax_form` | VARCHAR(8) | No | |
| `tin_country` | VARCHAR(2) | No | |
| `fatca_reported_on` | DATE | Yes | |

Sample inspection showed SSN-shaped identifiers in multiple separator formats, US addresses/ZIP codes, and US phone numbers. The organizer documentation says the SSN range is synthetic; treat as high sensitivity regardless.

### `kyc_records` — 5,400 rows

| Column | SQLite type | Null? | Key / notes |
|---|---|---|---|
| `kyc_id` | VARCHAR(16) | No | PK |
| `customer_id` | VARCHAR(16) | No | FK → `customers.customer_id` |
| `pan_no` | VARCHAR(10) | Yes | |
| `aadhaar_no` | VARCHAR(16) | Yes | |
| `ovd_type` | VARCHAR(30) | Yes | |
| `kyc_status` | VARCHAR(12) | No | |
| `kyc_mode` | VARCHAR(16) | No | |
| `verified_on` | DATE | Yes | |
| `verified_by` | VARCHAR(12) | Yes | |
| `next_review_dt` | DATE | Yes | |
| `kyc_meta` | TEXT | Yes | JSON text in SQLite |

Samples showed PAN-format and Aadhaar-format identifiers and JSON text containing names, staff identifiers, and document references. `kyc_meta` needs content-aware scanning; a generic text column name does not reveal its embedded content.

### `loan_applications` — 1,500 rows

| Column | SQLite type | Null? | Key / notes |
|---|---|---|---|
| `app_id` | VARCHAR(16) | No | PK |
| `customer_id` | VARCHAR(16) | No | FK → `customers.customer_id` |
| `loan_type` | VARCHAR(16) | No | |
| `applied_on` | DATE | No | |
| `amt_requested_inr` | DECIMAL(15, 2) | No | |
| `tenure_mths` | INTEGER | No | |
| `declared_income_inr` | DECIMAL(15, 2) | Yes | |
| `employer_nm` | VARCHAR(60) | Yes | |
| `emp_type` | VARCHAR(16) | No | |
| `credit_score` | INTEGER | Yes | |
| `decision` | VARCHAR(12) | No | |
| `sanctioned_amt_inr` | DECIMAL(15, 2) | Yes | |
| `roi_pct` | DECIMAL(5, 2) | Yes | |
| `col_7` | VARCHAR(12) | Yes | Unclear generic field; profile before release |
| `remarks` | TEXT | Yes | Free text; profile before release |

Samples confirmed requested and declared income amounts, credit scores, loan decisions, sanctioned amounts, and interest rates. `col_7` and `remarks` cannot be safely classified from schema alone.

### `support_tickets` — 3,000 rows

| Column | SQLite type | Null? | Key / notes |
|---|---|---|---|
| `ticket_id` | VARCHAR(16) | No | PK |
| `customer_id` | VARCHAR(16) | Yes | FK → `customers.customer_id` |
| `created_ts` | TIMESTAMP | No | |
| `channel` | VARCHAR(16) | No | |
| `category` | VARCHAR(32) | No | |
| `priority` | VARCHAR(8) | No | |
| `ticket_text` | TEXT | No | Free text |
| `notes` | TEXT | Yes | Free text |
| `status` | VARCHAR(12) | No | |
| `resolved_ts` | TIMESTAMP | Yes | |
| `assigned_to` | VARCHAR(20) | Yes | |

Samples showed free text that can contain names, financial activity, and a card number, including in employee notes. This establishes that values in apparently generic text fields need scanning too. Until content-aware analysis and safe output handling exist, redact `ticket_text` and `notes` for roles without an explicit full-data grant.

### `transactions` — 100,000 rows

| Column | SQLite type | Null? | Key / notes |
|---|---|---|---|
| `txn_id` | VARCHAR(16) | No | PK |
| `account_no` | VARCHAR(16) | No | FK → `accounts.account_no` |
| `txn_ts` | TIMESTAMP | No | |
| `amount_inr` | DECIMAL(15, 2) | No | |
| `dr_cr` | VARCHAR(2) | No | |
| `channel` | VARCHAR(12) | No | |
| `counterparty` | VARCHAR(80) | Yes | |
| `narration` | TEXT | No | Free text |
| `ref_no` | VARCHAR(24) | Yes | |
| `rrn` | VARCHAR(12) | Yes | |
| `bal_after` | DECIMAL(15, 2) | Yes | |
| `txn_status` | VARCHAR(10) | No | |

Sample inspection confirmed account linkage, timestamps, INR amounts, post-transaction balances, and transaction narratives. Narratives/counterparties may identify people or reveal purchase/financial behavior even when names are absent.

## Foreign-key relationships and data flow

All relationships below are based on declared SQLite foreign keys:

- `customers.home_branch` → `branches.branch_code` (many customers to one branch).
- `accounts.customer_id` → `customers.customer_id` (many accounts to one customer).
- `accounts.branch_code` → `branches.branch_code` (many accounts to one branch).
- `kyc_records.customer_id` → `customers.customer_id` (many KYC records per customer).
- `international_customers.customer_id` → `customers.customer_id` (one-to-zero-or-one extension; its PK is also the FK).
- `cards.CUSTOMER_ID` → `customers.customer_id` (many cards per customer).
- `cards.LINKED_ACCT` → `accounts.account_no` (optional linked account).
- `transactions.account_no` → `accounts.account_no` (many transactions per account).
- `support_tickets.customer_id` → `customers.customer_id` (optional customer association).
- `loan_applications.customer_id` → `customers.customer_id` (many applications per customer).

The main subject path is `customers → accounts → transactions`; cards can join to both customers and accounts. KYC, international details, tickets, and loan applications also join back to customers. These joins can re-identify otherwise pseudonymous values, so related keys should be treated as sensitive identifiers.

## Sensitive-column assessment

These are proposed scanner tags for Phase 1 analysis, based on declared types, sample values, semantics, and relationships. They are not yet executable policy. Some columns are deliberately dual-tagged. The final classification should be configurable and reviewed against actual deployment needs.

### `PII_HIGH`

| Table.column | Evidence / reason | Candidate handling |
|---|---|---|
| `customers.customer_id` | Stable customer-linked identifier | Hash for analytics; partial for support lookup |
| `customers.cust_nm`, `pita_nm` | Person names observed | Partial only where identification is necessary; otherwise redact |
| `customers.dob_dt` | Full date of birth | Redact or generalize; avoid simple partial masking |
| `customers.mob_no`, `alt_mob` | Phone numbers observed | Partial (last few digits) or redact |
| `customers.emailid` | Email addresses observed | Partial (small local-part fragment and domain policy) or redact |
| `customers.addr_line1`, `addr_line2`, `city`, `state`, `pincode` | Customer location/address fields | Redact; broader geographic fields may be selectively generalized |
| `customers.last_login_ts` | User activity tied to customer | Redact or coarse-grain timestamp |
| `accounts.account_no` | Direct account identifier, joinable to a customer | Partial for support; hash for analytics |
| `accounts.customer_id` | Customer link | Hash or partial |
| `accounts.nominee_nm` | Third-party person name | Redact or partial |
| `cards.CARD_REF`, `CARD_NO`, `CUSTOMER_ID`, `LINKED_ACCT` | Card/customer/account identifiers; card number seen in samples | Card number partial (show last four) or redact; hash stable IDs for analytics |
| `cards.NAME_ON_CARD` | Cardholder's name observed | Partial or redact |
| `international_customers.customer_id`, `ssn` | Customer link and SSN-shaped identifier observed | Hash customer link where needed; SSN redact or partial |
| `international_customers.us_addr`, `us_city`, `us_state`, `us_zip`, `us_phone` | Customer address and contact values | Redact; partial phone only for support |
| `kyc_records.kyc_id`, `customer_id` | Record/customer identifiers | Hash for analytics; partial for support |
| `kyc_records.pan_no`, `aadhaar_no` | PAN/Aadhaar-format values observed | Redact or partial with very limited suffix exposure |
| `kyc_records.verified_by`, `kyc_meta` | Staff identifiers and embedded names/document references seen in JSON text | Hash staff IDs if needed; redact or content-scan JSON before release |
| `support_tickets.ticket_id`, `customer_id` | Ticket/customer-linked identifiers | Hash for analytics; partial for support |
| `support_tickets.ticket_text`, `notes` | Sample contains a full card number and names in prose | Redact by default; content-aware token detection before any selective release |
| `loan_applications.app_id`, `customer_id` | Application/customer identifiers | Hash for analytics; partial for support |
| `loan_applications.employer_nm`, `remarks` | Employer may identify a customer; free-text content unprofiled | Redact or inspect content; no default release |
| `transactions.account_no`, `txn_id`, `ref_no`, `rrn` | Account, transaction, and payment reference identifiers | Partial for support; hash for analytics; redact when not required |
| `transactions.counterparty`, `narration` | Can expose names, merchants, recipients, and financial behavior | Redact or content-scan before selective release |

`branches.branch_phone` and `branches.branch_email` contain organizational contact details. They are not necessarily `PII_HIGH`, though deployments may restrict them as operational data. `assigned_to` and `verified_by` identify staff accounts and should be treated as workforce identifiers; the latter is included above because it appears in sensitive KYC context.

### `FINANCIAL_CONFIDENTIAL`

| Table.column | Evidence / reason | Candidate handling |
|---|---|---|
| `accounts.curr_bal`, `od_limit_inr`, `int_rate_pct`, `acct_type`, `acct_status`, `extra_info` | Account balances, overdraft, pricing, state, and unknown free text | Redact or partial/rounded amounts by approved use; inspect `extra_info` |
| `cards.CREDIT_LIMIT`, `OUTSTANDING_AMT` | Credit exposure and outstanding balance | Redact or bucket/round for analytics |
| `cards.CARD_NO` | Payment credential-like identifier | Partial last four or redact; also PII_HIGH |
| `cards.CARD_STATUS`, `EXP_MM`, `EXP_YYYY` | Operational card state and expiry data | Redact unless workflow needs it; never reveal full card data by implication |
| `loan_applications.amt_requested_inr`, `declared_income_inr`, `sanctioned_amt_inr`, `roi_pct`, `credit_score` | Loan, income, creditworthiness and pricing | Redact, bucket, or round according to role; never assume public because numeric |
| `loan_applications.decision`, `loan_type`, `tenure_mths`, `emp_type` | Customer financial product/underwriting context | Restrict or coarsen when tied to a customer |
| `transactions.amount_inr`, `bal_after`, `dr_cr`, `txn_ts`, `channel`, `counterparty`, `narration`, `txn_status` | Financial activity, account behavior, and counterparties | Redact or aggregate/coarsen for analysts; protect free text and counterparties |
| `transactions.ref_no`, `rrn` | Payment trace identifiers | Hash or redact; also PII_HIGH/linkable identifier |
| `customers.segment`, `risk_cat` | Customer segmentation and risk assessment | Restrict; combine with PII_HIGH when linked to a customer |
| `support_tickets.ticket_text`, `notes` | May disclose disputes, account/card activity and details | Redact or content-scan; also PII_HIGH |
| `kyc_records.kyc_status`, `ovd_type`, `kyc_mode`, `kyc_meta` | Identity verification state and supporting metadata | Restrict/redact; metadata also contains PII |
| `international_customers.residency_status`, `fatca_flag`, `tax_form`, `tin_country`, `fatca_reported_on` | Tax/residency compliance details | Restrict/redact when associated with an identifiable customer |

Fields not listed above are not thereby declared safe. In particular, generic free-text columns (`extra_info`, `remarks`, `col_7`, `ticket_text`, `notes`, `narration`, and JSON-like `kyc_meta`) require profiling and conservative handling. Related identifiers can make combinations sensitive.

## Masking treatment guidance

- **Full:** preserve values only for a narrowly authorized role under explicit policy. A role label alone is not sufficient authorization. If policy is missing or ambiguous, do not return raw values.
- **Partial:** useful for human support workflows: expose only the minimum suffix/prefix needed (for example, last four digits for card/account identifiers; limited phone/email fragments). Apply robust normalization first because observed card values include spaces.
- **Hashed:** useful for stable joins and aggregate analysis on customer/account/transaction references. Use a keyed cryptographic HMAC rather than an unsalted general-purpose hash, and keep the key outside source control. Confirm that stable linkage is actually needed.
- **Redacted:** safest default for SSN/PAN/Aadhaar, DOB, full addresses, free text, KYC metadata, and financial fields when a role has no explicit approved use.

The actual role-to-treatment mapping (Admin, Support Agent, Analyst, Auditor) belongs in a reviewed YAML policy in a later phase. This report does not grant any role access and does not implement masking.

## Analysis limits and follow-up considerations

- Samples were small and used to understand real formats/content, not to prove every value's classification or absence of sensitive data.
- Free-text and JSON content can contain identifiers that column-name scanning misses. Production scanning should inspect representative values safely and fail closed when classification is uncertain.
- SQLite stores dates/timestamps and numeric values with SQLite-specific behavior; validate reflected types and quoting against PostgreSQL later. `cards` uses uppercase identifiers.
- The inspected SQLite database declares the relationships listed above. A future backend import should independently verify its constraints and types.
- Schema inspection did not change records, create tables, or run any organizer loader/rebuild command.
