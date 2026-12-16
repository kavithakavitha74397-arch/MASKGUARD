# MASKGUARD final demo guide

This guide gives a short, repeatable presentation flow for MASKGUARD. It uses the existing API, policies, and demo accounts. It contains no passwords.

## Before the presentation

- Confirm the approved demo accounts already exist and can sign in. Do not run demo bootstrap against an existing account database.
- Confirm the application is configured to use either the packaged SQLite source or the separately provisioned PostgreSQL database. For PostgreSQL, the API connection should use the restricted `maskguard_app` login.
- Keep `.env`, `.secrets/`, database files, and passwords private. Do not put credentials in slides, terminal commands, screenshots, or chat.
- Use only the supplied synthetic demonstration data. The application does not provide row-level customer assignment for real banking data.

## Start MASKGUARD

### Docker Compose

From the MASKGUARD project directory, after the required secret files and database URL are configured as described in [README.md](../README.md):

```powershell
docker compose config --quiet
docker compose up --build -d
docker compose ps
docker compose exec api python -m api.readiness
```

Open the Streamlit URL shown by Compose configuration, normally `http://127.0.0.1:8501`. The UI is bound to loopback; the API is private to the Compose network. Do not run `docker compose down -v` during the demo because it deletes the persistent authentication and audit volume.

### Local Python processes

Activate the project virtual environment and configure `.env` as described in the README. Run readiness first:

```powershell
python -m api.readiness
```

In one terminal, start FastAPI:

```powershell
python -m uvicorn api.main:app --reload --env-file .env
```

In a second terminal, start Streamlit:

```powershell
python -m streamlit run app/ui/streamlit_app.py
```

Open the Streamlit address printed by the command, normally `http://localhost:8501`. FastAPI documentation is at `http://127.0.0.1:8000/docs`.

## Accounts and role scope

Sign in with the already provisioned account for each role. The UI obtains the role from the API; it does not offer a role selector. Passwords are intentionally omitted from this guide.

| Role | Demonstration scope |
|---|---|
| ADMIN | All reviewed tables and classified columns; four approved customer fields may be full. Financial values remain redacted. Only ADMIN can view the audit log. |
| ANALYST | Approved columns in customers, accounts, branches, cards, loan applications, and transactions. PII is tokenized or masked. Support tickets, KYC, and international-customer tables are denied. |
| SUPPORT_AGENT | A narrow approved column set in customers, accounts, branches, and cards. Customer email and mobile are masked. Support tickets and transactions are denied. |
| AUDITOR | Reviewed columns across all nine tables. PII is masked or tokenized; financial values are redacted. Auditor cannot view the audit log. |

## Recommended presentation sequence

### 1. Introduce the security path

Explain that the browser sends requests to Streamlit, Streamlit calls FastAPI, and the backend verifies the account role before the SQL gateway checks a query. The gateway validates supported read-only SQL, checks table and column permissions, masks results, then records audit metadata. PostgreSQL also uses a restricted login and read-only transactions when configured.

Show the authenticated role in the UI. If useful, open Database Overview to show that it reports schema and role access metadata, not source rows.

### 2. Show ADMIN access and financial redaction

Run:

```sql
SELECT customer_id, cust_nm, mob_no, emailid FROM customers LIMIT 5;
```

Expected: the four approved customer fields are returned in full for ADMIN.

Then run:

```sql
SELECT curr_bal FROM accounts LIMIT 5;
```

Expected: the query is permitted, but each balance is `[REDACTED]`. This shows that permission to query a field does not mean its raw value is exposed.

For an identity-data example, run:

```sql
SELECT aadhaar_no FROM kyc_records LIMIT 5;
```

Expected: Aadhaar values receive the specialized mask; they are not returned in full.

### 3. Show ANALYST masking and table denial

Sign in as ANALYST and run:

```sql
SELECT customer_id, cust_nm, emailid FROM customers LIMIT 5;
```

Expected: the query is allowed and PII is tokenized or otherwise protected under the field policy.

Then run:

```sql
SELECT ticket_id FROM support_tickets LIMIT 5;
```

Expected: the API returns a generic query rejection. The audit event records `TABLE_ACCESS_DENIED`. Support tickets are intentionally outside the ANALYST table grant.

### 4. Show SUPPORT_AGENT contact masking and denial

Sign in as SUPPORT_AGENT and run:

```sql
SELECT emailid, mob_no FROM customers LIMIT 5;
```

Expected: the query succeeds and email/mobile are masked.

Then run:

```sql
SELECT ticket_id FROM support_tickets LIMIT 5;
```

Expected: access is denied with a generic response. The current SUPPORT_AGENT policy allows only accounts, branches, cards, and customers; it does not include support tickets. A transaction-table query is also denied.

### 5. Show AUDITOR coverage with protection

Sign in as AUDITOR and run:

```sql
SELECT ticket_id FROM support_tickets LIMIT 5;
```

Expected: access is allowed and ticket identifiers are tokenized.

Then run:

```sql
SELECT curr_bal FROM accounts LIMIT 5;
```

Expected: balances are redacted. Attempting to open the audit log as AUDITOR is denied; that endpoint is ADMIN-only.

### 6. Review the audit log

Sign back in as ADMIN and open Audit Log. Point out the role, success or denial outcome, returned row count, masking-action counts, and safe denial reason. Audit events do not include SQL text, parameter values, or result rows.

## Security points to explain

- The API supplies the role from the authenticated identity; clients cannot submit or override their role.
- Role checks happen before execution. Masking does not grant access to a denied table or column.
- Queries must pass the SQL parser and gateway policy. The gateway rejects write statements and unsupported query forms; database read-only controls are an additional layer.
- Masked and tokenized values can still reveal patterns or stable relationships. Do not treat them as equivalent to row-level authorization or anonymization.
- PostgreSQL least-privilege grants protect the database beneath the application policy. The runtime app login must not be an owner or superuser.
- Audit logging records useful review metadata without storing query or result data.

## Known limitations

- The application enforces table/column policies, not customer-, case-, or branch-level row scopes. It is a synthetic-data demonstration, not a production banking gateway or compliance certification.
- The PostgreSQL live integration test runs only when `MASKGUARD_TEST_POSTGRES_URL` is configured through a protected test environment. It should use the restricted application login and a dedicated test database.
- If the tokenization key is missing, tokenization fails closed to redaction. Confirm key configuration and readiness before demonstrating tokens.
- Rate limiting is process-local. Multiple API workers need a shared limiter for global enforcement.
- The separate legacy dataset Compose fixture is not the secured MASKGUARD deployment and must not be used with the secured database or volume.

## Troubleshooting

| Symptom | Check |
|---|---|
| Login returns 401 | Confirm the account is provisioned and use its password through the login form. Never put credentials in a query, command argument, screenshot, or chat. |
| Query is rejected | Confirm the query uses an allowed table and projected columns for the signed-in role. A generic rejection is expected for unauthorized access. |
| PII appears as `[REDACTED]` instead of a token | Check that a valid tokenization key is configured and review the API readiness report. Missing or invalid keys fail closed. |
| API or UI does not become healthy | Check `docker compose ps`, the API readiness command, secret-file paths, configured database URL, and that the required schema is present. Do not print secret file contents while troubleshooting. |
| PostgreSQL live test is skipped | The test runner does not have `MASKGUARD_TEST_POSTGRES_URL` configured. Configure it locally through a protected secret mechanism; do not paste the URL into source or chat. |
| Port is already in use | Stop only the unrelated local process or configure a different loopback `MASKGUARD_UI_PORT`; do not delete the persistent Compose volume. |

## Stop the demo

For Docker, stop services while retaining account and audit state:

```powershell
docker compose down
```

Do not add `-v` unless deleting the persistent local authentication and audit data is intended.
