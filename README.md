# MASKGUARD

**Role-aware SQL query gateway with dynamic data masking**

MASKGUARD is a local demonstration application for controlled access to the organizer-provided BFSI SQLite dataset. The FastAPI backend authenticates users, applies the reviewed role/table/column permissions, accepts only supported read-only queries, masks results, and writes persistent audit metadata. The Streamlit frontend calls that API; it never connects directly to SQLite.

## Problem and solution

Banking data combines personal identifiers, contact details, account information, and financial records. A single unrestricted query interface can expose more than a user's task requires. MASKGUARD demonstrates a backend-enforced approach: authenticate the user, validate one read-only query, apply role and column permissions, mask allowed results, and record safe audit metadata.

## Features

- FastAPI authentication with Argon2 password hashes and short-lived, signed JWTs.
- Role-based table and column checks before SQL execution.
- Read-only SQLite and PostgreSQL adapters with query and result limits.
- Source-aware PII masking, tokenization, specialized contact/identity masks, and financial redaction.
- Persistent audit events without SQL text, bind values, or result rows.
- Streamlit UI that uses the API and does not choose roles or authorize SQL.

## Architecture

```text
Browser → Streamlit UI → FastAPI authentication and query API
                              ├─ SQLite organizer DB (mode=ro, query_only)
                              ├─ OR PostgreSQL organizer DB (SELECT-only role + read-only transactions)
                              ├─ separate authentication SQLite DB
                              └─ separate persistent audit SQLite DB
```

The backend remains the security boundary. The UI never accepts a role choice and never makes authorization decisions. The verified role comes from the account returned by `GET /users/me` and is enforced again by FastAPI and the SQL gateway.

See [ARCHITECTURE.md](ARCHITECTURE.md) for the request flow and [SECURITY.md](SECURITY.md) for security controls and operating limits.

## Technology

- Python, FastAPI, Uvicorn, Pydantic, PyJWT, Argon2
- Streamlit and Requests
- SQLAlchemy, SQLGlot, SQLite, PostgreSQL (psycopg 3)
- PyYAML is installed for project compatibility; `policies/roles.yaml` is currently an empty starter placeholder and is **not** the runtime authorization source. Runtime table/column permissions are in `security/access_policies.py`; masking rules are in `security/masking_policies.py`.

## Prerequisites

- Python 3.11 or later with `venv` and `pip`
- For SQLite demos, an authorized organizer dataset supplied separately; dataset and exports are intentionally excluded from source control and Docker build contexts.
- For Railway, a pre-provisioned PostgreSQL database matching the reviewed nine-table schema and a dedicated read-only application role.
- A local browser and access to the selected database service

## Install

Run these commands from the MASKGUARD project root in PowerShell:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
Copy-Item .env.example .env
```

If PowerShell blocks activation, use `.venv\Scripts\activate.bat` from Command Prompt.

## Configure the local environment

Edit the untracked `.env` file. Set `MASKGUARD_JWT_SECRET` and `MASKGUARD_TOKENIZATION_KEY` to separate unique random secrets of at least 32 bytes. Do not commit or share `.env`; do not put secrets in SQL, screenshots, or logs. Keep demo bootstrap disabled outside isolated development environments.

For a local SQLite run, set `MASKGUARD_DATABASE_PATH` to the separately supplied dataset. Authentication and audit files must use distinct paths (`MASKGUARD_AUTH_DB_PATH` and `MASKGUARD_AUDIT_DB_PATH`) and remain separate from the organizer dataset. The readiness check validates the configured schema using a read-only connection and does not read banking rows:

```powershell
python -m api.readiness
```

A missing tokenization key keeps tokenized values fail-closed as redacted. A missing JWT secret or placeholder JWT secret prevents startup.

## PostgreSQL backend (second-backend requirement)

The SQL gateway supports PostgreSQL through `MASKGUARD_DATABASE_URL` or a mounted secret file named by `MASKGUARD_DATABASE_URL_FILE`. Configure one source only. The file setting avoids placing the URL in shell history or container environment metadata. The application reads it at startup and does not log its contents.

For hosted environments that provide separate PostgreSQL references, configure all five validated components instead: `MASKGUARD_DATABASE_HOST`, `MASKGUARD_DATABASE_PORT`, `MASKGUARD_DATABASE_NAME`, `MASKGUARD_DATABASE_USER`, and `MASKGUARD_DATABASE_PASSWORD`. Do not configure these alongside either URL source. SQLAlchemy constructs the URL from components and safely handles reserved password characters. Port and required fields are validated with redacted errors.

The secured PostgreSQL target is database `maskguard`, application role `maskguard_app`, and separate administrative role `maskguard_user`. A legacy local Saffron fixture uses a different database and role, contains password fallbacks, and grants table-wide access to `maskguard_reader`; its Compose file and credential script are excluded from publication. It does not reproduce the secured deployment. Do not use it against a live database or volume. A separate isolated deployment-test Compose project is still required before this setup can be reproduced with Docker.

The root `01_schema_safe.sql` is the non-destructive nine-table schema. The legacy nested SQL directory is excluded from publication because it contains data exports and destructive fixture initialization scripts. Any synthetic seed data for an isolated test database must be supplied separately and reviewed before use. Never run initialization scripts on an existing persistent volume.

For an existing secured PostgreSQL deployment, place the full connection URL in a protected secret file and set `MASKGUARD_DATABASE_URL_FILE` in the private runtime environment to that file's path. Keep the file readable only by the application process. Run `python -m api.readiness`; deployment requires a valid JWT secret and the expected schema. Do not use an administrator login for application connections.

## Docker demonstration deployment

The root `docker-compose.yml` builds separate non-root API and Streamlit images. The API has no public host port; Streamlit is bound to loopback. Authentication and audit stores use a persistent named volume. Runtime keys and the database URL are mounted as Compose secrets. The API image intentionally contains no organizer dataset. Configure `.secrets/database_url` for a pre-provisioned PostgreSQL database using the dedicated least-privilege application role. Never use an administrator URL.

Generate local secrets and start the services (PowerShell, project root):

```powershell
New-Item -ItemType Directory -Force .secrets | Out-Null
$jwt = [Convert]::ToBase64String([Security.Cryptography.RandomNumberGenerator]::GetBytes(48))
$tokenKey = [Convert]::ToBase64String([Security.Cryptography.RandomNumberGenerator]::GetBytes(48))
[IO.File]::WriteAllText((Join-Path (Get-Location) '.secrets/jwt_secret'), $jwt)
[IO.File]::WriteAllText((Join-Path (Get-Location) '.secrets/tokenization_key'), $tokenKey)
# Write the PostgreSQL URL to this protected file without placing it in shell history.
# Use a secure editor or secret manager to create .secrets/database_url.
Copy-Item .env.example .env
docker compose config --quiet
docker compose up --build -d
docker compose ps
```

The Compose configuration does not create or modify a PostgreSQL database or its grants. PostgreSQL must already be initialized and reviewed. Docker does not support changing an existing Compose named volume through this stack; keep it persistent and do not run `docker compose down -v` unless deleting local authentication/audit data is intended. To stop services while preserving state, run `docker compose down`.

Check API readiness inside the service with `docker compose exec api python -m api.readiness`; `GET /health` is a process health check and does not substitute for the readiness report.

## Railway deployment

Deploy the API and Streamlit UI as separate Railway services from the same GitHub repository. Configure each service to use its Dockerfile at the repository root: `Dockerfile.api` for the API and `Dockerfile.ui` for the UI. The Dockerfiles honor Railway's `PORT` variable; set API `PORT=8000` and UI `PORT=8501`. Generate HTTPS public domains for the API and UI, and set API health check path to `/health` and UI health check path to `/_stcore/health`.

Provision a PostgreSQL service or connect an existing secured PostgreSQL database with the expected schema. Set `MASKGUARD_BANKING_BACKEND=postgresql` explicitly. Configure exactly one database source: `MASKGUARD_DATABASE_URL` (or `_FILE`), or all five `MASKGUARD_DATABASE_HOST`, `MASKGUARD_DATABASE_PORT`, `MASKGUARD_DATABASE_NAME`, `MASKGUARD_DATABASE_USER`, and `MASKGUARD_DATABASE_PASSWORD` values using Railway references. Component settings safely handle reserved password characters. An empty unresolved PostgreSQL reference now fails startup instead of selecting SQLite. Do not use database administrator credentials. Set unique `MASKGUARD_JWT_SECRET` and `MASKGUARD_TOKENIZATION_KEY` values in Railway's API service variables; generate independent random values of at least 32 bytes. Set `MASKGUARD_ENV=production`, `MASKGUARD_ENABLE_DEMO_BOOTSTRAP=false`, `MASKGUARD_AUTH_DB_PATH=/data/auth.sqlite3`, and `MASKGUARD_AUDIT_DB_PATH=/data/audit.sqlite3`.

Attach a persistent Railway volume to the API service at `/data`; otherwise authentication and audit SQLite files will not survive redeploys. The API entrypoint adjusts ownership of this dedicated mount and drops to its unprivileged runtime UID before starting FastAPI. The existing UI client requires HTTPS for non-local API origins, so set `MASKGUARD_API_URL` on the UI service to the API's HTTPS public domain, for example `https://${{API.RAILWAY_PUBLIC_DOMAIN}}` when the service is named `API`. This makes the API reachable publicly; its existing authentication, authorization, and query controls remain in force. Configure each generated domain to target its service's listening port. Keep all credentials in Railway's variable manager, never in GitHub or `.env.example`.

After configuring variables and storage, deploy the API, run `python -m api.readiness` through an authorized one-off shell or deployment command, and verify the expected PostgreSQL schema and secret readiness checks before exposing the UI. Provision the first ADMIN interactively using the existing operator CLI after persistent storage is attached. Do not enable demo bootstrap or include the organizer dataset in the build.

### Provision the first production ADMIN

When the production authentication database is empty, provision its first ADMIN interactively inside the running API container:

```powershell
docker exec -it maskguard-api-1 python -m api.user_store provision-first-admin
```

The command uses the container's configured `MASKGUARD_AUTH_DB_PATH` (`/var/lib/maskguard/auth.sqlite3` in Compose), prompts for the username and hidden password/confirmation, and stores the password with Argon2. It only succeeds if the `api_users` table is empty; it refuses to run if any account exists. Never pass passwords on the command line. Run this once manually before signing in. This does not alter the banking database and is separate from the development-only demo bootstrap.

## Prepare demo accounts

Demo bootstrap is disabled in `.env.example`. Only when demo accounts need to be created, set:

```text
MASKGUARD_ENV=development
MASKGUARD_ENABLE_DEMO_BOOTSTRAP=true
```

Configure all four demo passwords in `.env`, then run this **once**:

```powershell
python -m api.user_store bootstrap-demo
```

It creates `demo_admin`, `demo_support`, `demo_analyst`, and `demo_auditor` in the separate authentication database. Passwords are not printed. Bootstrap does not reset existing accounts and a repeated run will fail on duplicate usernames. If accounts already exist, skip bootstrap.

### Provision one approved operator account

For an existing production ADMIN, use the individual-account CLI instead of demo bootstrap. It authenticates the ADMIN against the configured authentication database, permits only the three fixed username/role pairs below, prompts for both passwords with hidden input, and stores the new password as an Argon2 hash. It does not require development mode, create `demo_admin`, reset accounts, or change role policies. Run once for each account from the project directory:

```powershell
docker exec -it maskguard-api-1 python -m api.user_store provision-account demo_analyst ANALYST
docker exec -it maskguard-api-1 python -m api.user_store provision-account demo_support SUPPORT_AGENT
docker exec -it maskguard-api-1 python -m api.user_store provision-account demo_auditor AUDITOR
```

At each prompt, enter the existing `maskguard_admin` username and its password, then enter and confirm a distinct new password of at least 12 characters for that account. Password prompts are hidden; if the terminal cannot guarantee hidden input, the CLI exits without creating an account. Never pass passwords as command-line arguments or put them in shell history, `.env`, logs, or chat. The command uses the container's `MASKGUARD_AUTH_DB_PATH` (`/var/lib/maskguard/auth.sqlite3` in Compose), the same persistent store used by the API. A duplicate target is refused without changing its existing record. Save the passwords you choose in an approved password manager or secret store for later login testing.

## Start the application

Open two terminals at the project root and activate `.venv` in each.

Terminal 1, FastAPI backend:

```powershell
python -m uvicorn api.main:app --reload --env-file .env
```

Terminal 2, Streamlit frontend:

```powershell
python -m streamlit run app/ui/streamlit_app.py
```

Open the Streamlit URL printed in Terminal 2 (normally `http://localhost:8501`). The frontend calls the API origin in `MASKGUARD_API_URL`, normally `http://127.0.0.1:8000`. Remote API origins must use HTTPS. Before startup, set a unique JWT secret; readiness will fail if it is missing or a placeholder.

FastAPI’s interactive API documentation is at [http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs). It supports `POST /auth/token`, `GET /users/me`, `POST /query`, and Admin-only `GET /audit`.

## Four-role demonstration

Sign in with the corresponding provisioned account. The UI obtains the role from the backend; there is no role selector.

| Account | Suggested demonstration |
|---|---|
| `demo_support` | Run `SELECT emailid, mob_no FROM customers LIMIT 5` to show contact masking. Then query `transactions` or project `customer_id` to show denial. |
| `demo_analyst` | Run `SELECT cust_nm, emailid FROM customers LIMIT 5` to show protected PII. Then query `support_tickets` to show table denial. |
| `demo_admin` | Run `SELECT customer_id, cust_nm, mob_no, emailid FROM customers LIMIT 5` to show the four approved unmasked fields. Financial values remain redacted. Use the Audit Log page to review successful and denied requests. |
| `demo_auditor` | Run `SELECT pan_no, aadhaar_no FROM kyc_records LIMIT 5` to show specialized masking. Auditor does not receive raw PII or unrestricted financial data. |

The query view labels each output column with the masking action reported by the gateway. Access permission and value treatment are separate. The Admin audit page uses the existing `/audit` endpoint; the API also checks Admin authorization.

Queries can declare one of `general_read`, `customer_support`, `risk_analytics`, or `audit_review` as business purpose. Purpose rules can narrow the authenticated role's access and never grant permissions beyond its table/column policy. Missing purpose retains only baseline role policy; unsupported purposes are denied. The dashboard's backend status and classification summary are live API metadata; integrity and backend verification labels refer to test evidence and do not assert that the active banking database was fingerprinted.

The current application role scope is:

| Role | Current access |
|---|---|
| `ADMIN` | All nine reviewed tables and statically classified columns. Only four approved customer fields are returned in full; financial values remain redacted. |
| `ANALYST` | Approved columns from customers, accounts, branches, cards, loan applications, and transactions. PII is protected; support tickets, KYC, and international customer tables are denied. |
| `SUPPORT_AGENT` | A narrow column set in customers, accounts, branches, and cards. Customer contacts receive purpose-specific masks; support tickets and transactions are denied. |
| `AUDITOR` | Reviewed columns across all nine tables. PII is masked or tokenized, financial values are redacted, and audit-log access remains ADMIN-only. |

For a presentation sequence with safe example queries and expected outcomes, see [docs/FINAL_DEMO_GUIDE.md](docs/FINAL_DEMO_GUIDE.md).

## Data protection and demo scope

The application reads the organizer SQLite file through SQLite `mode=ro` and enables `PRAGMA query_only`, or uses PostgreSQL with a dedicated SELECT-only login and transaction-level read-only mode. It does not regenerate, seed, or write the organizer database. Tests use synthetic in-memory databases and temporary auth/audit databases. Do not run the organizer data loader as part of application setup; it can rebuild the supplied dataset.

Role permissions are table/column-level, not row-level. This demo uses synthetic organizer data. Assigned-customer, assigned-case, and branch-level row authorization is required before use with real banking data.

## Tests

Run the complete suite from the project root:

```powershell
python -m pytest -q --basetemp=.pytest-tmp
```

On Windows, if an existing temp directory cannot be cleaned, use a fresh system temp directory and disable pytest's cache plugin, for example `python -m pytest -q -p no:cacheprovider --basetemp="$env:TEMP\maskguard-run-unique"`.

The tests use synthetic fixtures; they do not query or modify the organizer dataset. PostgreSQL adapter checks run without a server. The optional live gateway check requires `MASKGUARD_TEST_POSTGRES_URL` through a protected test-runner environment, pointing to the dedicated `maskguard_app` login on the documented test database. It verifies connection identity, masked reads, policy/parser denials, read-only transaction mode, and transaction-local timeouts. Write-shaped input is rejected by the gateway before a write statement is sent to PostgreSQL. The test is skipped when the variable is absent. Never put a real connection URL in source or shell command history.

## Current API endpoints

- `GET /health`
- `POST /auth/token`
- `GET /users/me`
- `POST /query`
- `GET /audit` (ADMIN only)

The application does not expose public user-management endpoints. See [DEPLOYMENT.md](DEPLOYMENT.md) for PostgreSQL setup and deployment gates. See [docs/api_security.md](docs/api_security.md), [docs/query_gateway.md](docs/query_gateway.md), and [docs/masking_engine.md](docs/masking_engine.md) for implementation details.

Implementation evidence: [baseline](docs/IMPLEMENTATION_BASELINE.md), [backend verification](docs/DATABASE_BACKEND_VERIFICATION.md), [classification evaluation](docs/CLASSIFICATION_EVALUATION.md), [raw-data integrity](docs/RAW_DATA_INTEGRITY_EVIDENCE.md), [role demonstration](docs/ROLE_DEMONSTRATION.md), [requirement traceability](docs/REQUIREMENT_TRACEABILITY.md), [judge demo](docs/JUDGE_DEMO.md), and [final verification](docs/FINAL_VERIFICATION_REPORT.md).
