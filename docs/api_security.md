# MASKGUARD Phase 5: REST API and Authentication

## Architecture

`api/main.py` exposes a FastAPI application and delegates every SQL request to the existing `security.query_gateway.SQLQueryGateway`. The gateway validates SQL, uses SQLite URI read-only mode and `query_only` or PostgreSQL SELECT-only credentials and transaction read-only mode, enforces query time and result limits, applies masking, and creates one structured audit event per attempt. The API adds the verified username to that event; it does not create a duplicate audit record. User credentials are stored in a separate local SQLite database managed by `api/user_store.py` and are never stored in the organizer database.

## Installation and configuration

In the VS Code terminal, activate your project virtual environment and run:

```powershell
python -m pip install -r requirements.txt
Copy-Item .env.example .env
```

Replace placeholder values in the local `.env` file. Generate separate random secrets of at least 32 bytes for `MASKGUARD_JWT_SECRET` and `MASKGUARD_TOKENIZATION_KEY`. Do not commit `.env`. Set `MASKGUARD_DATABASE_PATH` to the organizer SQLite file, or configure `MASKGUARD_DATABASE_URL` or `MASKGUARD_DATABASE_URL_FILE` for PostgreSQL using the restricted `maskguard_app` login. Configure exactly one URL source. Set distinct paths for `MASKGUARD_AUTH_DB_PATH` and `MASKGUARD_AUDIT_DB_PATH`. The audit store refuses to share a path with the configured banking database, the known organizer database, or the authentication database.

The application loads `.env` without overriding variables already set in the process. Check configuration and the organizer schema without reading banking rows by running `python -m api.readiness`. Start the API with `python -m uvicorn api.main:app --reload --env-file .env`.

The API reads these settings:

| Variable | Purpose | Default |
|---|---|---|
| `MASKGUARD_JWT_SECRET` | HS256 signing key, at least 32 bytes | Required |
| `MASKGUARD_JWT_ISSUER` | Required issuer claim | `maskguard` |
| `MASKGUARD_JWT_AUDIENCE` | Required audience claim | `maskguard-api` |
| `MASKGUARD_JWT_ACCESS_MINUTES` | Access token lifetime, 1–60 minutes | `15` |
| `MASKGUARD_AUTH_DB_PATH` | Separate user database | `./maskguard_auth.sqlite3` |
| `MASKGUARD_AUDIT_DB_PATH` | Separate persistent query audit database | `./maskguard_audit.sqlite3` |
| `MASKGUARD_DATABASE_PATH` | Read-only banking SQLite database | verified project database |
| `MASKGUARD_DATABASE_URL` | PostgreSQL `postgresql+psycopg` URL for `maskguard_app`; configure instead of `MASKGUARD_DATABASE_URL_FILE` | Empty (SQLite mode) |
| `MASKGUARD_DATABASE_URL_FILE` | Path to a mounted PostgreSQL URL secret for `maskguard_app`; configure instead of `MASKGUARD_DATABASE_URL` | Empty |
| `MASKGUARD_TOKENIZATION_KEY` | Runtime HMAC masking key | Optional; tokenized values redact if absent |
| `MASKGUARD_MAX_REQUEST_BYTES` | Maximum request body | `65536` |
| `MASKGUARD_QUERY_RATE_PER_MINUTE` | Per-user query limit | `30` |
| `MASKGUARD_LOGIN_RATE_PER_MINUTE` | Per username and client login limit | `10` |

## Development demo users

Demo bootstrap is disabled by default and runs only with `MASKGUARD_ENV=development` and `MASKGUARD_ENABLE_DEMO_BOOTSTRAP=true`. Configure all four password variables using unique values of at least 12 characters. For local development, set them in the process environment or a local untracked `.env` file, then run:

```powershell
python -m api.user_store bootstrap-demo
```

This creates `demo_admin`, `demo_support`, `demo_analyst`, and `demo_auditor`. It does not print the configured passwords. A repeated bootstrap fails on duplicate usernames; it never resets or overwrites accounts. Normal user creation requires an `ADMIN` identity in the user-store API. Login accepts no role field.

### One-time first ADMIN provisioning

Production deployments without an existing account can provision the initial ADMIN through the private CLI. It checks and inserts in one SQLite write transaction and refuses to proceed unless `api_users` contains zero rows. It prompts for username and password interactively (password and confirmation use `getpass`), applies the normal user-store validation, and stores only the existing Argon2 hash. It creates no HTTP endpoint and does not use or change the development demo bootstrap.

For the current Docker Compose deployment, run from the project directory and attach to the running API container's TTY:

```powershell
docker exec -it maskguard-api-1 python -m api.user_store provision-first-admin
```

The container reads `MASKGUARD_AUTH_DB_PATH=/var/lib/maskguard/auth.sqlite3`, so this command provisions the persistent authentication store used by the API. Type the username at the visible prompt and enter the password only at the hidden prompt; do not add either value as a command argument or environment variable. A second run is refused once any account exists. Run this manually once after deployment and before the first login. It does not connect to or modify the PostgreSQL banking database.

### One-time provisioning of approved operator accounts

To add an individual operator login to the existing deployment, run the following commands from the project directory in an interactive terminal:

```powershell
docker exec -it maskguard-api-1 python -m api.user_store provision-account demo_analyst ANALYST
docker exec -it maskguard-api-1 python -m api.user_store provision-account demo_support SUPPORT_AGENT
docker exec -it maskguard-api-1 python -m api.user_store provision-account demo_auditor AUDITOR
```

Each invocation prompts for the existing ADMIN username and password, then the new account password twice using hidden input. If hidden input is unavailable, the CLI exits before account creation instead of accepting echoed input. The existing credentials are checked through `UserStore.authenticate`; creation uses the ADMIN-authorized `create_user` method. The allowlist accepts only `demo_analyst`/`ANALYST`, `demo_support`/`SUPPORT_AGENT`, and `demo_auditor`/`AUDITOR`; it does not create `demo_admin` or add a role. Passwords must be unique to their accounts and at least 12 characters. They are stored only as Argon2 hashes. Do not pass passwords as command arguments or place them in shell history, environment configuration, or logs. Store the new passwords in an approved password manager or secret store. Duplicate account names are refused, and existing records are never overwritten.

The command runs inside the API container and resolves `MASKGUARD_AUTH_DB_PATH` from the same container environment as FastAPI (`/var/lib/maskguard/auth.sqlite3` in this Compose setup), backed by the persistent `maskguard_state` volume. It does not depend on demo bootstrap flags or development mode. Run each command only once for its account.

## Authentication and authorization

`POST /auth/token` verifies a password against an Argon2 hash and returns a 15-minute bearer token. JWT validation uses only HS256 and requires signature, `exp`, `iat`, issuer, audience, token type, subject, role, and token ID. The token role is checked against the current user-store entry, so deleted users or changed roles invalidate older claims. The API takes the role solely from this verified identity.

All four roles may submit read-only SELECT queries only within their role-specific table and column grants. Projection access and masking are separate: a permitted column can still be partially masked or redacted. ADMIN receives raw values only for the four approved customer fields (`customer_id`, `cust_nm`, `mob_no`, `emailid`). Unknown classifications remain denied. Only ADMIN can read `/audit`. No public user-management endpoint is exposed.

## Endpoints

| Method and path | Access | Behavior |
|---|---|---|
| `POST /auth/token` | Public, rate-limited | Accepts `username` and `password`; returns bearer JWT |
| `GET /users/me` | Authenticated | Returns username and trusted role |
| `POST /query` | Authenticated, per-user rate-limited | Accepts `sql` and optional named `parameters`; returns gateway-masked rows plus per-output masking action labels |
| `GET /health` | Public | Returns only `{"status":"ok"}` |
| `GET /audit` | ADMIN | Returns sanitized gateway event metadata |

Extra request fields are rejected. For example, a `role` field in `/query` is invalid. Query parameters use SQLAlchemy named binding (`:name`). The API has a 64 KiB default body cap. Rate limits are process-local: 30 query requests per user per minute and 10 login attempts per username/client per minute. Multi-worker deployments need a shared limiter for a global limit.

### Example requests

Login (Postman: `POST http://127.0.0.1:8000/auth/token`, JSON):

```json
{"username":"demo_analyst","password":"<configured local password>"}
```

Use the returned token as `Authorization: Bearer <access_token>`:

```json
{"sql":"SELECT emailid FROM customers WHERE customer_id = :customer_id","parameters":{"customer_id":"<synthetic or authorized identifier>"}}
```

The output remains masked according to ANALYST policy. Never put secrets in query text or parameters.

The additive `masking_actions_by_column` response field reports each output's gateway treatment (such as `FULL`, `EMAIL`, `TOKENIZE`, or `REDACT`). It contains no field values and lets the UI identify approved unmasked outputs without parsing SQL or duplicating policy.

## Audit and error responses

The gateway emits one event for each query attempt, including authenticated username, role, query ID, UTC timestamp, normalized query fingerprint, outcome, row count, masking action counts, and a safe denial code. A separate SQLite audit database stores only these metadata fields; it never stores SQL, parameter values, JWTs, passwords, secrets, or result data. The database uses per-operation transactions, WAL journaling, and a busy timeout. `/audit` reads the persisted records and remains ADMIN-only. If an audit write fails, the API fails the query request with a generic server error rather than reporting an unaudited result as successful.

Expected errors include `401` for missing/invalid credentials, `403` for insufficient authorization, `413` for oversized requests or gateway result limits, `422` for invalid request fields, `429` for rate limits, `400` for rejected queries, `504` for query timeouts, and a generic `500` for internal errors. Raw database and exception messages are not returned.

## Security limitations

The role-based policy is table/column level and does not implement row-level authorization: each role can query every row in its permitted tables. This project uses synthetic organizer demo data. Before production use with real banking data, enforce assigned-customer, assigned-case, and branch-level row scope in a trusted server-side policy. Sensitive WHERE/JOIN/ORDER/GROUP uses are denied except for the exact bound equality lookups and verified foreign-key joins in the gateway policy. Arbitrary aggregate analytics are not authorized. The audit database is durable across application restarts, but the local SQLite file still needs protected filesystem permissions, backups, and a retention policy. The in-memory limiter is process-local. The JWT secret needs managed rotation and secure deployment-time delivery. HTTPS and network access controls must be provided by the deployment environment. The endpoint does not implement account lockout, refresh tokens, or a public account-management workflow.

### Database backend safeguards

SQLite uses URI `mode=ro`, `PRAGMA query_only`, a SQLite authorizer, a progress-handler timeout, and a temporary result-length limit. PostgreSQL uses a dedicated SELECT-only login, `SET TRANSACTION READ ONLY`, transaction-local `statement_timeout` and `lock_timeout`, a PostgreSQL function allowlist in the SQL AST, server-side result streaming, and the same application row/byte ceilings. PostgreSQL local settings are cleared by rolling back the transaction when SQLAlchemy closes the connection; a timeout-aborted transaction is not sent extra RESET statements. The PostgreSQL role-creation script grants SELECT only on the organizer schema tables.

### SQLite gateway cleanup behavior

Query execution is serialized per gateway. A `SUCCESS` audit event is persisted only after execution, result checks, masking, guard cleanup, and the SQLAlchemy connection context have all completed. If guard cleanup fails, the gateway tries SQLAlchemy's public connection invalidation and detachment methods, engine disposal, and a driver close. The gateway is disabled immediately when cleanup state is uncertain, including when those containment attempts fail; later requests through that gateway are rejected and cannot reuse its pool.

The gateway cannot promise physical driver closure if every invalidation, detachment, pool-disposal, and close operation itself fails. In that exceptional case, the gateway remains disabled and reports an error, but an external owner that separately retained the injected SQLAlchemy engine is outside that gateway's fail-stop boundary. Do not share an injected engine with query paths that bypass the gateway.

### Test database isolation

`tests/conftest.py` sets `PYTHON_DOTENV_DISABLED=1` and synthetic organizer, authentication, audit, JWT, and masking-key values before importing the application. It also replaces the gateway's default database path before `api.main` is imported. Each test then receives per-test synthetic database paths. If the host denies pytest's default temporary root, run with a new unique `--basetemp` under an accessible temporary directory; do not point tests at `.env` database paths.

`UserStore.__init__` still resolves the known organizer path for its equality-only protected-path check when a synthetic user store is constructed. This is path canonicalization and may consult filesystem metadata; it does not open SQLite, read database contents, or inspect sidecars. Accordingly, the test setup guarantees synthetic database connections, not zero filesystem metadata interaction with the organizer path.

## Verification

The security suite uses synthetic values, in-memory SQLite banking schemas, and temporary audit databases. It does not open, alter, rebuild, or seed the organizer database. Phase 2.2 verification ran with `PYTHONDONTWRITEBYTECODE=1`, `PYTHON_DOTENV_DISABLED=1`, and a unique temporary `--basetemp`: **194 passed, 1 third-party AnyIO/pytest deprecation warning**. These results apply to the current source state; they do not certify production readiness or physical driver closure when all containment operations fail.
