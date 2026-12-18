# MASKGUARD implementation baseline

Captured during Phase 0 on branch `main` at baseline commit `e062309`. No source files were changed during the audit. A pre-existing untracked master plan file was preserved.

## Architecture found

- Streamlit UI: `app/ui/streamlit_app.py`, with API client in `app/ui/client.py`.
- FastAPI entrypoint and lifespan: `api/main.py`. It resolves configuration, initializes separate authentication/audit SQLite stores, creates the selected gateway, and disposes owned resources on shutdown.
- Banking query gateway: `security/query_gateway.py`; SQLGlot parsing, role/table/column authorization, read-only execution, result masking, and audit event creation use one shared path.
- Banking database adapters: `security/database/sqlite.py` (URI `mode=ro`, SQLite authorizer and `query_only`) and `security/database/postgresql.py` (psycopg, transaction read-only, local statement and lock timeouts).
- Authentication and sessions: Argon2 user records in `api/user_store.py`; signed short-lived JWT validation in `api/auth.py` and dependencies in `api/dependencies.py`.
- Classification: deterministic schema-name and bounded sample scanning in `security/scanner.py`; runtime role classification and column permissions in `security/access_policies.py`.
- Masking: `security/masking.py` and `security/masking_policies.py`.
- Audit: metadata-only SQLite store in `security/audit_store.py`, separate from banking data.
- Deployment: root `docker-compose.yml`, `Dockerfile.api`, and `Dockerfile.ui`.

## Databases and roles

- SQLite is the packaged local banking-data option and is opened read-only. Authentication and audit use separate SQLite files.
- PostgreSQL is the alternate banking-data backend selected by `MASKGUARD_DATABASE_URL` or its mounted file variant. It must use the restricted application role and read-only transactions. Its live integration needs a protected test database.
- Canonical role identifiers: `ADMIN`, `ANALYST`, `SUPPORT_AGENT`, and `AUDITOR`. “SUPPORT” is a UI display label; the API role is `SUPPORT_AGENT`.

## Baseline tests

Documented command: `python -m pytest -q --basetemp=.pytest-tmp`. On Windows, pytest could not remove a pre-existing `.pytest-tmp` directory (`PermissionError`) and reported setup errors. The verified equivalent used a fresh system temporary base: `python -m pytest -q -p no:cacheprovider --basetemp=<fresh-system-temp>`: **239 passed, 1 skipped**. The skip is the live PostgreSQL gateway integration requiring protected `MASKGUARD_TEST_POSTGRES_URL`.

## Baseline configuration/deployment notes

- `api/database_config.py` originally read `MASKGUARD_DATABASE_URL` directly or from `MASKGUARD_DATABASE_URL_FILE`; `security/database/postgresql.py` parsed strings with SQLAlchemy `make_url`.
- Repository docs described Railway variable references but local inspection cannot determine whether references resolve in the external Railway runtime. No Railway account, variables, credentials, or deployment were accessed.
- Git status was `main...origin/main` with the master plan untracked. No baseline commit was created.

## Baseline gaps against acceptance criteria

- Existing scanner was deterministic, bounded, redacted sample values, and failed unknown fields closed; no labeled synthetic evaluation metrics existed.
- Both banking adapters and shared gateway existed; live PostgreSQL contract was not verifiable without test infrastructure.
- No deterministic record-content fingerprint evidence existed.
- Four-role enforcement and masking tests existed; no generated same-record role output existed.
- Audit wrote safe metadata but lacked a hash-linked tamper-evidence chain and purpose decision metadata.
- No context-aware business-purpose layer existed.
- UI had authenticated query, classification and admin audit views, but did not present active backend and evidence scope together.
- Required consolidated traceability and final verification docs did not exist.
