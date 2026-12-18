# MASKGUARD deployment and verification

## Current implementation target

The application supports two organizer-data backends through the same SQL query gateway:

- SQLite: URI `mode=ro`, `PRAGMA query_only`, SQLite authorizer, bounded execution.
- PostgreSQL: `postgresql+psycopg`, dedicated `maskguard_app` login with restricted SELECT grants, transaction read-only mode, transaction-local statement/lock timeouts, function allowlist, streamed bounded results.

Authentication and audit metadata remain in separate SQLite files. The organizer database is never used for user or audit records.

## Docker deployment

The root Compose stack builds `Dockerfile.api` and `Dockerfile.ui`. Both images run as an unprivileged user and include health checks. Only Streamlit is published, bound to `127.0.0.1`; put it behind a TLS reverse proxy before remote access. The API remains on the private Compose network. Authentication and audit SQLite files are stored in the persistent `maskguard_state` volume. JWT, tokenization, and source database URL are mounted from host secret files under `.secrets/` by default.

The API image does not include the organizer dataset. Configure `.secrets/database_url` with a secured, pre-provisioned PostgreSQL URL for the dedicated read-only application role. Keep JWT and tokenization keys in the other secret files described in README.md, then run:

```powershell
docker compose config --quiet
docker compose up --build -d
docker compose ps
docker compose exec api python -m api.readiness
```

Stop without deleting persistent auth/audit data using `docker compose down`. Do not use `docker compose down -v` unless deletion of those records is intended. Docker configuration and runtime were not validated in this environment when the Docker daemon is unavailable.

## PostgreSQL deployment

The secured target is PostgreSQL 16 with database `maskguard`, application role `maskguard_app`, and separate administrative role `maskguard_user`. The application URL must use the app role. Configure either `MASKGUARD_DATABASE_URL` or `MASKGUARD_DATABASE_URL_FILE`; when using a mounted secret, set the latter to the secret file path. The application rejects simultaneous settings and does not include secret values in its configuration errors.

The nested Compose project is a legacy Saffron fixture. It does not match the secured target and creates `maskguard_reader` with broad table-level SELECT. The root Compose stack above is the MASKGUARD application deployment; it expects a separately provisioned source database and does not alter source privileges. Do not use the nested fixture for the secured deployment.

The nested legacy fixture and its embedded credential defaults are excluded from Git publication. Dataset exports and SQLite/SQL data dumps are also excluded. Do not try to use those local fixture files as a Railway database source.

For a fresh isolated database only, use `01_schema_safe.sql`, then load separately supplied and reviewed synthetic data if required, followed by a reviewed role/ACL initialization step. The legacy nested schemas and data scripts are excluded from publication; the original fixture schema contains `DROP TABLE` statements. Initialization scripts are not migrations and must never be run against a populated database.

After configuring a protected runtime secret file and the JWT key, run `python -m api.readiness`. It must pass database connectivity/schema checks and the JWT secret check before starting the API. Tokenization remains fail-closed to redaction when no valid tokenization key is configured.

## Run the application

Terminal 1:

```powershell
python -m uvicorn api.main:app --reload --env-file .env
```

Terminal 2:

```powershell
python -m streamlit run app/ui/streamlit_app.py
```

The UI continues to call the same FastAPI API. The API chooses PostgreSQL when either database URL source is configured; otherwise it uses a separately supplied local SQLite dataset. The source dataset is not packaged in the API image or repository.

## Railway deployment

Deploy two services from the repository root: the API service uses `Dockerfile.api`, and the UI service uses `Dockerfile.ui`. Set API `PORT=8000` and UI `PORT=8501`; both images bind to the configured port. Configure health check paths `/health` for API and `/_stcore/health` for UI. Generate HTTPS public domains for both services.

Configure the API service with `MASKGUARD_ENV=production`, `MASKGUARD_ENABLE_DEMO_BOOTSTRAP=false`, and explicitly set `MASKGUARD_BANKING_BACKEND=postgresql`. Set exactly one database source: `MASKGUARD_DATABASE_URL` (or `_FILE`) for the private PostgreSQL connection URL, or all five discrete `MASKGUARD_DATABASE_HOST`, `MASKGUARD_DATABASE_PORT`, `MASKGUARD_DATABASE_NAME`, `MASKGUARD_DATABASE_USER`, and `MASKGUARD_DATABASE_PASSWORD` settings for Railway variable references. The component path validates the integer port and safely handles reserved password characters. If the backend is explicitly PostgreSQL and the reference resolves empty, startup fails instead of falling back to SQLite. Use the dedicated read-only application role and separately generated `MASKGUARD_JWT_SECRET` and `MASKGUARD_TOKENIZATION_KEY` values of at least 32 bytes. Attach a persistent volume at `/data`, and set `MASKGUARD_AUTH_DB_PATH=/data/auth.sqlite3` and `MASKGUARD_AUDIT_DB_PATH=/data/audit.sqlite3`. The API entrypoint assigns ownership of this dedicated mount and then drops to UID/GID 10001 to run the service. The existing UI API-origin validation requires HTTPS for non-local hosts, so configure UI `MASKGUARD_API_URL=https://${{API.RAILWAY_PUBLIC_DOMAIN}}` if the API service is named `API`. The API will consequently be public over HTTPS; its existing authentication and authorization checks still apply. Keep keys and database credentials in Railway service variables; never commit them.

Before exposing the UI, run `python -m api.readiness` in an authorized API service shell and confirm the database schema, JWT secret, and persistent storage checks. Provision the first ADMIN interactively after attaching the volume. Never enable demo bootstrap for deployment.

## Test sequence

Run from the project root:

```powershell
python -m pytest -q --basetemp=.pytest-tmp
```

The default suite uses synthetic SQLite fixtures. To run the live PostgreSQL integration check, provide `MASKGUARD_TEST_POSTGRES_URL` through the test runner's protected environment/secret manager. Do not paste a credential-bearing URL into a shell command or commit it. The optional live test expects a dedicated test database and app-style read-only role; it is skipped when the setting is absent.

The live test verifies that the configured connection is `maskguard_app` on `maskguard`, performs masked reads, checks an unauthorized role/table request, verifies transaction read-only mode and local timeouts, and confirms that gateway parsing rejects write-shaped input before any write statement is sent to PostgreSQL. It does not modify organizer rows.

## Deployment gate

Do not deploy publicly until all of the following are true:

- The complete test suite passes in a clean environment with the documented dependencies.
- The PostgreSQL live integration test passes against the dedicated read-only application role.
- All four roles have been tested through the API/UI with the same query and the expected masking/access outcomes.
- The SQLite and PostgreSQL organizer schema inventories match the nine-table policy inventory.
- A before/after integrity check confirms no organizer records were modified.
- Secrets are newly generated and are not present in Git, the ZIP, logs, or screenshots.
- The hosting platform provides persistent storage for the authentication and audit SQLite files, or those stores are moved to managed persistent services.
- API and UI use HTTPS in the deployed environment.

## Known scope limits

This project is a synthetic-data hackathon demonstration, not a production banking gateway. Role permissions are table/column level, not row level. The PostgreSQL adapter is supported; MySQL is not currently wired into the application. PostgreSQL's result-byte limit is enforced while streaming rows in the gateway; database role privileges and server-side statement timeouts are additional safeguards. Do not claim MySQL support or production regulatory compliance.
