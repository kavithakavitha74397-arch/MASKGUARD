# Security design and operating guidance

## Threat model and trust boundaries

MASKGUARD is a synthetic-data demonstration. It treats the browser and SQL text as untrusted, trusts only roles loaded from authenticated user records, and uses the API gateway as the authorization and masking boundary. The PostgreSQL login is a separate database boundary: it must be a non-owner, non-superuser, SELECT-only application role. The UI and application policy do not replace PostgreSQL grants.

The controls are intended to reduce accidental or malicious over-broad reads, SQL injection through query text or parameters, unauthorized table/column access, raw-value leakage, and sensitive data in audit records. They do not provide row-level customer assignment, protect against a compromised API host or database administrator, establish production key management, or certify regulatory compliance.

## Authentication and authorization

- Password verification is handled by the backend user store; the frontend does not choose a user's role.
- API authorization uses the role attached to the authenticated identity. Demo bootstrap is disabled unless explicitly enabled for local development.
- Login and query request limits and request-body limits are applied by the API.
- JWT signing requires a unique `MASKGUARD_JWT_SECRET` of at least 32 bytes. Readiness fails when it is missing or a placeholder.

## Query and data controls

- Queries pass through the SQL gateway and application table/column policy checks. Parsing alone is not treated as authorization.
- SQLite is opened read-only and guarded by query-only mode and an authorizer.
- PostgreSQL transactions are set read-only and use statement and lock timeouts. The application connection must use `maskguard_app`, never the administrative login.
- Masking is applied before results leave the gateway. Unknown/unclassified columns are denied or redacted according to the fail-closed policy.
- Result row/byte limits, an allowed-function set, and generic API error responses reduce abuse and leakage.
- Audit events contain request metadata and outcome information, not raw result values.

## Secret handling

Keep `.env` and `.secrets/` out of source control. Use unique secrets for JWT signing and tokenization. For the database URL, configure exactly one of `MASKGUARD_DATABASE_URL` or `MASKGUARD_DATABASE_URL_FILE`; the file option is intended for a read-only mounted secret. Never include credentials in source files, command arguments, screenshots, or logs.

## PostgreSQL and Docker

The secured deployment target is PostgreSQL 16/database `maskguard`, with the restricted `maskguard_app` login and separate `maskguard_user` administration. Verify the live role attributes, memberships, database ACLs, ownership, and explicit column grants before deployment. Do not infer the grant matrix from application-user policies.

The root Docker Compose stack mounts JWT, tokenization, and database URL secret files, keeps the API private to the Compose network, publishes only loopback Streamlit, and persists authentication/audit state. This does not establish or verify PostgreSQL privileges. Keep host secret files outside source control and use HTTPS before remote exposure.

The checked-in nested Compose file is a legacy dataset fixture with different names and grants. It includes weak password fallbacks and is not the secured deployment. Do not point it at the existing database or persistent volume. The nested original schema drops tables; only use the root safe schema for a fresh isolated database. Initialization scripts are not migrations.

## Known limitations

- Application policies are table/column level, not row level.
- The live PostgreSQL gateway test requires an explicitly configured test URL; it is skipped otherwise.
- A missing tokenization key causes tokenized output to fail closed to redaction, but readiness reports a warning.
- This project is a synthetic-data demonstration, not a production banking service or compliance certification.
