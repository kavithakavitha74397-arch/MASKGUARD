# MASKGUARD SQL Query Gateway and Role Authorization

## Architecture

`security/query_gateway.py` exposes `SQLQueryGateway.execute()` and `.query()`. The gateway:

1. Normalizes and validates the selected role.
2. Parses exactly one statement with SQLGlot's configured backend dialect (`sqlite` or `postgres`) and allows only a supported `SELECT` shape.
3. Resolves known table and column metadata, including table aliases and joins, and enforces the reviewed role-specific table/column matrix before execution.
4. Executes the statement through SQLAlchemy with named bind parameters, while SQLite `query_only` and an SQLite authorizer or PostgreSQL SELECT-only credentials and transaction read-only mode independently deny writes.
5. Buffers no more than `max_rows` rows within the configured byte ceiling, maps each output position to its source column, applies Phase 3 `mask_row()` field policies, then returns only the masked dictionaries.
6. Returns the masked rows with per-output masking action labels, and stores a structured audit event containing a query ID, safe query fingerprint, outcome, returned row count, and masking action counts.

By default, the gateway uses the verified organizer file:

`B1_Smart_Data_Masking_PII/B1_Smart_Data_Masking_PII/sql/sqlite/saffron_bank.db`

SQLite opens the file via the scanner's SQLAlchemy URI `mode=ro` helper and enables `PRAGMA query_only = ON` on every gateway connection. PostgreSQL uses the `postgresql+psycopg` SQLAlchemy dialect, the dedicated SELECT-only `maskguard_app` login, `SET TRANSACTION READ ONLY`, transaction-local `statement_timeout` and `lock_timeout`, and the same SQLGlot authorization/masking path. PostgreSQL function calls are allowlisted; unknown functions are rejected. PostgreSQL connection URLs are never retained in reportable gateway metadata. Tests use synthetic SQLite fixtures; the optional live PostgreSQL integration test requires `MASKGUARD_TEST_POSTGRES_URL`, verifies the `maskguard_app` identity, and uses gateway-level rejection for write-shaped SQL so no write statement is sent to PostgreSQL.

## Query restrictions and supported features

- Exactly one SQLGlot-parsed `SELECT` statement is required. Empty queries, parse failures, multiple statements, DML, DDL, pragmas, `ATTACH`, `DETACH`, and unsupported structures are rejected.
- SQLGlot validation is backed by an SQLite authorizer whitelist (`SELECT`, `READ`, and selected safe functions). The authorizer denies writes and denies functions outside its small allowlist. `query_only` and URI read-only mode provide separate protections.
- Sources must be ordinary tables known to the inspected active-backend schema. Schema-qualified, unknown, table-valued, derived, and subquery sources are not supported. CTEs, nested SELECTs, unions, and duplicate result-column labels are rejected.
- Explicit projections and aliases are checked against role grants. `SELECT *` is expanded and rejected if any source column is not authorized. Joins are permitted only for the reviewed foreign-key pairs and only when both endpoints and tables are role-authorized. Unverified joins, comma joins, `USING`, and cross joins are rejected.
- Sensitive columns are denied in `WHERE`, `JOIN`, `ORDER BY`, and `GROUP BY` by default. Only exact equality with a named bind parameter is allowed for the policy-listed lookup columns. Raw literals, `LIKE`, ranges, column comparisons, and function-wrapped lookup columns are rejected. There are no ORDER/GROUP exceptions.
- Computed expressions are permitted only when every source column is projection-authorized, and their outputs are redacted. Aggregate expressions retain the existing redacted-output behavior; they do not grant usable analytics results. A user-supplied alias does not change classification or clause permission.
- A column must exist in the reviewed static classification catalog and its runtime scanner tags must match that approved classification. Missing, unknown, or mismatched classifications are denied before query execution.
- Default execution limits are a two-second SQLite progress-handler timeout or PostgreSQL `statement_timeout`, a 500-row response ceiling, a 2 MB result-payload ceiling, and a 100,000-character SQL limit. SQLite's per-string/blob length limit is reduced during execution and restored afterward. PostgreSQL results are streamed with a bounded fetch buffer so the gateway can stop at its row/byte ceiling. The entire request is rejected when either result ceiling is exceeded; no partial or raw result is returned.

## Role-based masking and classification mapping

Each projection is associated by position with its source table and source column. A direct alias still uses the source column's tags and field policy. The gateway passes that original table/column and its scanner tags into the masking engine, then places the masked value under the SQL output label. Access permission never grants an unmasked value. ADMIN raw values remain limited to the approved four customer fields. Branch IFSC, name, address, city, state, and pincode are REDACT for all roles pending confirmation of public status; branch phone/email retain purpose-specific masks.

Computed expressions, aggregates, star/result metadata mismatches, and any other unresolvable projection are passed to the masking engine as `UNKNOWN_RESTRICTED`. Financial values remain redacted; card, PAN, Aadhaar, email, and mobile fields keep their special masks. The only raw PII exception is ADMIN's exact four-field customer allowlist.

The role names accepted by the gateway are `ADMIN`, `SUPPORT_AGENT`, `ANALYST`, and `AUDITOR`. Other values are rejected and recorded as role `UNKNOWN`. The API supplies the role from the verified JWT identity; clients cannot override it.

## Audit design

Each execution creates a persistent `AuditEvent` with:

- UTC timestamp, normalized role, UUID query ID, and outcome.
- SHA-256 query fingerprint. For parseable SQL, literal values are replaced before fingerprinting; for invalid SQL, the fingerprint is derived from the input length. Query text and parameter values are not stored.
- Number of masked rows returned on success (zero for rejected requests).
- Counts by action such as `EMAIL`, `TOKENIZE`, `REDACT`, or `FULL`, without values or source row data.
- A fixed denied-reason code on rejection, such as `UNKNOWN_ROLE`, `NOT_A_SELECT`, `ROW_LIMIT_EXCEEDED`, or `QUERY_TIMEOUT`.

`GatewayError` includes only a safe code and its event. It does not include SQL, parameter values, cursor rows, secrets, or underlying database exception text. The separate SQLite audit database persists events across restarts.

## Verification

The security tests use synthetic SQLite tables, in-memory engines, and temporary audit databases. They cover the role/table matrix, projection and clause denials, wildcard and alias/expression bypass attempts, bound lookup rules, verified joins, branch redaction, role masking, safe denial audits, authentication, persistence, and read-only behavior.

Run the complete project suite from the project root:

```powershell
python -m pytest -q --basetemp=.pytest-tmp
```

Phase 7 verification: **136 passed**, with one third-party AnyIO pytest compatibility warning.

## Known limitations

- Scanner classification is based on schema rules and a bounded sample (up to 20 rows per table in the current scan). The gateway does not claim full-database content detection. Missing source tags fail closed to `UNKNOWN_RESTRICTED`.
- A masked result does not eliminate inference through repeated permitted lookups or returned row counts. Role grants are table/column level, not row-level: every row in permitted tables remains in scope. The demo uses synthetic organizer data. Assigned-customer, assigned-case, and branch-level server-side row authorization is required before use with real banking data. No arbitrary aggregate analytics or row-level filters are authorized.
- The API derives roles from verified JWT identities. Direct library callers must still pass a trusted role value.
- SQLGlot and SQLite do not prove every possible semantic property. The gateway deliberately rejects unsupported forms, but its parser/SQLite version compatibility should be maintained and reviewed.
- Persistent audit storage is implemented separately from the organizer and authentication databases; the deployment still needs protected filesystem permissions, backups, and a retention policy.
- Timeouts are enforced through SQLite's virtual-machine progress callback; a single long-running native operation may not be interrupted until SQLite returns to its VM instruction loop.
- No dashboard or database write path is implemented.
