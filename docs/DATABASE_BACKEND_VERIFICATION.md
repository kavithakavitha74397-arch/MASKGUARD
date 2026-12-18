# Database backend verification

## Shared workflow

The API selects a backend from `MASKGUARD_BANKING_BACKEND` (`sqlite` or `postgresql`) when explicitly set. Otherwise it infers PostgreSQL from a configured URL/component set and defaults to SQLite. Explicit PostgreSQL selection with an empty configuration fails closed. Both engines use `SQLQueryGateway`, the same SQLGlot policy checks, access policy, scanner tags, masking engine, and audit store.

## Results from this checkout

| Backend | Version | Test command | Result | Scope and limitation |
|---|---|---|---|---|
| SQLite banking data | SQLite 3.50.4 | `python -m pytest -q -p no:cacheprovider --basetemp=<fresh-system-temp>` | Final suite: **264 passed, 1 skipped**; SQLite tests passed | Synthetic file and in-memory fixtures exercise schema discovery, query-only and URI `mode=ro`, policy/masking, denial, audit, malformed/write SQL rejection, integrity snapshots and related guard behavior. |
| PostgreSQL banking data | SQLAlchemy 2.1.10, psycopg 3.3.10; server version unavailable | Same full-suite command | Adapter unit checks passed; live contract **BLOCKED** | `MASKGUARD_TEST_POSTGRES_URL` is not configured. The existing live test is skipped and no PostgreSQL server/database was contacted. |

The suite includes PostgreSQL adapter checks for transaction read-only mode, parameterized transaction-local statement and lock timeouts, and timeout SQLSTATE recognition. The gated live test additionally checks a restricted non-superuser identity, schema-backed masked reads, table denial, write rejection, and read-only mode. It cannot establish results until run against an authorized isolated database.

## Shared contract coverage

- Schema inspection is shared through SQLAlchemy inspection in `SQLQueryGateway`.
- Read-only query path, SELECT-only validation, dialect selection, role/table/column checks, masking and metadata-only audit are shared.
- SQLite contract tests confirm URI `mode=ro` still prevents writes even if `PRAGMA query_only` is disabled on the connection.
- Existing tests cover malformed/multiple statement rejection, write rejection before execution, masking, denial, and audit events on SQLite. PostgreSQL live equivalents are gated.

No raw connection strings or credential values are included here. Use a protected test-runner variable named `MASKGUARD_TEST_POSTGRES_URL` for an isolated database and the reviewed restricted application role; never use production credentials for this test.
