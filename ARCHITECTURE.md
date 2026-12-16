# MASKGUARD architecture

MASKGUARD is a local demonstration of authenticated, role-aware SQL access to a synthetic BFSI dataset.

```text
Browser → Streamlit client → FastAPI
                             ├─ authentication and JWT authorization
                             ├─ SQL query gateway → SQLite or PostgreSQL
                             ├─ masking engine
                             └─ metadata-only audit store
```

## Request path

1. The UI sends authentication and query requests to FastAPI; it does not open the organizer database directly.
2. FastAPI authenticates users through the separate authentication SQLite store and derives the role from the authenticated account.
3. The query gateway parses and validates a query against the application role/table/column policies before execution.
4. The selected backend runs under read-only controls. Results are bounded, then passed through masking before the API returns them.
5. After masking and successful connection cleanup, the audit store records request metadata and outcomes, not result rows or raw banking values. FastAPI returns only the gateway's protected response.

## Data backends

SQLite uses a read-only URI, query-only mode, an authorizer, and execution/result bounds. PostgreSQL uses the `postgresql+psycopg` adapter, transaction-level read-only mode, local timeouts, and bounded result streaming. Authentication and audit databases are separate from the organizer database.

The PostgreSQL target is database `maskguard`, app login `maskguard_app`, and separate administrative login `maskguard_user`. The app role is intended to have restricted SELECT privileges; the exact grant matrix must match the reviewed deployment configuration. The nested Saffron Compose fixture does not reproduce this target.

Docker runs FastAPI and Streamlit as separate non-root services on a private network. The UI is exposed on loopback only, secret files are mounted read-only by Compose, and a named volume holds the separate authentication and audit SQLite stores. PostgreSQL initialization and privilege grants remain an explicit database administration step.

## Security boundary and limits

Authorization and masking are enforced by the API/gateway, not the UI. Unknown schema classifications fail closed. PostgreSQL grants provide a second boundary beneath the gateway. The demo does not implement row-level authorization, MySQL is not an application backend, and the project is not certified for real banking data or production regulatory use.
