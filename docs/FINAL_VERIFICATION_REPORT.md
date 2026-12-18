# MASKGUARD final verification report

## Summary

Phases 1–9 are complete to the extent locally verifiable. Existing architecture and working flows were retained. Configuration now supports a validated explicit banking backend and safe PostgreSQL component URL construction; the classifier has a labeled synthetic evaluation; the project has content fingerprint evidence; audit events have a serialized SHA-256 hash chain and purpose decision metadata; and the UI surfaces authenticated backend and classification status. No Railway deployment, production variable access/change, or production database access occurred.

## Requirement status

| Requirement | Status | Evidence / limitation |
|---|---|---|
| A — sensitivity classification | `IMPLEMENTED AND VERIFIED` | `CLASSIFICATION_EVALUATION.md`: 10 labeled synthetic columns; 10 TP, 0 FP, 0 FN, 30 TN over 40 binary label-column decisions. Curated fixture only; does not estimate production prevalence. |
| B — SQLite and PostgreSQL banking backends | `PARTIALLY IMPLEMENTED` | SQLite adapter contract covered in local tests. PostgreSQL unit safeguards pass, but live PostgreSQL integration is skipped/blocked because `MASKGUARD_TEST_POSTGRES_URL` is absent. |
| C — raw-data integrity | `IMPLEMENTED AND VERIFIED` | Synthetic SQLite content fingerprints unchanged before/after one authorized masked read and one denied read. One deliberate test mutation changes the digest. Active organizer and remote PostgreSQL records were not fingerprinted. |
| D — role authorization/masking | `PARTIALLY IMPLEMENTED` | API and gateway role checks pass; generated four-role fixture uses the real policy. Exhaustive per-sensitive-column/per-strategy matrix is not generated; no row-level authorization. |
| E — audit and tamper evidence | `PARTIALLY IMPLEMENTED` | Audit metadata carries event ID, UTC timestamp, identity, role, query ID/fingerprint, backend, purpose/policy decision, outcome, masking summary, and chain hashes. Chain tests cover normal, concurrent, altered, deleted, and reordered entries. Requested table/column lists are not persisted. A full database-and-chain rewrite can evade a local chain. |
| F — context-aware access | `IMPLEMENTED AND VERIFIED` | Purpose allowlist is server-side and only narrows role access. Missing purpose retains baseline policy; unsupported purpose is denied. Tested permitted, forbidden, unsupported, missing, and role-overrides-purpose cases. |
| G — Railway URL configuration | `PARTIALLY IMPLEMENTED` | URL and component parsing, empty explicit PostgreSQL configuration, reserved characters, required fields, and port validation tested locally. Actual Railway reference resolution and live connection were inaccessible. |
| H — Streamlit judge interface | `IMPLEMENTED AND VERIFIED` | UI/API tests cover authenticated role, status summary, masking metadata, generic denials, and Admin audit route. Integrity status clearly identifies synthetic evidence rather than active DB fingerprinting. |
| Dataset count traceability | `PARTIALLY IMPLEMENTED` | Read-only local SQLite count verified at 129,260. The seed SQL contains 57 synthetic row tuples. Actual deployed PostgreSQL count is unknown. |

## Tests and checks

- Baseline, before implementation: **239 passed, 1 skipped**.
- Final command: `python -m pytest -q -p no:cacheprovider --basetemp=<fresh-system-temp>` — **264 passed, 1 skipped, 0 failed**, 1 third-party deprecation warning.
- Final focused configuration/readiness command: `python -m pytest tests/test_database_config.py tests/test_readiness.py -q -p no:cacheprovider --basetemp=<fresh-system-temp>` — **19 passed, 0 failed**.
- PostgreSQL adapter-focused command: `python -m pytest tests/test_database_backend.py tests/test_postgresql_backend.py -q -p no:cacheprovider --basetemp=<fresh-system-temp>` — **29 passed, 1 skipped** at Phase 3. The skip is the live server contract test.
- Integrity focused tests: **3 passed**; scanner evaluation tests: **13 passed**; audit/API/gateway focus after chain changes: **99 passed**; context/audit/API focus after context integration: **46 passed**; UI/context/API focus: **63 passed**. The final complete suite includes these checks and is the authoritative total.
- No configured lint or type-check command was found. No separate live-server smoke test was run; API and Streamlit integration paths are covered by automated API-client and AppTest tests.

## Backend results

- **SQLite banking backend:** local tests use synthetic databases and confirm URI read-only mode, query safeguards, gateway authorization/masking, and content fingerprint behavior. Installed SQLite version observed: 3.50.4.
- **PostgreSQL banking backend:** adapter-level safeguards tested with SQLAlchemy 2.1.10 and psycopg 3.3.10. Server version, live schema, real SELECT-only grants, live contract outcomes, and data integrity are **BLOCKED** pending an authorized isolated PostgreSQL test database. Do not interpret the single skipped test as a pass.

## Raw-data integrity scope

`RAW_DATA_INTEGRITY_EVIDENCE.md` records canonical SHA-256 table-content fingerprints for two one-row synthetic in-memory SQLite tables. Both fingerprints matched after a masked authorized query and a denied query. This is a content fingerprint, not a SQLite file hash and not proof of immutability outside that test window.

## Roles and masking

Canonical internal roles are `ADMIN`, `ANALYST`, `SUPPORT_AGENT`, and `AUDITOR`. `ROLE_DEMONSTRATION.md` is generated by executing the same query for each role against one synthetic record. SUPPORT_AGENT is denied a forbidden identifier; ADMIN receives only the configured approved full customer fields; ANALYST values are tokenized; AUDITOR applies contact-specific masking. Restricted tables such as `support_tickets` remain denied to SUPPORT_AGENT. See the matrix and limits in `REQUIREMENT_TRACEABILITY.md`.

## Audit results

Successful and denied requests are stored in a separate SQLite audit database. Hash-linked writes are serialized with `BEGIN IMMEDIATE`; tests verify the chain after normal and concurrent inserts and detect edited payloads, deletion, and reordering. Existing audit tables receive additive migration and chain backfill. The feature is described as tamper-evident within the tested local chain scope; it is not immutable or tamper-proof. Detailed requested table/column lists are not yet persisted.

## Railway configuration diagnosis and safe next steps

Local code path: `api/main.py` reads configuration during FastAPI lifespan; `api/database_config.py` validates the source and builds the URL; `security/database/postgresql.py` normalizes/parses it and creates the psycopg engine. SQLAlchemy `URL.create` handles reserved characters for discrete settings. The explicit `MASKGUARD_BANKING_BACKEND=postgresql` selection makes an empty/unresolved reference fail fast rather than choosing SQLite. Local tests verify safe error messages and that secrets do not appear in errors.

The actual Railway variable values and whether Railway references resolve at runtime were not available for inspection. Safe manual configuration, to be performed by the project operator in Railway's variable manager, is:

1. Set `MASKGUARD_BANKING_BACKEND=postgresql` on the API service.
2. Configure exactly one source: either `MASKGUARD_DATABASE_URL` (or `MASKGUARD_DATABASE_URL_FILE`) or all five `MASKGUARD_DATABASE_HOST`, `MASKGUARD_DATABASE_PORT`, `MASKGUARD_DATABASE_NAME`, `MASKGUARD_DATABASE_USER`, and `MASKGUARD_DATABASE_PASSWORD` references. Ensure none resolve empty; port must be an integer from 1 through 65535.
3. Use the dedicated restricted SELECT-only database role. Keep secrets in Railway's protected variable/secret manager.
4. Run the documented readiness check in an authorized one-off runtime only after reviewing the configured schema. No deployment or variable change was performed here.

## Remaining blockers and human action

- Provide an authorized isolated PostgreSQL test database and protected `MASKGUARD_TEST_POSTGRES_URL` to complete live backend contract and version verification.
- A project operator must verify Railway reference names/values in the private Railway UI and apply the explicit backend/source configuration; then run readiness. The actual root cause in that remote environment cannot be established from local evidence alone.
- Docker Compose validation was blocked when Compose attempted to read `MASKGUARD/.env` and access was denied. Direct API and UI image builds were blocked because Docker could not read `C:\Users\J Ravi\.docker\buildx\instances`; Docker also reported its user config access denied. No image was built.
- The live deployed PostgreSQL seed row count is unknown; 57 refers only to tuples in the checked-in synthetic seed SQL.
- For full acceptance, add audit table/column/request metadata and generate exhaustive role-by-column-by-mask verification evidence; consider row-level authorization before real data use.

No production database, production credentials, or deployment service was changed.
