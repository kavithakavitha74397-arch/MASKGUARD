# Raw data integrity evidence

- Timestamp (UTC): 2026-12-17T05:20:22.830123+00:00
- Backend: SQLite 3 (synthetic in-memory database)
- Tables: `customers`, `accounts` (one fictional row each)
- Algorithm: SHA-256 over length-prefixed canonical JSON rows; columns sorted by name and rows by primary key.
- Snapshot scope: table contents. This is not a SQLite database-file hash.
- Workflow between snapshots: allowed SUPPORT contact SELECT with masking; denied SUPPORT financial-column SELECT (COLUMN_ACCESS_DENIED).
- Authorized query returned rows: 1

| Snapshot | Fingerprint |
|---|---|
| Before | `c42768eeadcc920bab90aff79203dfb049407887d57a14b4b0d7dab2d646cc92` |
| After | `c42768eeadcc920bab90aff79203dfb049407887d57a14b4b0d7dab2d646cc92` |

**Result: UNCHANGED.** This demonstrates only that the tested query workflow did not change the fingerprinted synthetic table contents during this run. It does not establish absolute immutability or cover another database or time window.
