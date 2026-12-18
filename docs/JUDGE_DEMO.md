# Judge demonstration (3–4 minutes)

This walkthrough uses verified local features. Use the isolated synthetic SQLite demo database and demo accounts provisioned for the environment. Do not use live banking records. The UI never supplies the role; the API authenticates it.

## 0:00–0:35 — Sign in and establish role

Open the Streamlit UI and sign in as `demo_support`. Point it at the local API origin. Show the authenticated role in the workspace header and the dashboard’s active banking backend. Note that the status page reflects the connected API, while verification labels describe recorded tests.

## 0:35–1:15 — See the classification and role view

Show the classification summary and Database Overview. Explain that PII, financial, organizational, and unknown fields have deterministic rule reasons in Scanner Results (ADMIN-only). Unknown columns remain restricted. Avoid reading sample values aloud; scanner output reports labels and rules, not values.

## 1:15–2:20 — Query and masking

As SUPPORT_AGENT choose `customer_support` and run:

```sql
SELECT emailid, mob_no FROM customers LIMIT 3
```

Show the masked output and masking actions returned by the backend. Then run a query selecting `customer_id` or `transactions`; the API rejects the forbidden field/table and the UI displays a generic denial. The purpose can narrow baseline role access and cannot grant extra permissions.

## 2:20–3:00 — Compare roles

Sign in with `demo_analyst` and run the same contacts query; show keyed tokens or the role-specific treatment. Optionally repeat as `demo_auditor` to show partial contact masking. Use `docs/ROLE_DEMONSTRATION.md` as the generated synthetic one-record comparison. It was generated through the real gateway, not hard-coded.

## 3:00–3:40 — Audit and data integrity evidence

As ADMIN open Audit Log and show allowed/denied outcomes, policy purpose/rule, event ID, and chain hash. Explain that the local audit chain is tamper-evident under its tested insert/tamper/delete/reorder scenarios, not immune to full database rewriting. Point to `docs/RAW_DATA_INTEGRITY_EVIDENCE.md`: it fingerprints two synthetic in-memory tables before and after authorized and denied operations. It does not fingerprint the active banking database.

## Scope statement

The local organizer SQLite file has **129,260** rows across nine tables, verified by read-only counts. The root PostgreSQL seed SQL contains **57** synthetic row tuples; this is a seed fixture count, not a verified count of any deployed Railway database. The live PostgreSQL contract remains blocked until an authorized isolated test database is supplied. No deployment is performed by this walkthrough.
