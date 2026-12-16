# MASKGUARD Phase 3: Dynamic Data Masking Engine

## Scope

The masking engine operates on Python dictionaries supplied by a caller. It does not connect to SQLite, execute SQL, write to the database, or provide an API or dashboard. The caller supplies the table name, role, and classifications produced by the scanner. The engine returns new result dictionaries and leaves the input mappings unchanged.

## Supported masking methods

Functions are in `security/masking.py`:

| Function | Behavior |
|---|---|
| `full_redaction(value)` | Returns `[REDACTED]` for a present value. Preserves `None` and `""`. |
| `partial_mask(value, visible=4)` | Masks all but at most the final four characters by default. Non-string input is redacted. |
| `mask_email(value)` | Validates a basic email shape, keeps the first local-part character and domain, masks the rest. Malformed values are redacted. |
| `mask_indian_mobile(value)` | Accepts a 10-digit Indian mobile, optionally prefixed by country code 91, and retains only the final four digits. Invalid formats are redacted. |
| `mask_pan(value)` | Validates the PAN shape, masks all but the final character. |
| `mask_aadhaar(value)` | Requires 12 digits, allows spaces/hyphens, and retains only the final four digits. |
| `mask_card_number(value)` | Requires 13–19 digits and a valid Luhn check, then retains only the final four digits. |
| `tokenize_value(value, secret, context=...)` | Produces a deterministic, context-scoped HMAC-SHA256 token. Missing or invalid secrets cause redaction. |

The special masks preserve `None` and empty strings. Unexpected types and malformed PII values are redacted safely. Tokenization requires a key of at least 32 UTF-8 bytes. `mask_row()` accepts tag mappings or scanner `ColumnFinding` objects; `mask_rows()` applies the same behavior to a list of rows.

## Role policies

All roles use explicit classification defaults in `security/masking_policies.py`. These defaults are deny-by-default. ADMIN's four approved customer fields are a narrow exception; ADMIN and AUDITOR do not automatically receive other raw PII or financial values.

| Role | `PII_HIGH` | `FINANCIAL_CONFIDENTIAL` | `ORGANIZATIONAL_CONFIDENTIAL` | `UNKNOWN_RESTRICTED` |
|---|---|---|---|---|
| `ADMIN` | Tokenize by default | Redact | Redact | Redact |
| `SUPPORT_AGENT` | Redact by default | Redact | Redact | Redact |
| `ANALYST` | Tokenize by default | Redact | Redact | Redact |
| `AUDITOR` | Tokenize by default | Redact | Redact | Redact |

No classification default grants full values. A hard guard prevents `FULL` on `PII_HIGH` except for ADMIN's exact four-field allowlist: `customers.customer_id`, `customers.cust_nm`, `customers.mob_no`, and `customers.emailid`. No other role or PII field receives a raw value. Card number, PAN, Aadhaar, email, and mobile treatments remain specialized or masked; financial data remains redacted.

Exact table/field rules select these additional, purpose-specific treatments:

| Role | Explicit fields and treatment |
|---|---|
| `ADMIN` | Four approved customer fields are FULL; customer alternate mobile, card number, PAN, and Aadhaar fields use purpose-specific masks; other PII is tokenized. Branch directory fields are redacted. Branch code is tokenized and branch contacts are masked. Financial values are redacted. |
| `SUPPORT_AGENT` | Customer email/mobile, account number, and card number use purpose-specific masks; other PII and all financial values are redacted. Branch directory fields are redacted; branch contacts are masked. |
| `ANALYST` | PII is tokenized; financial values are redacted. Branch directory fields are redacted. Branch code is tokenized and branch contacts are masked. |
| `AUDITOR` | Customer email/mobile, card number, PAN, and Aadhaar fields use purpose-specific masks; other PII is tokenized. Financial values and branch directory fields are redacted; branch code is tokenized and branch contacts are masked. |

Classification policy is used when there is no exact field rule. For fields with multiple known tags, the most restrictive role action is selected. An exact field rule is used only after all tags are confirmed known; `UNKNOWN_RESTRICTED` always forces redaction. The only `FULL` PII exception is ADMIN's approved four-field customer allowlist.

### Organizational field boundaries

The engine distinguishes a small set of branch directory fields from internal organizational data:

| Fields | Role treatment | Reason |
|---|---|---|
| `branches.branch_nm`, `branches.addr`, `branches.city`, `branches.state`, `branches.pincode`, `branches.ifsc` | REDACT for all four roles | Public status has not been confirmed. They remain queryable only where the role's column policy permits, and are not allowed in sensitive filter/order/group clauses. |
| `branches.branch_code` | Tokenized for `ADMIN`, `ANALYST`, and `AUDITOR`; redacted for `SUPPORT_AGENT` | Internal identifier may support stable joins but is not exposed raw. Without a valid token key, it is redacted. |
| `branches.branch_phone`, `branches.branch_email` | Phone/email masks for all roles | Contact details remain partially hidden; malformed contacts are redacted. |
| Any other `ORGANIZATIONAL_CONFIDENTIAL` field | Redacted for all roles | No rule treats unknown organizational information as public. |

Do not change these fields to FULL until their public status is explicitly confirmed and reviewed.

### Financial field boundaries

`FINANCIAL_CONFIDENTIAL` defaults to redaction for every role. Explicit field rules also lock the following values to redaction, including for `ADMIN` and `AUDITOR`: `accounts.curr_bal`, `accounts.od_limit_inr`, `cards.credit_limit`, `cards.outstanding_amt`, `transactions.amount_inr`, `transactions.bal_after`, `loan_applications.amt_requested_inr`, `loan_applications.declared_income_inr`, and `loan_applications.sanctioned_amt_inr`. No business-purpose exception currently permits a role to see these values, even partially. Other financial fields also remain redacted unless a future reviewed field rule documents a specific purpose.

## Default-deny behavior

- Unknown roles cause every present result value to be redacted.
- Missing field classifications, unrecognized classification tags, and `UNKNOWN_RESTRICTED` cause redaction.
- If tokenization is required but the key is absent or shorter than 32 UTF-8 bytes, the value is redacted.
- Unsupported masking actions and malformed specialized values fail closed to `[REDACTED]`.
- `None` and empty strings are preserved because they contain no value to expose.
- The engine does not mutate the input row or list of rows.

## Tokenization key

Tokenization uses Python's `hmac` module with SHA-256. The message includes a version prefix and the lowercased `table.column` context, so the same input in the same field is stable while tokens in different fields are separated. It is not ordinary unsalted SHA-256.

Supply a key at runtime through `MASKGUARD_TOKENIZATION_KEY`, then pass `tokenization_secret_from_environment()` to `mask_row()` or `mask_rows()`. The following PowerShell commands prompt without echoing the key and set it only for the current terminal session:

```powershell
$secureKey = Read-Host "Enter tokenization key (at least 32 UTF-8 bytes)" -AsSecureString
$keyPointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secureKey)
try {
    $env:MASKGUARD_TOKENIZATION_KEY = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($keyPointer)
} finally {
    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($keyPointer)
    Remove-Variable secureKey, keyPointer
}
```

Example call shape (using caller-provided row/classifications):

```python
from security.masking import mask_row, tokenization_secret_from_environment

safe_row = mask_row(
    row,
    table_name="customers",
    role="ANALYST",
    classifications={"customer_id": "PII_HIGH"},
    tokenization_secret=tokenization_secret_from_environment(),
)
```

Do not put the key in Python source, documentation, `.env.example`, audit logs, or printed output. The current engine has no logging. Environment-variable lifecycle and secret-manager integration remain the caller's responsibility.

## Verification

Synthetic tests cover each masking method, malformed values, null/empty handling, Aadhaar/card/PAN formats, Indian mobile numbers, HMAC determinism and context separation, all four roles and classifications, Admin/Auditor financial redaction, redacted branch directory fields, Admin's narrow raw-value allowlist, unknown roles/tags, missing classifications, missing tokenization key, scanner `ColumnFinding` input, batch masking, and input immutability.

Test command:

```powershell
pytest -q
```

The current combined suite is documented in `docs/query_gateway.md`; masking-specific tests run with `python -m pytest -q tests/test_masking.py`.

## Limitations and pending decisions

- The current policies are a conservative hackathon baseline and need security-owner review before use with real banking data.
- `PII_HIGH` default tokenization does not support human recognition; support access is limited to listed field-specific masks.
- `PARTIAL` remains available for approved identifier workflows such as support account lookup; current financial values are redacted rather than partially displayed.
- The scanner can classify a field incorrectly or miss sensitive material; the masking engine trusts supplied classifications and does not rescan result values.
- Branch directory fields are redacted pending public-status confirmation. Internal branch codes are tokenized or redacted; branch contacts are masked; other organizational fields remain redacted.
- Token stability allows linkage within a field and key. Key rotation changes tokens; no key-rotation or token-vault workflow is implemented.
- SQL access authorization is enforced by `security/access_policies.py` and `security/query_gateway.py`; the Streamlit frontend calls the authenticated API and does not apply masking itself.
