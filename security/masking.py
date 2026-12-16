"""Role-aware masking for database query-result dictionaries.

This module does not connect to a database. Callers provide row data and
scanner classifications; the returned dictionaries are new objects.
"""

from __future__ import annotations

import hashlib
import hmac
import re
from collections.abc import Iterable, Mapping
from typing import Any

from security import masking_policies as policies

REDACTED = "[REDACTED]"
MIN_TOKEN_SECRET_BYTES = 32

_EMAIL_RE = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?\.[A-Za-z]{2,}$")
_PAN_RE = re.compile(r"^[A-Z]{5}[0-9]{4}[A-Z]$", re.IGNORECASE)
_AADHAAR_RE = re.compile(r"^[0-9][0-9 -]{10,14}[0-9]$")
_INDIAN_MOBILE_ALLOWED_RE = re.compile(r"^[+0-9 ()-]+$")
_CARD_ALLOWED_RE = re.compile(r"^[0-9 -]+$")


def _is_empty(value: Any) -> bool:
    return value is None or (isinstance(value, str) and value == "")


def full_redaction(value: Any) -> Any:
    """Replace present values with a fixed redaction marker.

    `None` and the empty string contain no value, so they are preserved.
    """
    if _is_empty(value):
        return value
    return REDACTED


def partial_mask(value: Any, *, visible: int = 4) -> Any:
    """Mask a string while retaining at most its last `visible` characters."""
    if _is_empty(value):
        return value
    if not isinstance(value, str) or visible < 0:
        return REDACTED
    if visible == 0:
        return "*" * len(value)
    hidden_count = max(0, len(value) - visible)
    if hidden_count == 0:
        return "*" * len(value)
    return "*" * hidden_count + value[hidden_count:]


def _mask_digits_preserving_layout(value: str, *, visible_digits: int) -> str:
    digits_to_hide = max(0, sum(char.isdigit() for char in value) - visible_digits)
    output: list[str] = []
    for char in value:
        if char.isdigit() and digits_to_hide:
            output.append("*")
            digits_to_hide -= 1
        else:
            output.append(char)
    return "".join(output)


def mask_email(value: Any) -> Any:
    """Keep the domain and first local-part character for a valid email."""
    if _is_empty(value):
        return value
    if not isinstance(value, str) or not _EMAIL_RE.fullmatch(value):
        return REDACTED
    local, domain = value.rsplit("@", 1)
    return f"{local[0]}{'*' * max(1, len(local) - 1)}@{domain}"


def mask_indian_mobile(value: Any) -> Any:
    """Mask an Indian mobile number, retaining only its final four digits."""
    if _is_empty(value):
        return value
    if not isinstance(value, str) or not _INDIAN_MOBILE_ALLOWED_RE.fullmatch(value):
        return REDACTED
    digits = "".join(char for char in value if char.isdigit())
    national = digits[2:] if len(digits) == 12 and digits.startswith("91") else digits
    if len(national) != 10 or national[0] not in "6789":
        return REDACTED
    return _mask_digits_preserving_layout(value, visible_digits=4)


def mask_pan(value: Any) -> Any:
    """Mask a PAN-format identifier, retaining only its final character."""
    if _is_empty(value):
        return value
    if not isinstance(value, str) or not _PAN_RE.fullmatch(value.strip()):
        return REDACTED
    return "*" * 9 + value.strip()[-1].upper()


def mask_aadhaar(value: Any) -> Any:
    """Mask a 12-digit Aadhaar candidate, retaining its final four digits."""
    if _is_empty(value):
        return value
    if not isinstance(value, str) or not _AADHAAR_RE.fullmatch(value.strip()):
        return REDACTED
    digits = "".join(char for char in value if char.isdigit())
    if len(digits) != 12:
        return REDACTED
    return _mask_digits_preserving_layout(value, visible_digits=4)


def _passes_luhn(digits: str) -> bool:
    if not 13 <= len(digits) <= 19 or len(set(digits)) == 1:
        return False
    total = 0
    parity = len(digits) % 2
    for index, char in enumerate(digits):
        number = int(char)
        if index % 2 == parity:
            number *= 2
            if number > 9:
                number -= 9
        total += number
    return total % 10 == 0


def mask_card_number(value: Any) -> Any:
    """Mask a Luhn-valid 13–19 digit card number, retaining its final four."""
    if _is_empty(value):
        return value
    if not isinstance(value, str) or not _CARD_ALLOWED_RE.fullmatch(value.strip()):
        return REDACTED
    digits = "".join(char for char in value if char.isdigit())
    if not _passes_luhn(digits):
        return REDACTED
    return _mask_digits_preserving_layout(value, visible_digits=4)


def _secret_bytes(secret: str | bytes | None) -> bytes | None:
    if isinstance(secret, bytes):
        encoded = secret
    elif isinstance(secret, str):
        encoded = secret.encode("utf-8")
    else:
        return None
    return encoded if len(encoded) >= MIN_TOKEN_SECRET_BYTES else None


def tokenization_secret_from_environment() -> str | None:
    """Read the optional runtime key without printing or persisting it."""
    from api.database_config import secret_from_environment

    try:
        secret = secret_from_environment("MASKGUARD_TOKENIZATION_KEY", "MASKGUARD_TOKENIZATION_KEY_FILE")
    except ValueError:
        return None
    if secret and any(marker in secret.strip().lower() for marker in ("replace-with", "placeholder", "your-token")):
        return None
    return secret


def tokenize_value(value: Any, secret: str | bytes | None, *, context: str = "") -> Any:
    """Create a deterministic, context-scoped HMAC-SHA256 token.

    Secrets shorter than 32 bytes and unsupported input objects fail closed.
    `None` and empty strings are preserved.
    """
    if _is_empty(value):
        return value
    key = _secret_bytes(secret)
    if key is None:
        return REDACTED
    try:
        message = f"MASKGUARD:v1:{context}:{value}".encode("utf-8")
        digest = hmac.new(key, message, hashlib.sha256).hexdigest()
    except Exception:
        return REDACTED
    return f"tok_{digest}"


def _normalize_role(role: Any) -> str | None:
    if not isinstance(role, str):
        return None
    normalized = re.sub(r"[\s-]+", "_", role.strip()).upper()
    return normalized if normalized in policies.ROLES else None


def _extract_tags(classification: Any) -> tuple[str, ...]:
    if classification is None:
        return ()
    if hasattr(classification, "tags"):
        classification = classification.tags
    elif isinstance(classification, Mapping) and "tags" in classification:
        classification = classification["tags"]
    if isinstance(classification, str):
        return (classification.upper(),)
    if isinstance(classification, Iterable):
        return tuple(str(tag).upper() for tag in classification if isinstance(tag, str))
    return ()


def _field_classification(
    classifications: Mapping[str, Any] | Iterable[Any], table: str, field: str
) -> Any:
    table_field = f"{table}.{field}".casefold()
    field_key = field.casefold()
    if isinstance(classifications, Mapping):
        for key, value in classifications.items():
            if isinstance(key, str) and key.casefold() == table_field:
                return value
        for key, value in classifications.items():
            if isinstance(key, str) and key.casefold() == field_key:
                return value
            if isinstance(key, str) and key.casefold() == table.casefold() and isinstance(value, Mapping):
                for nested_key, nested_value in value.items():
                    if isinstance(nested_key, str) and nested_key.casefold() == field_key:
                        return nested_value
        return None

    for finding in classifications:
        if (
            getattr(finding, "table", "").casefold() == table.casefold()
            and getattr(finding, "column", "").casefold() == field_key
        ):
            return finding
    return None


def _field_override(role: str, table: str, field: str) -> str | None:
    policies_for_role = policies.FIELD_POLICIES.get(role, {})
    wanted = f"{table}.{field}".casefold()
    for key, action in policies_for_role.items():
        if key.casefold() == wanted:
            return action
    return None


def _apply_action(value: Any, action: str, *, secret: str | bytes | None, context: str) -> Any:
    if action == policies.FULL:
        return value
    if action == policies.PARTIAL:
        return partial_mask(value)
    if action == policies.REDACT:
        return full_redaction(value)
    if action == policies.TOKENIZE:
        return tokenize_value(value, secret, context=context)
    if action == policies.EMAIL:
        return mask_email(value)
    if action == policies.INDIAN_MOBILE:
        return mask_indian_mobile(value)
    if action == policies.PAN:
        return mask_pan(value)
    if action == policies.AADHAAR:
        return mask_aadhaar(value)
    if action == policies.CARD:
        return mask_card_number(value)
    return full_redaction(value)


def resolve_masking_action(table: str, field: str, role: str, classification: Any) -> str:
    """Resolve the effective safe action for one field.

    This function is also used by the gateway to report action counts without
    inspecting or logging result values.
    """
    normalized_role = _normalize_role(role)
    tags = _extract_tags(classification)
    if normalized_role is None or not tags:
        return policies.REDACT
    if any(tag not in policies.CLASSIFICATIONS for tag in tags) or "UNKNOWN_RESTRICTED" in tags:
        return policies.REDACT

    action = _field_override(normalized_role, table, field)
    if action is None:
        actions = [policies.CLASSIFICATION_POLICIES[normalized_role].get(tag, policies.REDACT) for tag in tags]
        order = {
            policies.FULL: 0,
            policies.PARTIAL: 1,
            policies.EMAIL: 1,
            policies.INDIAN_MOBILE: 1,
            policies.PAN: 1,
            policies.AADHAAR: 1,
            policies.CARD: 1,
            policies.TOKENIZE: 2,
            policies.REDACT: 3,
        }
        action = max(actions, key=lambda candidate: order.get(candidate, 3), default=policies.REDACT)

    # Raw PII is permitted only for explicitly approved ADMIN customer fields.
    # Unknown classifications returned above and mixed financial tags remain
    # fail closed regardless of this narrow allowlist.
    approved_admin_pii = (
        normalized_role == "ADMIN"
        and f"{table}.{field}".casefold() in policies.ADMIN_FULL_PII_FIELDS
        and set(tags) == {"PII_HIGH"}
    )
    if "PII_HIGH" in tags and action == policies.FULL and not approved_admin_pii:
        return policies.REDACT
    return action


def mask_row(
    row: Mapping[str, Any],
    table_name: str,
    role: str,
    classifications: Mapping[str, Any] | Iterable[Any],
    tokenization_secret: str | bytes | None = None,
) -> dict[str, Any]:
    """Return a new dictionary with each classified field masked by policy.

    Missing/unknown classifications and unknown roles are redacted. The input
    row is not modified. `classifications` may map column names (or
    `table.column`) to tags, or be an iterable of scanner `ColumnFinding`s.
    """
    if not isinstance(row, Mapping):
        return {"[INVALID_ROW]": REDACTED}
    if not isinstance(classifications, Mapping):
        classifications = tuple(classifications)
    result: dict[str, Any] = {}
    normalized_role = _normalize_role(role)

    for field, value in row.items():
        if not isinstance(field, str) or normalized_role is None:
            result[field] = full_redaction(value)
            continue
        classification = _field_classification(classifications, table_name, field)
        tags = _extract_tags(classification)
        if not tags or any(tag not in policies.CLASSIFICATIONS for tag in tags):
            result[field] = full_redaction(value)
            continue
        if "UNKNOWN_RESTRICTED" in tags:
            result[field] = full_redaction(value)
            continue

        action = resolve_masking_action(table_name, field, normalized_role, tags)

        try:
            result[field] = _apply_action(
                value,
                action,
                secret=tokenization_secret,
                context=f"{table_name}.{field}".casefold(),
            )
        except Exception:
            result[field] = full_redaction(value)
    return result


def mask_rows(
    rows: Iterable[Mapping[str, Any]],
    table_name: str,
    role: str,
    classifications: Mapping[str, Any] | Iterable[Any],
    tokenization_secret: str | bytes | None = None,
) -> list[dict[str, Any]]:
    """Return masked copies of a sequence of row dictionaries."""
    return [mask_row(row, table_name, role, classifications, tokenization_secret) for row in rows]
