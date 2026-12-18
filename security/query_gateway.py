"""Read-only SQLite SELECT gateway with source-aware result masking.

SQL is parsed with SQLGlot and independently protected by SQLite's authorizer
and `query_only` mode. Result rows remain internal until masking completes.
"""

from __future__ import annotations

import hashlib
import sqlite3
from threading import RLock
import time
import uuid
from dataclasses import field, replace
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping

import sqlglot
from sqlglot import exp
from sqlalchemy import inspect, text
from sqlalchemy.engine import Engine

from security.masking import (
    REDACTED,
    mask_row,
    resolve_masking_action,
    tokenization_secret_from_environment,
)
from security.audit_store import AuditWriteError
from security.database import DatabaseBackend, PostgreSQLBackend, SQLiteBackend
from security.access_policies import (
    TABLE_ACCESS, column_access, expected_classification,
    foreign_key_join_allowed, where_lookup_allowed,
)
from security.scanner import UNKNOWN_RESTRICTED, ColumnFinding, SchemaScan, scan_database
from security.context_policy import ContextDecision, decide_context

DEFAULT_DATABASE = (
    Path(__file__).resolve().parents[1]
    / "B1_Smart_Data_Masking_PII"
    / "B1_Smart_Data_Masking_PII"
    / "sql"
    / "sqlite"
    / "saffron_bank.db"
)

@dataclass(frozen=True)
class AuditEvent:
    """Structured audit metadata. It contains no SQL text or query values."""

    timestamp: str
    role: str
    user_identifier: str | None
    query_id: str
    query_fingerprint: str
    outcome: str
    returned_rows: int
    masking_actions: dict[str, int]
    denied_reason: str | None = None
    event_id: int | None = field(default=None, compare=False)
    previous_hash: str | None = field(default=None, compare=False)
    event_hash: str | None = field(default=None, compare=False)
    purpose: str = "unspecified"
    policy_rule_id: str = "BASELINE_ROLE_POLICY"
    decision_reason: str = "Baseline role policy applied."
    backend: str = "unknown"


@dataclass(frozen=True)
class QueryResult:
    """A successful query response containing already-masked rows."""

    query_id: str
    rows: list[dict[str, Any]]
    audit_event: AuditEvent
    masking_actions_by_column: dict[str, str]
    policy_rule_id: str = "BASELINE_ROLE_POLICY"
    decision_reason: str = "Baseline role policy applied."


class GatewayError(Exception):
    """Sanitized gateway rejection. The original SQL and parameters are omitted."""

    def __init__(self, code: str, audit_event: AuditEvent):
        self.code = code
        self.audit_event = audit_event
        super().__init__(code)


@dataclass(frozen=True)
class _Source:
    table: str
    column: str
    tags: tuple[str, ...]


class SQLQueryGateway:
    """Execute safe SELECT statements and mask every output field.

    Pass a SQLite database path, a PostgreSQL URL, or an existing SQLAlchemy
    Engine with its matching backend adapter. Both backends enforce read-only
    transactions and the same SQLGlot role/table/column policy.
    """

    def __init__(
        self,
        database_path: str | Path | None = None,
        *,
        database_url: str | None = None,
        engine: Engine | None = None,
        findings: SchemaScan | Iterable[ColumnFinding] | Mapping[str, Any] | None = None,
        sample_size: int = 20,
        timeout_seconds: float = 2.0,
        max_rows: int = 500,
        max_result_bytes: int = 2_000_000,
        tokenization_secret: str | bytes | None = None,
        audit_store: Any | None = None,
        backend: DatabaseBackend | None = None,
    ) -> None:
        if timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")
        if max_rows < 1:
            raise ValueError("max_rows must be at least 1")
        if max_result_bytes < 1:
            raise ValueError("max_result_bytes must be at least 1")

        if database_path is not None and database_url is not None:
            raise ValueError("Configure either database_path or database_url, not both")
        if backend is None:
            selected_backend = PostgreSQLBackend(timeout_seconds=timeout_seconds) if database_url else SQLiteBackend()
        else:
            selected_backend = backend
        if not isinstance(selected_backend, (SQLiteBackend, PostgreSQLBackend)):
            raise ValueError("Unsupported database backend")
        self.backend = selected_backend
        if engine is None:
            if database_url is not None:
                if self.backend.dialect_name != "postgresql":
                    raise ValueError("Database URL requires the PostgreSQL backend")
                # Never retain the credential-bearing URL in a reportable
                # attribute; SQLAlchemy's URL representation masks passwords.
                self.engine = self.backend.create_engine(str(database_url))
                self.database_path = "<PostgreSQL database>"
            else:
                if self.backend.dialect_name != "sqlite":
                    raise ValueError("PostgreSQL backend requires database_url")
                selected_path = Path(database_path) if database_path is not None else DEFAULT_DATABASE
                if not selected_path.is_file():
                    raise FileNotFoundError("Configured SQLite database was not found")
                self.database_path = str(selected_path.resolve())
                self.engine = self.backend.create_engine(self.database_path)
            self._owns_engine = True
        else:
            if engine.dialect.name != self.backend.dialect_name:
                raise ValueError("Database engine does not match the configured backend")
            self.database_path = str(database_path or ("<in-memory SQLite>" if self.backend.dialect_name == "sqlite" else "<injected PostgreSQL engine>"))
            self.engine = engine
            self._owns_engine = False

        self.timeout_seconds = float(timeout_seconds)
        self.max_rows = int(max_rows)
        self.max_result_bytes = int(max_result_bytes)
        self.tokenization_secret = (
            tokenization_secret
            if tokenization_secret is not None
            else tokenization_secret_from_environment()
        )
        self.audit_events: list[AuditEvent] = []
        self.audit_store = audit_store
        self._unusable = False
        self._execution_lock = RLock()
        self._tables: dict[str, str] = {}
        self._columns: dict[str, dict[str, str]] = {}
        self._schema_scan: SchemaScan | None = None

        # The pragma protects injected in-memory/test engines too. On a file
        # database this is defense in depth on top of URI mode=ro.
        self._enable_query_only()
        inspector = inspect(self.engine)
        for table in inspector.get_table_names():
            self._tables[table.casefold()] = table
            self._columns[table.casefold()] = {
                column["name"].casefold(): column["name"]
                for column in inspector.get_columns(table)
            }

        if isinstance(findings, SchemaScan):
            self._schema_scan = findings
            findings = findings.findings
        elif findings is None:
            scan = scan_database(self.engine, sample_size=sample_size, database_path=self.database_path)
            self._schema_scan = scan
            findings = scan.findings
        self._classifications = self._build_classification_map(findings)

    def schema_overview(self, role: str) -> dict[str, list[dict[str, str]]]:
        """Return schema metadata and this role's policy result, never row values."""
        output: dict[str, list[dict[str, str]]] = {}
        for table_key, table_name in self._tables.items():
            columns = []
            for column_key, column_name in self._columns[table_key].items():
                tags = self._classifications.get(f"{table_key}.{column_key}", (UNKNOWN_RESTRICTED,))
                columns.append({
                    "column": column_name,
                    "classification": ",".join(tags),
                    "access": column_access(role, table_name, column_name),
                })
            output[table_name] = columns
        return output

    def scanner_summary(self) -> dict[str, Any]:
        """Return scan metadata only; sampled values are never retained or returned."""
        scan = self._schema_scan
        if scan is None:
            return {"available": False, "tables": [], "findings": []}
        return {
            "available": True,
            "database_dialect": scan.database_dialect,
            "table_count": len(scan.table_names),
            "column_count": len(scan.findings),
            "sample_limit_per_table": scan.sample_limit_per_table,
            "tables": [
                {"table": table, "row_count": count}
                for table, count in scan.table_row_counts.items()
            ],
            "findings": [
                {
                    "table": item.table,
                    "column": item.column,
                    "data_type": item.data_type,
                    "tags": list(item.tags),
                    "confidence": item.confidence,
                    "reasons": list(item.reasons),
                    "status": item.status,
                    "samples_inspected": item.samples_inspected,
                }
                for item in scan.findings
            ],
        }

    def close(self) -> None:
        """Close only an engine created by this gateway."""
        if self._owns_engine:
            self.engine.dispose()

    @staticmethod
    def _close_uncertain_driver_connection(raw: Any) -> None:
        """Last-resort close for a driver connection with uncertain guards."""
        raw.close()

    def _contain_uncertain_connection(self, connection: Any, raw: Any) -> tuple[str | None, list[BaseException]]:
        """Try only public SQLAlchemy/DBAPI containment operations, in order."""
        errors: list[BaseException] = []
        operations = (
            ("invalidated", connection.invalidate),
            ("detached", connection.detach),
            ("engine_disposed", self.engine.dispose),
            ("driver_closed", lambda: self._close_uncertain_driver_connection(raw)),
        )
        for name, operation in operations:
            try:
                operation()
                return name, errors
            except BaseException as error:
                errors.append(error)
        return None, errors

    def __enter__(self) -> "SQLQueryGateway":
        return self

    def __exit__(self, exc_type: Any, exc: Any, traceback: Any) -> None:
        self.close()

    def _enable_query_only(self) -> None:
        with self.engine.connect() as connection:
            raw = connection.connection.driver_connection
            self.backend.configure_read_only(raw)

    @staticmethod
    def _build_classification_map(
        findings: Iterable[ColumnFinding] | Mapping[str, Any],
    ) -> dict[str, tuple[str, ...]]:
        output: dict[str, tuple[str, ...]] = {}
        if isinstance(findings, Mapping):
            for key, value in findings.items():
                if not isinstance(key, str):
                    continue
                tags = getattr(value, "tags", value)
                if isinstance(tags, str):
                    tags = (tags,)
                elif isinstance(tags, Mapping) and "tags" in tags:
                    tags = tags["tags"]
                try:
                    output[key.casefold()] = tuple(str(tag).upper() for tag in tags)
                except TypeError:
                    output[key.casefold()] = (UNKNOWN_RESTRICTED,)
            return output

        for finding in findings:
            if isinstance(finding, ColumnFinding):
                output[f"{finding.table}.{finding.column}".casefold()] = finding.tags
        return output

    @staticmethod
    def _safe_role(role: Any) -> str:
        if not isinstance(role, str):
            return "UNKNOWN"
        normalized = role.strip().upper().replace(" ", "_").replace("-", "_")
        return normalized if normalized in {"ADMIN", "SUPPORT_AGENT", "ANALYST", "AUDITOR"} else "UNKNOWN"

    def _fingerprint(self, query: Any) -> str:
        """Hash normalized SQL shape after replacing literal values."""
        if not isinstance(query, str):
            material = "invalid-query-type"
        elif len(query) > 100_000:
            material = f"oversize-query-length:{len(query)}"
        else:
            try:
                statements = sqlglot.parse(query, read=self.backend.sqlglot_dialect)
                canonical_parts: list[str] = []
                for statement in statements:
                    if statement is None:
                        continue
                    clean = statement.copy()
                    for literal in list(clean.find_all(exp.Literal)):
                        literal.replace(exp.Placeholder())
                    canonical_parts.append(clean.sql(dialect=self.backend.sqlglot_dialect, pretty=False))
                material = "|".join(canonical_parts) or "empty-query"
            except Exception:
                # Parse failures are fingerprinted by length only: malformed
                # SQL may contain literal PII that should not enter audit data.
                material = f"unparsed-query-length:{len(query)}"
        return hashlib.sha256(material.encode("utf-8", errors="replace")).hexdigest()

    def _make_event(
        self,
        *,
        role: str,
        user_identifier: str | None,
        query_id: str,
        fingerprint: str,
        outcome: str,
        returned_rows: int = 0,
        masking_actions: Mapping[str, int] | None = None,
        denied_reason: str | None = None,
        purpose: str = "unspecified",
        policy_rule_id: str = "BASELINE_ROLE_POLICY",
        decision_reason: str = "Baseline role policy applied.",
    ) -> AuditEvent:
        event = AuditEvent(
            timestamp=datetime.now(timezone.utc).isoformat(),
            role=role,
            user_identifier=user_identifier,
            query_id=query_id,
            query_fingerprint=fingerprint,
            outcome=outcome,
            returned_rows=returned_rows,
            masking_actions=dict(masking_actions or {}),
            denied_reason=denied_reason,
            purpose=purpose,
            policy_rule_id=policy_rule_id,
            decision_reason=decision_reason,
            backend=self.backend.dialect_name,
        )
        if self.audit_store is not None:
            event_id, previous_hash, event_hash = self.audit_store.write_event(event)
            event = replace(event, event_id=event_id, previous_hash=previous_hash, event_hash=event_hash)
        self.audit_events.append(event)
        return event

    def _reject(
        self,
        code: str,
        role: str,
        query_id: str,
        fingerprint: str,
        *,
        user_identifier: str | None = None,
        outcome: str = "DENIED",
        purpose: str = "unspecified",
        policy_rule_id: str = "BASELINE_ROLE_POLICY",
        decision_reason: str = "Baseline role policy applied.",
    ) -> None:
        event = self._make_event(
            role=role,
            user_identifier=user_identifier,
            query_id=query_id,
            fingerprint=fingerprint,
            outcome=outcome,
            denied_reason=code,
            purpose=purpose,
            policy_rule_id=policy_rule_id,
            decision_reason=decision_reason,
        )
        raise GatewayError(code, event) from None

    def _parse_select(self, query: str) -> exp.Select:
        if not query.strip() or len(query) > 100_000:
            raise ValueError("INVALID_QUERY_SIZE")
        parsed = sqlglot.parse(query, read=self.backend.sqlglot_dialect)
        statements = [statement for statement in parsed if statement is not None]
        if len(statements) != 1:
            raise ValueError("MULTIPLE_STATEMENTS")
        root = statements[0]
        if not isinstance(root, exp.Select):
            raise ValueError("NOT_A_SELECT")
        if root.args.get("with_") or root.args.get("into") or root.args.get("locks"):
            raise ValueError("UNSUPPORTED_QUERY_STRUCTURE")
        # DISTINCT is applied by the database to raw values before masking.
        # Returning one masked row per distinct value still exposes the raw
        # cardinality through the response row count. Reject both SELECT
        # DISTINCT and aggregate DISTINCT forms rather than relying on output
        # redaction to hide that side channel.
        if any(isinstance(node, exp.Distinct) for node in root.walk()):
            raise ValueError("DISTINCT_UNSUPPORTED")
        if any(node is not root for node in root.find_all(exp.Select)):
            raise ValueError("SUBQUERIES_UNSUPPORTED")
        if any(isinstance(node, (exp.Command, exp.Pragma, exp.Into)) for node in root.walk()):
            raise ValueError("UNSUPPORTED_QUERY_STRUCTURE")
        allowed_functions = getattr(self.backend, "allowed_functions", None)
        if allowed_functions is not None:
            for function in root.find_all(exp.Func):
                function_name = function.name.casefold() if isinstance(function, exp.Anonymous) else function.sql_name().casefold()
                if function_name not in allowed_functions:
                    raise ValueError("UNSUPPORTED_FUNCTION")
        return root

    def _source_tables(self, query: exp.Select) -> tuple[list[str], dict[str, str]]:
        from_clause = query.args.get("from_")
        sources: list[str] = []
        aliases: dict[str, str] = {}

        candidates: list[exp.Expression] = []
        if from_clause is not None:
            if from_clause.this is not None:
                candidates.append(from_clause.this)
            if from_clause.expressions:
                candidates.extend(from_clause.expressions)
        candidates.extend(join.this for join in (query.args.get("joins") or []) if join.this is not None)

        for candidate in candidates:
            if not isinstance(candidate, exp.Table) or candidate.db or candidate.catalog:
                raise ValueError("UNSUPPORTED_TABLE_SOURCE")
            requested_name = candidate.name
            actual_name = self._tables.get(requested_name.casefold())
            if actual_name is None:
                raise ValueError("UNKNOWN_TABLE")
            alias = candidate.alias_or_name.casefold()
            if alias in aliases:
                raise ValueError("AMBIGUOUS_TABLE_ALIAS")
            aliases[alias] = actual_name
            sources.append(actual_name)

        if not sources and from_clause is not None:
            raise ValueError("UNSUPPORTED_TABLE_SOURCE")
        return sources, aliases

    def _resolve_column(self, column: exp.Column, sources: list[str], aliases: dict[str, str]) -> _Source | None:
        if column.db or column.catalog or isinstance(column.this, exp.Star):
            return None
        name = column.name
        normalized_name = name.casefold()
        if column.table:
            table = aliases.get(column.table.casefold())
            if table is None:
                return None
            actual_column = self._columns.get(table.casefold(), {}).get(normalized_name)
            if actual_column is None:
                return None
            tags = self._classifications.get(f"{table}.{actual_column}".casefold(), (UNKNOWN_RESTRICTED,))
            return _Source(table, actual_column, tags)

        matches: list[tuple[str, str]] = []
        for table in sources:
            actual_column = self._columns.get(table.casefold(), {}).get(normalized_name)
            if actual_column is not None:
                matches.append((table, actual_column))
        if len(matches) != 1:
            return None
        table, actual_column = matches[0]
        tags = self._classifications.get(f"{table}.{actual_column}".casefold(), (UNKNOWN_RESTRICTED,))
        return _Source(table, actual_column, tags)

    def _projection_sources(
        self,
        query: exp.Select,
        sources: list[str],
        aliases: dict[str, str],
    ) -> list[_Source | None]:
        projected: list[_Source | None] = []
        for expression in query.expressions:
            item = expression.this if isinstance(expression, exp.Alias) else expression
            if isinstance(item, exp.Star):
                if len(sources) != 1:
                    raise ValueError("AMBIGUOUS_STAR_PROJECTION")
                table = sources[0]
                for column in self._columns[table.casefold()].values():
                    tags = self._classifications.get(f"{table}.{column}".casefold(), (UNKNOWN_RESTRICTED,))
                    projected.append(_Source(table, column, tags))
                continue
            if isinstance(item, exp.Column) and isinstance(item.this, exp.Star):
                table = aliases.get(item.table.casefold()) if item.table else None
                if table is None:
                    raise ValueError("UNRESOLVED_STAR_PROJECTION")
                for column in self._columns[table.casefold()].values():
                    tags = self._classifications.get(f"{table}.{column}".casefold(), (UNKNOWN_RESTRICTED,))
                    projected.append(_Source(table, column, tags))
                continue
            if isinstance(item, exp.Column):
                projected.append(self._resolve_column(item, sources, aliases))
            else:
                # Aliases do not make computed values safe. They remain
                # unmapped and therefore receive UNKNOWN_RESTRICTED.
                projected.append(None)
        return projected

    def _authorize_select(
        self, query: exp.Select, sources: list[str], aliases: dict[str, str],
        role: str, projected: list[_Source | None],
    ) -> None:
        """Enforce the reviewed source-column policy before SQLite sees SQL."""
        def source_for(node: exp.Expression) -> _Source | None:
            if not isinstance(node, exp.Column):
                return None
            # A direct projection alias can be used only where its underlying
            # source column is independently authorized for that clause.
            resolved = self._resolve_column(node, sources, aliases)
            if resolved is None and not node.table:
                for index, expression in enumerate(query.expressions):
                    if isinstance(expression, exp.Alias) and expression.alias.casefold() == node.name.casefold():
                        if index < len(projected):
                            return projected[index]
            return resolved

        def require_classification(src: _Source) -> None:
            expected = expected_classification(src.table, src.column)
            actual = frozenset(tag.upper() for tag in src.tags)
            if expected is None or actual != expected or "UNKNOWN_RESTRICTED" in actual:
                raise ValueError("UNKNOWN_CLASSIFICATION")

        def require_projection(src: _Source) -> None:
            require_classification(src)
            if column_access(role, src.table, src.column) != "P":
                raise ValueError("COLUMN_ACCESS_DENIED")

        # Table grants are independent of projection grants.
        if any(table.casefold() not in TABLE_ACCESS.get(role, frozenset()) for table in sources):
            raise ValueError("TABLE_ACCESS_DENIED")
        if len(sources) > 1 and not (query.args.get("joins") or []):
            raise ValueError("UNSUPPORTED_JOIN")

        # Wildcards are expanded and every expanded source column must pass.
        for source in projected:
            if source is not None:
                require_projection(source)
        # Check every column inside expressions and functions. Computed output
        # remains redacted, but its inputs need projection permission.
        for expression in query.expressions:
            for column in expression.find_all(exp.Column):
                if isinstance(column.this, exp.Star):
                    # Qualified stars were expanded above and every resulting
                    # source column has already passed the projection check.
                    continue
                src = source_for(column)
                if src is None:
                    raise ValueError("UNRESOLVED_COLUMN")
                require_projection(src)

        # WHERE supports only AND-connected exact parameter equality lookups.
        where = query.args.get("where")
        if where is not None:
            terms = list(where.this.flatten() if isinstance(where.this, exp.And) else [where.this])
            for term in terms:
                if not isinstance(term, exp.EQ) or not isinstance(term.this, exp.Column) or not isinstance(term.expression, exp.Placeholder):
                    raise ValueError("UNSUPPORTED_WHERE")
                src = source_for(term.this)
                if src is None:
                    raise ValueError("UNRESOLVED_COLUMN")
                require_classification(src)
                if not where_lookup_allowed(role, src.table, src.column):
                    raise ValueError("CLAUSE_ACCESS_DENIED")

        # Every join must be exactly one verified FK equality. Additional ON
        # predicates and USING joins are not part of the approved policy.
        for join in query.args.get("joins") or []:
            if join.args.get("using") or join.args.get("method") or join.args.get("kind") == "CROSS":
                raise ValueError("UNSUPPORTED_JOIN")
            on = join.args.get("on")
            if not isinstance(on, exp.EQ) or not isinstance(on.this, exp.Column) or not isinstance(on.expression, exp.Column):
                raise ValueError("UNSUPPORTED_JOIN")
            left, right = source_for(on.this), source_for(on.expression)
            if left is None or right is None:
                raise ValueError("UNRESOLVED_COLUMN")
            require_classification(left)
            require_classification(right)
            if column_access(role, left.table, left.column) == "D" or column_access(role, right.table, right.column) == "D":
                raise ValueError("COLUMN_ACCESS_DENIED")
            if not foreign_key_join_allowed(f"{left.table}.{left.column}", f"{right.table}.{right.column}"):
                raise ValueError("JOIN_NOT_AUTHORIZED")

        # Sensitive ORDER/GROUP clauses have no approved exceptions. Alias
        # references are resolved so they cannot bypass the source policy.
        for clause in ("order", "group", "having"):
            node = query.args.get(clause)
            if node is not None:
                raise ValueError("CLAUSE_ACCESS_DENIED")
        # Reject column references hidden in any other clause (e.g. LIMIT or
        # DISTINCT expressions) unless they are part of projection/WHERE/JOIN.
        allowed_nodes = set()
        for expression in query.expressions:
            allowed_nodes.update(expression.find_all(exp.Column))
        if where is not None:
            allowed_nodes.update(where.find_all(exp.Column))
        for join in query.args.get("joins") or []:
            on = join.args.get("on")
            if on is not None:
                allowed_nodes.update(on.find_all(exp.Column))
        for column in query.find_all(exp.Column):
            if column not in allowed_nodes:
                raise ValueError("CLAUSE_ACCESS_DENIED")

    @staticmethod
    def _row_size_bytes(row: Any) -> int:
        """Estimate UTF-8/byte payload size without retaining a serialization."""
        total = 0
        for value in row:
            if value is None:
                continue
            if isinstance(value, bytes):
                total += len(value)
            else:
                total += len(str(value).encode("utf-8", errors="replace"))
        return total

    def execute(
        self,
        query: str,
        role: str,
        parameters: Mapping[str, Any] | None = None,
        *,
        user_identifier: str | None = None,
        purpose: str | None = None,
    ) -> QueryResult:
        """Serialize gateway use so a cleanup failure stops queued requests."""
        with self._execution_lock:
            return self._execute_locked(query, role, parameters, user_identifier=user_identifier, purpose=purpose)

    def _execute_locked(
        self,
        query: str,
        role: str,
        parameters: Mapping[str, Any] | None = None,
        *,
        user_identifier: str | None = None,
        purpose: str | None = None,
    ) -> QueryResult:
        """Validate, execute, mask, and audit one SELECT request."""
        query_id = str(uuid.uuid4())
        fingerprint = self._fingerprint(query)
        safe_role = self._safe_role(role)
        context_decision = ContextDecision(True, "CTX_MISSING_BASELINE", "Purpose is missing; baseline role and masking policy applies without purpose-based expansion.", "unspecified")
        if self._unusable:
            self._reject("GATEWAY_UNAVAILABLE", safe_role, query_id, fingerprint, user_identifier=user_identifier, outcome="ERROR")
        if safe_role == "UNKNOWN":
            self._reject("UNKNOWN_ROLE", safe_role, query_id, fingerprint, user_identifier=user_identifier)
        if parameters is not None and not isinstance(parameters, Mapping):
            self._reject("PARAMETERS_MUST_BE_A_MAPPING", safe_role, query_id, fingerprint, user_identifier=user_identifier)
        try:
            parsed = self._parse_select(query)
            sources, aliases = self._source_tables(parsed)
            context_decision = decide_context(safe_role, set(sources), purpose)
            if not context_decision.allowed:
                self._reject(
                    context_decision.rule_id, safe_role, query_id, fingerprint,
                    user_identifier=user_identifier, purpose=context_decision.purpose,
                    policy_rule_id=context_decision.rule_id, decision_reason=context_decision.reason,
                )
            projection_sources = self._projection_sources(parsed, sources, aliases)
            self._authorize_select(parsed, sources, aliases, safe_role, projection_sources)
        except GatewayError:
            raise
        except ValueError as error:
            reason = str(error) if str(error).isupper() or "_" in str(error) else "UNSUPPORTED_QUERY_STRUCTURE"
            self._reject(reason, safe_role, query_id, fingerprint, user_identifier=user_identifier)
        except Exception:
            self._reject("SQL_PARSE_ERROR", safe_role, query_id, fingerprint, user_identifier=user_identifier)

        timed_out = False
        masked_rows: list[dict[str, Any]] = []
        column_actions: dict[str, str] = {}
        action_counts: Counter[str] = Counter()
        try:
            with self.engine.connect() as connection:
                raw = connection.connection.driver_connection
                query_state = self.backend.new_query_state()
                deadline = time.monotonic() + self.timeout_seconds

                def timeout_callback() -> int:
                    nonlocal timed_out
                    if time.monotonic() >= deadline:
                        timed_out = True
                        return 1
                    return 0

                primary_error: BaseException | None = None
                try:
                    self.backend.configure_read_only(raw)
                    self.backend.configure_result_limit(raw, self.max_result_bytes, query_state)
                    self.backend.install_query_guards(raw, timeout_callback, query_state)
                    query_connection = (
                        connection.execution_options(
                            stream_results=True,
                            max_row_buffer=min(self.max_rows + 1, 1000),
                        )
                        if self.backend.dialect_name == "postgresql"
                        else connection
                    )
                    result = query_connection.execute(text(query), dict(parameters or {}))
                    output_names = list(result.keys())
                    if len({name.casefold() for name in output_names}) != len(output_names):
                        self._reject("DUPLICATE_RESULT_COLUMNS", safe_role, query_id, fingerprint, user_identifier=user_identifier)
                    if len(output_names) != len(projection_sources):
                        projection_sources = [None] * len(output_names)
                    raw_rows = []
                    result_bytes = 0
                    for raw_row in result:
                        if timed_out:
                            self._reject("QUERY_TIMEOUT", safe_role, query_id, fingerprint, user_identifier=user_identifier, outcome="TIMEOUT")
                        if len(raw_rows) >= self.max_rows:
                            self._reject("ROW_LIMIT_EXCEEDED", safe_role, query_id, fingerprint, user_identifier=user_identifier)
                        row_size = self._row_size_bytes(raw_row)
                        if result_bytes + row_size > self.max_result_bytes:
                            self._reject("RESULT_SIZE_LIMIT_EXCEEDED", safe_role, query_id, fingerprint, user_identifier=user_identifier)
                        result_bytes += row_size
                        raw_rows.append(raw_row)

                    column_actions = {}
                    for index, output_name in enumerate(output_names):
                        source = projection_sources[index]
                        if source is None:
                            column_actions[output_name] = resolve_masking_action(
                                "__computed__", output_name, safe_role, UNKNOWN_RESTRICTED
                            )
                        else:
                            column_actions[output_name] = resolve_masking_action(
                                source.table, source.column, safe_role, source.tags
                            )

                    masked_rows = []
                    action_counts = Counter()
                    for raw_row in raw_rows:
                        masked_row: dict[str, Any] = {}
                        for index, output_name in enumerate(output_names):
                            value = raw_row[index]
                            source = projection_sources[index]
                            if source is None:
                                classification: Any = UNKNOWN_RESTRICTED
                                target_table = "__computed__"
                                target_field = output_name
                            else:
                                classification = source.tags
                                target_table = source.table
                                target_field = source.column

                            action = column_actions[output_name]
                            action_counts[action] += 1
                            if source is None:
                                masked = mask_row(
                                    {output_name: value},
                                    target_table,
                                    safe_role,
                                    {output_name: UNKNOWN_RESTRICTED},
                                    self.tokenization_secret,
                                )[output_name]
                            else:
                                masked = mask_row(
                                    {source.column: value},
                                    source.table,
                                    safe_role,
                                    {source.column: source.tags},
                                    self.tokenization_secret,
                                )[source.column]
                            masked_row[output_name] = masked
                        masked_rows.append(masked_row)

                except BaseException as error:
                    primary_error = error
                    raise
                finally:
                    try:
                        self.backend.clear_query_guards(raw, query_state)
                    except BaseException as cleanup_error:
                        # The gateway remains unusable after any uncertain
                        # connection cleanup, even if a containment operation
                        # succeeds. This prevents later requests from using a
                        # connection whose guard state was not verified.
                        self._unusable = True
                        contained_by, containment_errors = self._contain_uncertain_connection(connection, raw)
                        if primary_error is not None:
                            primary_error.add_note(
                                f"Database guard cleanup failed; containment={contained_by or 'unconfirmed'}; gateway disabled."
                            )
                            if containment_errors:
                                primary_error.add_note(f"{len(containment_errors)} containment operation(s) failed.")
                        else:
                            failure = RuntimeError(
                                f"Database guard cleanup failed; containment={contained_by or 'unconfirmed'}; gateway disabled."
                            )
                            if containment_errors:
                                failure.add_note(f"{len(containment_errors)} containment operation(s) failed.")
                            raise failure from cleanup_error
            # SUCCESS is committed only after SQLAlchemy has exited the
            # connection context and the guard cleanup above completed.
            event = self._make_event(
                role=safe_role,
                user_identifier=user_identifier,
                query_id=query_id,
                fingerprint=fingerprint,
                outcome="SUCCESS",
                returned_rows=len(masked_rows),
                masking_actions=action_counts,
                purpose=context_decision.purpose,
                policy_rule_id=context_decision.rule_id,
                decision_reason=context_decision.reason,
            )
            return QueryResult(
                query_id=query_id,
                rows=masked_rows,
                audit_event=event,
                masking_actions_by_column=column_actions,
                policy_rule_id=context_decision.rule_id,
                decision_reason=context_decision.reason,
            )
        except (GatewayError, AuditWriteError):
            raise
        except sqlite3.OperationalError as error:
            if ("timed_out" in locals() and timed_out) or getattr(self.backend, "is_timeout_error", lambda _error: False)(error):
                self._reject("QUERY_TIMEOUT", safe_role, query_id, fingerprint, user_identifier=user_identifier, outcome="TIMEOUT")
            self._reject("QUERY_EXECUTION_REJECTED", safe_role, query_id, fingerprint, user_identifier=user_identifier)
        except Exception as error:
            if ("timed_out" in locals() and timed_out) or getattr(self.backend, "is_timeout_error", lambda _error: False)(error):
                self._reject("QUERY_TIMEOUT", safe_role, query_id, fingerprint, user_identifier=user_identifier, outcome="TIMEOUT")
            self._reject("QUERY_EXECUTION_ERROR", safe_role, query_id, fingerprint, user_identifier=user_identifier, outcome="ERROR")

        # All paths above return a result or raise a sanitized GatewayError.
        raise RuntimeError("unreachable gateway state")

    def query(
        self,
        sql: str,
        role: str,
        parameters: Mapping[str, Any] | None = None,
        *,
        user_identifier: str | None = None,
    ) -> QueryResult:
        """Alias for `execute()` for a natural query-oriented call site."""
        return self.execute(sql, role, parameters, user_identifier=user_identifier)
