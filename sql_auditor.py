from __future__ import annotations

import sqlite3
from collections import Counter
from dataclasses import dataclass, field

import sqlglot
from sqlglot import exp
from sqlglot.errors import SqlglotError

ALLOWED_QUERY_ROOTS = (exp.Select, exp.Union, exp.Intersect, exp.Except)
FORBIDDEN_NODE_NAMES = (
    "Insert",
    "Update",
    "Delete",
    "Drop",
    "Create",
    "Command",
    "Alter",
    "Pragma",
)
FORBIDDEN_NODES = tuple(
    cls for name in FORBIDDEN_NODE_NAMES if (cls := getattr(exp, name, None)) is not None
)


@dataclass(frozen=True)
class SQLFixture:
    name: str
    setup_sql: str


@dataclass
class AuditReport:
    is_valid_syntax: bool
    is_read_only: bool
    lint_issues: list[str] = field(default_factory=list)
    execution_passed: bool = False
    passed_fixtures: list[str] = field(default_factory=list)
    failed_fixtures: list[str] = field(default_factory=list)
    error_message: str | None = None

    @property
    def overall_pass(self) -> bool:
        return (
            self.is_valid_syntax
            and self.is_read_only
            and not self.lint_issues
            and self.execution_passed
        )


def _normalize_row(row: tuple) -> tuple:
    normalized = []
    for val in row:
        if isinstance(val, float):
            normalized.append(round(val, 6))
        else:
            normalized.append(val)
    return tuple(normalized)


def analyze_sql_ast(
    sql: str,
    required_temporal_col: str | None = None,
    dialect: str = "sqlite",
) -> tuple[bool, bool, list[str], str | None]:
    """Parses SQL into an AST and audits read-only safety, anti-patterns, and temporal filters."""
    if not sql or not sql.strip():
        return False, False, [], "Empty SQL query"

    try:
        statements = [s for s in sqlglot.parse(sql, read=dialect) if s is not None]
    except SqlglotError as exc:
        return False, False, [], f"SQL parse error: {exc}"

    if not statements:
        return False, False, [], "No executable SQL statement found"

    if len(statements) > 1:
        return (
            True,
            False,
            ["MULTI_STATEMENT_BLOCKED"],
            "Multiple SQL statements are not permitted",
        )

    stmt = statements[0]
    has_forbidden = bool(FORBIDDEN_NODES) and any(stmt.find_all(FORBIDDEN_NODES))
    if not isinstance(stmt, ALLOWED_QUERY_ROOTS) or has_forbidden:
        return (
            True,
            False,
            ["READ_ONLY_VIOLATION"],
            "Only read-only SELECT queries are permitted",
        )

    issues: list[str] = []

    # 1. Bare SELECT * or table.* (while allowing COUNT(*))
    has_select_star = False
    for select_node in stmt.find_all(exp.Select):
        for proj in select_node.expressions:
            if isinstance(proj, exp.Star) or (
                isinstance(proj, exp.Column) and isinstance(proj.this, exp.Star)
            ):
                has_select_star = True
                break
    if has_select_star:
        issues.append("SELECT_STAR")

    # 2. Non-deterministic LIMIT without ORDER BY
    for query_node in stmt.find_all((exp.Select, exp.Union)):
        if query_node.args.get("limit") is not None and query_node.args.get("order") is None:
            issues.append("LIMIT_WITHOUT_ORDER_BY")
            break

    # 3. Unconditional / Cartesian JOIN without ON or USING
    for join_node in stmt.find_all(exp.Join):
        has_on = join_node.args.get("on") is not None
        has_using = bool(join_node.args.get("using"))
        if not has_on and not has_using:
            issues.append("UNCONDITIONAL_JOIN")
            break

    # 4. Temporal leakage guard: column must appear in WHERE or JOIN ON predicates
    if required_temporal_col:
        target = required_temporal_col.lower()
        filter_scopes: list[exp.Expression] = list(stmt.find_all(exp.Where))
        for join_node in stmt.find_all(exp.Join):
            on_clause = join_node.args.get("on")
            if on_clause is not None:
                filter_scopes.append(on_clause)

        filtered_cols = {
            col.name.lower()
            for scope in filter_scopes
            for col in scope.find_all(exp.Column)
        }
        if target not in filtered_cols:
            issues.append("MISSING_TEMPORAL_FILTER")

    return True, True, issues, None


def audit_candidate_sql(
    candidate_sql: str,
    gold_sql: str,
    fixtures: list[SQLFixture],
    required_temporal_col: str | None = None,
) -> AuditReport:
    is_valid, is_readonly, issues, err = analyze_sql_ast(
        candidate_sql,
        required_temporal_col=required_temporal_col,
    )
    if not is_valid or not is_readonly:
        return AuditReport(
            is_valid_syntax=is_valid,
            is_read_only=is_readonly,
            lint_issues=issues,
            execution_passed=False,
            error_message=err,
        )

    gold_ast = sqlglot.parse_one(gold_sql, read="sqlite")
    enforce_order = gold_ast.args.get("order") is not None

    passed: list[str] = []
    failed: list[str] = []
    exec_error: str | None = None

    for fx in fixtures:
        conn = sqlite3.connect(":memory:")
        try:
            conn.executescript(fx.setup_sql)
            gold_rows = [_normalize_row(r) for r in conn.execute(gold_sql).fetchall()]
            cand_rows = [_normalize_row(r) for r in conn.execute(candidate_sql).fetchall()]
        except sqlite3.Error as exc:
            failed.append(fx.name)
            exec_error = f"{fx.name}: {exc}"
            continue
        finally:
            conn.close()

        matched = (
            cand_rows == gold_rows
            if enforce_order
            else Counter(cand_rows) == Counter(gold_rows)
        )
        if matched:
            passed.append(fx.name)
        else:
            failed.append(fx.name)

    execution_passed = len(fixtures) > 0 and len(failed) == 0
    return AuditReport(
        is_valid_syntax=True,
        is_read_only=True,
        lint_issues=issues,
        execution_passed=execution_passed,
        passed_fixtures=passed,
        failed_fixtures=failed,
        error_message=exec_error,
    )
