from __future__ import annotations

from sql_auditor import SQLFixture, audit_candidate_sql

HAPPY_FIXTURE = SQLFixture(
    name="happy_path",
    setup_sql="""
    CREATE TABLE customers (id INTEGER PRIMARY KEY, name TEXT);
    CREATE TABLE orders (id INTEGER PRIMARY KEY, customer_id INTEGER, amount REAL, order_date TEXT);
    INSERT INTO customers VALUES (1, 'Alice'), (2, 'Bruno');
    INSERT INTO orders VALUES
        (101, 1, 120.50, '2026-11-10'),
        (102, 1, 29.50,  '2026-12-05'),
        (103, 2, 80.00,  '2026-12-15');
    """,
)

EDGE_ZERO_ORDERS_FIXTURE = SQLFixture(
    name="edge_zero_orders_and_future_rows",
    setup_sql="""
    CREATE TABLE customers (id INTEGER PRIMARY KEY, name TEXT);
    CREATE TABLE orders (id INTEGER PRIMARY KEY, customer_id INTEGER, amount REAL, order_date TEXT);
    INSERT INTO customers VALUES (1, 'Alice'), (2, 'Bruno'), (3, 'Carla_NoOrders');
    INSERT INTO orders VALUES
        (101, 1, 150.00, '2026-12-01'),
        (102, 1, 999.00, '2027-02-15'),
        (103, 2, NULL,   '2026-12-10');
    """,
)

GOLD_SPEND_SQL = """
SELECT
    c.id,
    COUNT(*) AS row_group_count,
    COALESCE(SUM(o.amount), 0.0) AS total_spend
FROM customers c
LEFT JOIN orders o
    ON c.id = o.customer_id
    AND o.order_date <= '2026-12-31'
GROUP BY c.id
ORDER BY c.id
"""


def test_clean_query_passes_all_fixtures_and_allows_count_star() -> None:
    candidate = """
    SELECT
        c.id,
        COUNT(*) AS row_group_count,
        COALESCE(SUM(o.amount), 0.0) AS total_spend
    FROM customers AS c
    LEFT JOIN orders AS o
        ON o.customer_id = c.id AND o.order_date <= '2026-12-31'
    GROUP BY c.id
    ORDER BY c.id ASC
    """
    report = audit_candidate_sql(
        candidate_sql=candidate,
        gold_sql=GOLD_SPEND_SQL,
        fixtures=[HAPPY_FIXTURE, EDGE_ZERO_ORDERS_FIXTURE],
        required_temporal_col="order_date",
    )
    assert report.overall_pass is True
    assert report.lint_issues == []
    assert report.passed_fixtures == ["happy_path", "edge_zero_orders_and_future_rows"]


def test_edge_fixture_catches_inner_join_null_trap_missed_by_happy_path() -> None:
    fragile_candidate = """
    SELECT
        c.id,
        COUNT(*) AS row_group_count,
        SUM(o.amount) AS total_spend
    FROM customers c
    JOIN orders o
        ON c.id = o.customer_id AND o.order_date <= '2026-12-31'
    GROUP BY c.id
    ORDER BY c.id
    """
    report = audit_candidate_sql(
        candidate_sql=fragile_candidate,
        gold_sql=GOLD_SPEND_SQL,
        fixtures=[HAPPY_FIXTURE, EDGE_ZERO_ORDERS_FIXTURE],
        required_temporal_col="order_date",
    )
    assert report.passed_fixtures == ["happy_path"]
    assert report.failed_fixtures == ["edge_zero_orders_and_future_rows"]
    assert report.execution_passed is False
    assert report.overall_pass is False


def test_ast_linter_flags_select_star_limit_without_order_and_cartesian_join() -> None:
    sloppy_sql = "SELECT * FROM customers CROSS JOIN orders LIMIT 5"
    report = audit_candidate_sql(
        candidate_sql=sloppy_sql,
        gold_sql="SELECT id FROM customers",
        fixtures=[HAPPY_FIXTURE],
    )
    assert "SELECT_STAR" in report.lint_issues
    assert "LIMIT_WITHOUT_ORDER_BY" in report.lint_issues
    assert "UNCONDITIONAL_JOIN" in report.lint_issues
    assert report.overall_pass is False


def test_temporal_leakage_guard_requires_column_in_filter_not_just_select() -> None:
    leaky_sql = "SELECT customer_id, MAX(order_date) FROM orders GROUP BY customer_id"
    leaky_report = audit_candidate_sql(
        candidate_sql=leaky_sql,
        gold_sql=leaky_sql,
        fixtures=[HAPPY_FIXTURE],
        required_temporal_col="order_date",
    )
    assert "MISSING_TEMPORAL_FILTER" in leaky_report.lint_issues
    assert leaky_report.overall_pass is False


def test_security_gate_blocks_ddl_dml_and_multi_statement_injection() -> None:
    drop_report = audit_candidate_sql(
        candidate_sql="DROP TABLE orders",
        gold_sql="SELECT id FROM customers",
        fixtures=[HAPPY_FIXTURE],
    )
    assert drop_report.is_read_only is False
    assert "READ_ONLY_VIOLATION" in drop_report.lint_issues

    multi_report = audit_candidate_sql(
        candidate_sql="SELECT id FROM customers; DELETE FROM customers;",
        gold_sql="SELECT id FROM customers",
        fixtures=[HAPPY_FIXTURE],
    )
    assert multi_report.is_read_only is False
    assert "MULTI_STATEMENT_BLOCKED" in multi_report.lint_issues
