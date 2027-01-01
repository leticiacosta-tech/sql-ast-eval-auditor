# SQL AST & Multi-Fixture Benchmark Auditor

![CI](https://github.com/leticiacosta-tech/sql-ast-eval-auditor/actions/workflows/ci.yml/badge.svg)

Deterministic **Text-to-SQL** evaluation harness combining **sqlglot** AST static analysis (read-only gating, anti-pattern linting, and temporal-leakage checks) with multi-fixture **SQLite** execution equivalence across edge cases.

## Audit Pipeline

```mermaid
flowchart LR
    SQL[Candidate LLM SQL] --> Parse[sqlglot AST Parser]
    Parse --> Safety{Read-Only & Single-Stmt?}
    Safety -- No --> Reject[Block Execution]
    Safety -- Yes --> Lint[AST Linter & Temporal Filter Check]
    Lint --> Exec[In-Memory SQLite Multi-Fixture Runner]
    Exec --> Verdict[AuditReport: Happy-Path vs. Edge Fixtures]
```

## Key QA & Evaluation Capabilities

- **Adversarial Multi-Fixture Execution:** Evaluates candidate queries against both happy-path tables and edge-case fixtures (`NULL` aggregations, zero-order `LEFT JOIN` rows, and future-dated records) to catch fragile queries that pass toy benchmarks by coincidence.
- **Static AST Anti-Pattern Detection:** Flags bare `SELECT *` (while permitting `COUNT(*)`), non-deterministic `LIMIT` without `ORDER BY`, and unconditional Cartesian `JOIN`s.
- **Point-in-Time Temporal Filter Guard:** Verifies that required cutoff columns appear inside `WHERE` or `JOIN ... ON` predicates rather than solely in `SELECT` projections.

## Quickstart

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python -m pytest -v
```
