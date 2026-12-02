"""AST-level Clean Room SQL Firewall using sqlglot (dialect='duckdb')."""

from __future__ import annotations

import unicodedata
from dataclasses import dataclass
from typing import Any

import sqlglot
from sqlglot import exp

from pcr_kit.cleanroom.exceptions import CleanRoomPolicyViolationError
from pcr_kit.contracts.schemas import CleanRoomContract

_ALLOWED_FUNC_TYPES: tuple[type[Any], ...] = (
    exp.Count,
    exp.Sum,
    exp.Avg,
    exp.Coalesce,
    exp.Round,
    exp.Connector,
)
_AGG_TYPES: tuple[type[exp.Expression], ...] = (exp.Count, exp.Sum, exp.Avg)


@dataclass(frozen=True, slots=True)
class ValidatedQuery:
    """Validated Clean Room query metadata extracted from the SQL AST."""

    normalized_sql: str
    tables: tuple[str, ...]
    dimensions: tuple[str, ...]
    aggregates: tuple[str, ...]
    table_aliases: dict[str, str]
    select_expr: exp.Select


class CleanRoomSqlFirewall:
    """Strict AST allowlist firewall blocking line-level projection, I/O, and SQL probes."""

    def __init__(self, contract: CleanRoomContract) -> None:
        self._contract = contract
        self._allowed_tables = frozenset(contract.allowed_tables)
        self._allowed_dimensions = frozenset(contract.allowed_dimensions)
        self._blocked_pii = frozenset(col.lower() for col in contract.blocked_pii_columns)
        self._allowed_join_pairs = {
            frozenset((j.left_table, j.right_table)) for j in contract.allowed_joins
        }

    def validate(self, sql: str) -> ValidatedQuery:
        """Parse and validate untrusted SQL against the Clean Room contract."""
        if not sql or not sql.strip() or "\x00" in sql:
            raise CleanRoomPolicyViolationError("EMPTY_SQL", "SQL query must be non-empty.")

        normalized_text = unicodedata.normalize("NFKC", sql).strip()
        try:
            statements = sqlglot.parse(normalized_text, read="duckdb")
        except sqlglot.errors.ParseError as exc:
            raise CleanRoomPolicyViolationError(
                "PARSE_ERROR", f"Invalid SQL syntax: {exc}"
            ) from exc

        non_empty = [stmt for stmt in statements if stmt is not None]
        if len(non_empty) != 1:
            raise CleanRoomPolicyViolationError(
                "MULTI_STATEMENT_BLOCKED",
                "Exactly one SQL statement is permitted.",
            )

        stmt = non_empty[0]
        if not isinstance(stmt, exp.Select):
            raise CleanRoomPolicyViolationError(
                "NON_SELECT_BLOCKED",
                f"Only single SELECT queries are allowed; got {type(stmt).__name__}.",
            )

        self._check_forbidden_nodes(stmt)
        table_aliases, tables = self._validate_tables_and_joins(stmt)
        self._validate_columns_and_where(stmt)
        dims, aggs = self._validate_projections_and_grouping(stmt, table_aliases)
        self._validate_limit(stmt)

        clean_sql = stmt.sql(dialect="duckdb", comments=False)
        return ValidatedQuery(
            normalized_sql=clean_sql,
            tables=tables,
            dimensions=dims,
            aggregates=aggs,
            table_aliases=table_aliases,
            select_expr=stmt,
        )

    def _check_forbidden_nodes(self, stmt: exp.Select) -> None:
        if stmt.args.get("with_") is not None:
            raise CleanRoomPolicyViolationError("CTE_BLOCKED", "CTEs are not permitted.")
        if stmt.args.get("having") is not None:
            raise CleanRoomPolicyViolationError(
                "HAVING_PROBE_BLOCKED", "HAVING clauses are blocked to prevent cardinality probes."
            )

        for node in stmt.walk():
            if isinstance(node, exp.Window):
                raise CleanRoomPolicyViolationError(
                    "WINDOW_FUNCTION_BLOCKED", "Window functions are blocked in Clean Room queries."
                )
            if isinstance(node, (exp.Union, exp.Intersect, exp.Except)):
                raise CleanRoomPolicyViolationError(
                    "SET_OPERATION_BLOCKED", "Set operations (UNION/INTERSECT/EXCEPT) are blocked."
                )
            if isinstance(node, (exp.With, exp.CTE)):
                raise CleanRoomPolicyViolationError("CTE_BLOCKED", "CTEs are not permitted.")
            if isinstance(node, exp.Subquery):
                raise CleanRoomPolicyViolationError(
                    "SUBQUERY_BLOCKED", "Subqueries are not permitted in Clean Room templates."
                )
            if isinstance(node, exp.Having):
                raise CleanRoomPolicyViolationError(
                    "HAVING_PROBE_BLOCKED", "HAVING clauses are blocked."
                )
            if isinstance(node, exp.Star) and not isinstance(node.parent, exp.Count):
                raise CleanRoomPolicyViolationError(
                    "SELECT_STAR_BLOCKED", "Wildcard '*' projections are forbidden."
                )
            if isinstance(node, exp.Anonymous):
                raise CleanRoomPolicyViolationError(
                    "UDF_OR_IO_BLOCKED", f"Unapproved function call '{node.name}' is blocked."
                )
            if isinstance(node, exp.Func) and not isinstance(node, _ALLOWED_FUNC_TYPES):
                raise CleanRoomPolicyViolationError(
                    "UDF_OR_IO_BLOCKED",
                    f"Function '{type(node).__name__}' is outside the Clean Room allowlist.",
                )

    def _validate_tables_and_joins(
        self, stmt: exp.Select
    ) -> tuple[dict[str, str], tuple[str, ...]]:
        table_aliases: dict[str, str] = {}
        ordered_tables: list[str] = []

        for tbl in stmt.find_all(exp.Table):
            if not isinstance(tbl.this, exp.Identifier):
                raise CleanRoomPolicyViolationError(
                    "UDF_OR_IO_BLOCKED",
                    f"Table source '{type(tbl.this).__name__}' is blocked (possible I/O function).",
                )
            table_name = tbl.name
            if table_name not in self._allowed_tables:
                raise CleanRoomPolicyViolationError(
                    "UNAUTHORIZED_TABLE", f"Table '{table_name}' is not in allowed_tables."
                )
            alias = tbl.alias or table_name
            table_aliases[alias] = table_name
            table_aliases[table_name] = table_name
            if table_name not in ordered_tables:
                ordered_tables.append(table_name)

        if not ordered_tables:
            raise CleanRoomPolicyViolationError(
                "NO_TABLE", "Query must reference an allowed table."
            )

        joins = list(stmt.args.get("joins") or [])
        for join in joins:
            if not isinstance(join, exp.Join):
                continue
            kind = str(join.kind or "").upper()
            if "CROSS" in kind or "NATURAL" in kind or join.args.get("using") is not None:
                raise CleanRoomPolicyViolationError(
                    "UNAUTHORIZED_JOIN", "CROSS, NATURAL, and USING joins are forbidden."
                )
            on_expr = join.args.get("on")
            if not isinstance(on_expr, exp.EQ):
                raise CleanRoomPolicyViolationError(
                    "UNAUTHORIZED_JOIN", "JOIN ON must be a strict equality on psi_token."
                )
            left, right = on_expr.left, on_expr.right
            if not (isinstance(left, exp.Column) and isinstance(right, exp.Column)):
                raise CleanRoomPolicyViolationError(
                    "UNAUTHORIZED_JOIN", "JOIN ON must equate two psi_token columns."
                )
            if left.name != "psi_token" or right.name != "psi_token":
                raise CleanRoomPolicyViolationError(
                    "UNAUTHORIZED_JOIN",
                    "Cross-party JOINs are restricted exclusively to psi_token.",
                )
            pair = frozenset(ordered_tables[:2])
            if len(ordered_tables) < 2 or pair not in self._allowed_join_pairs:
                raise CleanRoomPolicyViolationError(
                    "UNAUTHORIZED_JOIN", "Table pair is not authorized in allowed_joins."
                )

        return table_aliases, tuple(ordered_tables)

    def _validate_columns_and_where(self, stmt: exp.Select) -> None:
        for col in stmt.find_all(exp.Column):
            if col.name.lower() in self._blocked_pii:
                raise CleanRoomPolicyViolationError(
                    "PII_COLUMN_BLOCKED", f"Blocked PII column '{col.name}' cannot be referenced."
                )

        where = stmt.args.get("where")
        if where is not None:
            for col in where.find_all(exp.Column):
                if col.name not in self._allowed_dimensions:
                    raise CleanRoomPolicyViolationError(
                        "UNAUTHORIZED_FILTER_COLUMN",
                        f"WHERE filtering on '{col.name}' is outside allowed_dimensions.",
                    )

    def _validate_projections_and_grouping(
        self,
        stmt: exp.Select,
        table_aliases: dict[str, str],
    ) -> tuple[tuple[str, ...], tuple[str, ...]]:
        group_expr = stmt.args.get("group")
        group_cols: set[str] = set()
        if isinstance(group_expr, exp.Group):
            for g_item in group_expr.expressions:
                if (
                    not isinstance(g_item, exp.Column)
                    or g_item.name not in self._allowed_dimensions
                ):
                    raise CleanRoomPolicyViolationError(
                        "UNAUTHORIZED_DIMENSION",
                        f"GROUP BY expression '{g_item.sql()}' is not an allowed dimension.",
                    )
                group_cols.add(g_item.name)

        projected_dims: list[str] = []
        aggregates: list[str] = []

        for proj in stmt.expressions:
            inner: Any = proj.this if isinstance(proj, exp.Alias) else proj
            if isinstance(inner, exp.Column):
                if inner.name not in self._allowed_dimensions or inner.name not in group_cols:
                    raise CleanRoomPolicyViolationError(
                        "LINE_LEVEL_PROJECTION_BLOCKED",
                        f"Column '{inner.name}' must be an allowed GROUP BY dimension.",
                    )
                projected_dims.append(inner.name)
                continue

            agg_nodes = [n for n in inner.walk() if isinstance(n, _AGG_TYPES)]
            if not agg_nodes:
                raise CleanRoomPolicyViolationError(
                    "LINE_LEVEL_PROJECTION_BLOCKED",
                    f"Projection '{proj.sql()}' must be an aggregate or grouped dimension.",
                )
            for agg in agg_nodes:
                self._validate_aggregate(agg, table_aliases)
                aggregates.append(agg.sql(dialect="duckdb"))

        if not aggregates:
            raise CleanRoomPolicyViolationError(
                "LINE_LEVEL_PROJECTION_BLOCKED", "Query must include at least one aggregate metric."
            )
        return tuple(projected_dims), tuple(aggregates)

    def _validate_aggregate(self, agg: exp.Expression, table_aliases: dict[str, str]) -> None:
        if isinstance(agg, exp.Count):
            target = agg.this
            if isinstance(target, exp.Star):
                return
            if isinstance(target, exp.Distinct):
                inner_cols = list(target.find_all(exp.Column))
                if len(inner_cols) == 1 and inner_cols[0].name == "psi_token":
                    return
                raise CleanRoomPolicyViolationError(
                    "UNAUTHORIZED_AGGREGATE",
                    "COUNT(DISTINCT ...) is permitted only on psi_token.",
                )
            if isinstance(target, exp.Column) and self._matches_metric(
                target, "COUNT", table_aliases
            ):
                return
            raise CleanRoomPolicyViolationError(
                "UNAUTHORIZED_AGGREGATE", f"Unapproved COUNT target '{agg.sql()}'."
            )

        agg_name = "SUM" if isinstance(agg, exp.Sum) else "AVG"
        target = agg.this
        if not isinstance(target, exp.Column) or not self._matches_metric(
            target, agg_name, table_aliases
        ):
            raise CleanRoomPolicyViolationError(
                "UNAUTHORIZED_AGGREGATE",
                f"{agg_name} target '{agg.sql()}' is not an approved bounded metric.",
            )

    def _matches_metric(
        self,
        col: exp.Column,
        agg_name: str,
        table_aliases: dict[str, str],
    ) -> bool:
        resolved_table = table_aliases.get(col.table) if col.table else None
        for metric in self._contract.metrics.values():
            if metric.column == col.name and agg_name in metric.allowed_aggs:
                if resolved_table is None or resolved_table == metric.table:
                    return True
        return False

    @staticmethod
    def _validate_limit(stmt: exp.Select) -> None:
        limit_node = stmt.args.get("limit")
        if isinstance(limit_node, exp.Limit) and isinstance(limit_node.expression, exp.Literal):
            try:
                limit_val = int(limit_node.expression.name)
            except ValueError as exc:
                raise CleanRoomPolicyViolationError(
                    "ISOLATION_LIMIT_BLOCKED", "LIMIT must be an integer."
                ) from exc
            if limit_val <= 1:
                raise CleanRoomPolicyViolationError(
                    "ISOLATION_LIMIT_BLOCKED",
                    "LIMIT <= 1 is blocked as an isolation gadget.",
                )
