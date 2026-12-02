"""Hardened DuckDB read-only executor enforcing k-anonymity, l-diversity, and anti-differencing."""

from __future__ import annotations

import tempfile
from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

import duckdb
from sqlglot import exp

from pcr_kit.cleanroom.anti_differencing import AntiDifferencingGuard
from pcr_kit.cleanroom.exceptions import CleanRoomError
from pcr_kit.cleanroom.firewall import CleanRoomSqlFirewall, ValidatedQuery
from pcr_kit.contracts.schemas import CleanRoomContract


@dataclass(frozen=True, slots=True)
class CleanRoomQueryResult:
    """Result returned by HardenedDuckDbCleanRoom after privacy gate enforcement."""

    rows: tuple[dict[str, Any], ...]
    suppressed_k_cells: int
    suppressed_l_cells: int
    k_min: int
    l_diversity_min: int
    cohort_hashes: tuple[str, ...]
    normalized_sql: str


def _create_table_sql(table_name: str, rows: Sequence[dict[str, Any]]) -> tuple[str, list[str]]:
    if not rows:
        raise CleanRoomError(f"Cannot ingest empty tokenized table '{table_name}'.")
    columns = list(rows[0].keys())
    col_defs: list[str] = []
    for col in columns:
        sample = rows[0][col]
        if isinstance(sample, bool):
            sql_type = "BOOLEAN"
        elif isinstance(sample, int):
            sql_type = "BIGINT"
        elif isinstance(sample, float):
            sql_type = "DOUBLE"
        else:
            sql_type = "VARCHAR"
        col_defs.append(f"{col} {sql_type}")
    return f"CREATE TABLE {table_name} ({', '.join(col_defs)})", columns


class HardenedDuckDbCleanRoom:
    """Isolated DuckDB read-only Clean Room enforcing AST firewall, k/l gates, and anti-diff."""

    def __init__(
        self,
        contract: CleanRoomContract,
        party_a_rows: Sequence[dict[str, Any]],
        party_b_rows: Sequence[dict[str, Any]],
        *,
        profile: Literal["lab", "enterprise"] | None = None,
        anti_differencing: AntiDifferencingGuard | None = None,
    ) -> None:
        self._contract = contract
        self._profile_name: Literal["lab", "enterprise"] = profile or contract.default_profile
        self._profile = contract.profiles[self._profile_name]
        self._firewall = CleanRoomSqlFirewall(contract)
        self._anti_diff = anti_differencing or AntiDifferencingGuard()
        self._tmp_dir = tempfile.TemporaryDirectory(prefix="pcr_cleanroom_")
        self._db_path = Path(self._tmp_dir.name) / "cleanroom.duckdb"
        self._ingest_tokenized_tables(party_a_rows, party_b_rows)

    def close(self) -> None:
        """Remove temporary DuckDB clean room database directory."""
        self._tmp_dir.cleanup()

    def __enter__(self) -> HardenedDuckDbCleanRoom:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def _ingest_tokenized_tables(
        self,
        party_a_rows: Sequence[dict[str, Any]],
        party_b_rows: Sequence[dict[str, Any]],
    ) -> None:
        writer = duckdb.connect(str(self._db_path), read_only=False)
        try:
            for name, rows in (
                ("party_a_customers", party_a_rows),
                ("party_b_transactions", party_b_rows),
            ):
                ddl, cols = _create_table_sql(name, rows)
                writer.execute(ddl)
                placeholders = ", ".join("?" for _ in cols)
                tuples = [tuple(row[c] for c in cols) for row in rows]
                writer.executemany(f"INSERT INTO {name} VALUES ({placeholders})", tuples)
        finally:
            writer.close()

    def _open_hardened_ro(self) -> duckdb.DuckDBPyConnection:
        conn = duckdb.connect(str(self._db_path), read_only=True)
        conn.execute("SET enable_external_access = false;")
        conn.execute("SET lock_configuration = true;")
        return conn

    def execute_query(
        self,
        sql: str,
        *,
        partnership_id: str = "default_partnership",
    ) -> CleanRoomQueryResult:
        """Validate SQL, execute in hardened RO DuckDB, and enforce k/l & anti-differencing."""
        validated = self._firewall.validate(sql)
        conn = self._open_hardened_ro()
        try:
            cursor = conn.execute(validated.normalized_sql)
            col_names = [desc[0] for desc in cursor.description]
            raw_rows = [dict(zip(col_names, row, strict=True)) for row in cursor.fetchall()]
            cohort_map = self._inspect_cohorts(conn, validated)
        finally:
            conn.close()

        approved_rows: list[dict[str, Any]] = []
        cohort_hashes: list[str] = []
        suppressed_k = 0
        suppressed_l = 0

        for row in raw_rows:
            group_key = tuple(row[dim] for dim in validated.dimensions)
            tokens, sensitive_vals = cohort_map.get(group_key, (frozenset(), frozenset()))

            if len(tokens) < self._profile.k_min:
                suppressed_k += 1
                continue
            if (
                "party_a_customers" in validated.tables
                and len(sensitive_vals) < self._profile.l_diversity_min
            ):
                suppressed_l += 1
                continue

            cohort_hash = self._anti_diff.check_and_register(
                partnership_id=partnership_id,
                cohort_tokens=tokens,
                k_diff_min=self._profile.k_diff_min,
            )
            cohort_hashes.append(cohort_hash)
            approved_rows.append(row)

        return CleanRoomQueryResult(
            rows=tuple(approved_rows),
            suppressed_k_cells=suppressed_k,
            suppressed_l_cells=suppressed_l,
            k_min=self._profile.k_min,
            l_diversity_min=self._profile.l_diversity_min,
            cohort_hashes=tuple(cohort_hashes),
            normalized_sql=validated.normalized_sql,
        )

    def _inspect_cohorts(
        self,
        conn: duckdb.DuckDBPyConnection,
        validated: ValidatedQuery,
    ) -> dict[tuple[Any, ...], tuple[frozenset[str], frozenset[Any]]]:
        """Fetch entity tokens and sensitive attribute diversity per group key."""
        psi_alias = next(iter(validated.table_aliases))
        sensitive_col = self._contract.sensitive_attributes[0]
        dim_selects = [f"{dim} AS __dim_{idx}" for idx, dim in enumerate(validated.dimensions)]
        if "party_a_customers" in validated.tables:
            sens_expr = f"{sensitive_col} AS __sens"
        else:
            sens_expr = "NULL AS __sens"

        select_parts = [*dim_selects, f"{psi_alias}.psi_token AS __psi_token", sens_expr]
        from_clause = validated.select_expr.args["from_"].sql(dialect="duckdb")
        joins = validated.select_expr.args.get("joins") or []
        join_sql = " ".join(j.sql(dialect="duckdb") for j in joins if isinstance(j, exp.Join))
        where_expr = validated.select_expr.args.get("where")
        where_sql = where_expr.sql(dialect="duckdb") if where_expr is not None else ""

        cols_sql = ", ".join(select_parts)
        inspect_sql = f"SELECT {cols_sql} {from_clause} {join_sql} {where_sql}".strip()
        rows = conn.execute(inspect_sql).fetchall()

        dim_count = len(validated.dimensions)
        grouped_tokens: dict[tuple[Any, ...], set[str]] = defaultdict(set)
        grouped_sens: dict[tuple[Any, ...], set[Any]] = defaultdict(set)
        for rec in rows:
            key = tuple(rec[:dim_count])
            grouped_tokens[key].add(str(rec[dim_count]))
            sens_val = rec[dim_count + 1]
            if sens_val is not None:
                grouped_sens[key].add(sens_val)

        return {
            key: (frozenset(tokens), frozenset(grouped_sens[key]))
            for key, tokens in grouped_tokens.items()
        }
