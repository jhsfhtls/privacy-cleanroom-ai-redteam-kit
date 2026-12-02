"""Transactional SQLite WAL PrivacyBudgetLedger with SHA-256 hash-chain and Basic/Parallel/RDP."""

from __future__ import annotations

import hashlib
import json
import math
import sqlite3
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from pcr_kit.dp.exceptions import (
    DifferentialPrivacyError,
    LedgerIntegrityError,
    PrivacyBudgetExhaustedError,
)
from pcr_kit.dp.mechanisms import calibrate_analytic_gaussian_sigma
from pcr_kit.shield.path_shield import ClientPathShield

AccountingMode = Literal["basic", "parallel", "rdp"]
_RDP_ORDERS: tuple[float, ...] = (1.5, 2.0, 4.0, 8.0, 16.0, 32.0, 64.0)
_GENESIS_HASH = "0" * 64


@dataclass(frozen=True, slots=True)
class LedgerEntry:
    """Single immutable privacy budget event recorded in SQLite WAL."""

    seq: int
    timestamp_utc: str
    partnership_id: str
    dataset_id: str
    period_window: str
    partition_key: str
    accounting_mode: AccountingMode
    epsilon_debit: float
    delta_debit: float
    rdp_noise_multiplier: float
    cumulative_epsilon: float
    cumulative_delta: float
    status: Literal["APPROVED", "BLOCKED"]
    query_hash: str
    prev_hash: str
    entry_hash: str


@dataclass(frozen=True, slots=True)
class BudgetStatus:
    """Current budget consumption summary for a partnership window."""

    partnership_id: str
    dataset_id: str
    period_window: str
    accounting_mode: AccountingMode
    epsilon_max: float
    delta_max: float
    spent_epsilon: float
    spent_delta: float
    remaining_epsilon: float
    approved_count: int
    blocked_count: int


@dataclass(frozen=True, slots=True)
class LedgerVerificationResult:
    """Outcome of SHA-256 hash-chain audit across all ledger rows."""

    valid: bool
    total_entries: int
    broken_seq: int | None
    detail: str


def _canonical_entry_hash(entry: dict[str, object], prev_hash: str) -> str:
    normalized = {
        **entry,
        "epsilon_debit": round(float(str(entry["epsilon_debit"])), 12),
        "delta_debit": round(float(str(entry["delta_debit"])), 15),
        "rdp_noise_multiplier": round(float(str(entry["rdp_noise_multiplier"])), 12),
        "cumulative_epsilon": round(float(str(entry["cumulative_epsilon"])), 12),
        "cumulative_delta": round(float(str(entry["cumulative_delta"])), 15),
    }
    payload = json.dumps(normalized, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(f"{payload}||{prev_hash}".encode()).hexdigest()


def _compute_rdp_epsilon(noise_multipliers: list[float], delta_max: float) -> float:
    best = float("inf")
    for alpha in _RDP_ORDERS:
        rdp_sum = sum(alpha / (2.0 * (nm**2)) for nm in noise_multipliers)
        eps = rdp_sum + math.log(1.0 / delta_max) / (alpha - 1.0)
        if eps < best:
            best = eps
    return best


class PrivacyBudgetLedger:
    """Atomic SQLite WAL privacy budget accountant with Basic, Parallel, and RDP modes."""

    def __init__(
        self,
        shield: ClientPathShield,
        *,
        filename: str = "privacy_budget.db",
        custom_path: Path | None = None,
    ) -> None:
        self._db_path = shield.resolve_ledger_path(filename, custom_path=custom_path)
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @property
    def db_path(self) -> Path:
        """Return resolved external SQLite WAL ledger path."""
        return self._db_path

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self._db_path), timeout=10.0, isolation_level=None)
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=FULL;")
        conn.execute("PRAGMA busy_timeout=5000;")
        return conn

    def _begin_immediate(self, conn: sqlite3.Connection) -> None:
        for attempt in range(12):
            try:
                conn.execute("BEGIN IMMEDIATE;")
                return
            except sqlite3.OperationalError as exc:
                if "locked" not in str(exc).lower() or attempt == 11:
                    raise
                time.sleep(0.01 * (attempt + 1))

    def _init_schema(self) -> None:
        conn = self._connect()
        try:
            self._begin_immediate(conn)
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS budget_policies (
                    partnership_id TEXT NOT NULL,
                    dataset_id TEXT NOT NULL,
                    period_window TEXT NOT NULL,
                    epsilon_max REAL NOT NULL,
                    delta_max REAL NOT NULL,
                    accounting_mode TEXT NOT NULL,
                    PRIMARY KEY (partnership_id, dataset_id, period_window)
                );
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS ledger_entries (
                    seq INTEGER PRIMARY KEY,
                    timestamp_utc TEXT NOT NULL,
                    partnership_id TEXT NOT NULL,
                    dataset_id TEXT NOT NULL,
                    period_window TEXT NOT NULL,
                    partition_key TEXT NOT NULL,
                    accounting_mode TEXT NOT NULL,
                    epsilon_debit REAL NOT NULL,
                    delta_debit REAL NOT NULL,
                    rdp_noise_multiplier REAL NOT NULL,
                    cumulative_epsilon REAL NOT NULL,
                    cumulative_delta REAL NOT NULL,
                    status TEXT NOT NULL,
                    query_hash TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL
                );
                """
            )
            conn.execute("COMMIT;")
        except Exception:
            conn.execute("ROLLBACK;")
            raise
        finally:
            conn.close()

    def register_policy(
        self,
        partnership_id: str,
        dataset_id: str,
        period_window: str,
        *,
        epsilon_max: float,
        delta_max: float,
        accounting_mode: AccountingMode = "basic",
    ) -> None:
        """Register or update the (epsilon_max, delta_max) policy for a partnership window."""
        if epsilon_max <= 0.0 or not (0.0 < delta_max < 1.0):
            raise DifferentialPrivacyError(
                "Policy requires epsilon_max > 0 and delta_max in (0, 1)."
            )
        conn = self._connect()
        try:
            self._begin_immediate(conn)
            conn.execute(
                """
                INSERT INTO budget_policies (
                    partnership_id, dataset_id, period_window,
                    epsilon_max, delta_max, accounting_mode
                )
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(partnership_id, dataset_id, period_window)
                DO UPDATE SET
                    epsilon_max=excluded.epsilon_max,
                    delta_max=excluded.delta_max,
                    accounting_mode=excluded.accounting_mode;
                """,
                (
                    partnership_id,
                    dataset_id,
                    period_window,
                    epsilon_max,
                    delta_max,
                    accounting_mode,
                ),
            )
            conn.execute("COMMIT;")
        except Exception:
            conn.execute("ROLLBACK;")
            raise
        finally:
            conn.close()

    def debit(
        self,
        partnership_id: str,
        dataset_id: str,
        period_window: str,
        *,
        epsilon_debit: float,
        delta_debit: float = 0.0,
        partition_key: str = "global",
        query_hash: str = "",
        rdp_noise_multiplier: float | None = None,
    ) -> LedgerEntry:
        """Atomically verify remaining budget, record APPROVED/BLOCKED entry, or raise."""
        if epsilon_debit <= 0.0 or delta_debit < 0.0:
            raise DifferentialPrivacyError("epsilon_debit must be > 0 and delta_debit >= 0.")

        conn = self._connect()
        try:
            self._begin_immediate(conn)
            pol_row = conn.execute(
                """
                SELECT epsilon_max, delta_max, accounting_mode
                FROM budget_policies
                WHERE partnership_id = ? AND dataset_id = ? AND period_window = ?;
                """,
                (partnership_id, dataset_id, period_window),
            ).fetchone()
            if pol_row is None:
                raise DifferentialPrivacyError(
                    "No budget policy registered for "
                    f"({partnership_id}, {dataset_id}, {period_window})."
                )

            epsilon_max = float(pol_row[0])
            delta_max = float(pol_row[1])
            mode_str = str(pol_row[2])
            if mode_str not in {"basic", "parallel", "rdp"}:
                raise DifferentialPrivacyError(f"Unsupported accounting_mode: {mode_str}")
            mode: AccountingMode = mode_str  # type: ignore[assignment]

            if mode == "parallel" and not partition_key.strip():
                raise DifferentialPrivacyError(
                    "Parallel accounting requires a non-empty partition_key."
                )

            nm = 0.0
            if mode == "rdp":
                if rdp_noise_multiplier is not None:
                    if rdp_noise_multiplier <= 0.0:
                        raise DifferentialPrivacyError("rdp_noise_multiplier must be > 0.")
                    nm = rdp_noise_multiplier
                else:
                    eff_delta = delta_debit if delta_debit > 0.0 else delta_max
                    nm = calibrate_analytic_gaussian_sigma(1.0, epsilon_debit, eff_delta)

            prior_rows = conn.execute(
                """
                SELECT partition_key, epsilon_debit, delta_debit, rdp_noise_multiplier
                FROM ledger_entries
                WHERE partnership_id = ? AND dataset_id = ?
                  AND period_window = ? AND status = 'APPROVED'
                ORDER BY seq ASC;
                """,
                (partnership_id, dataset_id, period_window),
            ).fetchall()

            proposed_eps, proposed_delta = self._compute_proposed_spend(
                mode=mode,
                prior_rows=prior_rows,
                epsilon_debit=epsilon_debit,
                delta_debit=delta_debit,
                partition_key=partition_key,
                noise_multiplier=nm,
                delta_max=delta_max,
            )

            last_row = conn.execute(
                "SELECT seq, entry_hash FROM ledger_entries ORDER BY seq DESC LIMIT 1;"
            ).fetchone()
            next_seq = 1 if last_row is None else int(last_row[0]) + 1
            prev_hash = _GENESIS_HASH if last_row is None else str(last_row[1])
            timestamp = datetime.now(UTC).isoformat()

            exhausted = proposed_eps > epsilon_max + 1e-12 or proposed_delta > delta_max + 1e-15
            status: Literal["APPROVED", "BLOCKED"] = "BLOCKED" if exhausted else "APPROVED"

            if exhausted:
                current_eps, current_delta = self._current_spend(mode, prior_rows, delta_max)
                rec_eps, rec_delta = current_eps, current_delta
            else:
                rec_eps, rec_delta = proposed_eps, proposed_delta

            entry_payload: dict[str, object] = {
                "seq": next_seq,
                "timestamp_utc": timestamp,
                "partnership_id": partnership_id,
                "dataset_id": dataset_id,
                "period_window": period_window,
                "partition_key": partition_key,
                "accounting_mode": mode,
                "epsilon_debit": epsilon_debit,
                "delta_debit": delta_debit,
                "rdp_noise_multiplier": nm,
                "cumulative_epsilon": rec_eps,
                "cumulative_delta": rec_delta,
                "status": status,
                "query_hash": query_hash,
            }
            entry_hash = _canonical_entry_hash(entry_payload, prev_hash)
            conn.execute(
                """
                INSERT INTO ledger_entries (
                    seq, timestamp_utc, partnership_id, dataset_id, period_window,
                    partition_key, accounting_mode, epsilon_debit, delta_debit,
                    rdp_noise_multiplier, cumulative_epsilon, cumulative_delta,
                    status, query_hash, prev_hash, entry_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    next_seq, timestamp, partnership_id, dataset_id, period_window,
                    partition_key, mode, epsilon_debit, delta_debit, nm,
                    rec_eps, rec_delta, status, query_hash, prev_hash, entry_hash,
                ),
            )
            conn.execute("COMMIT;")

            if exhausted:
                raise PrivacyBudgetExhaustedError(
                    requested_epsilon=proposed_eps,
                    remaining_epsilon=max(0.0, epsilon_max - rec_eps),
                    epsilon_max=epsilon_max,
                )

            return LedgerEntry(
                seq=next_seq, timestamp_utc=timestamp, partnership_id=partnership_id,
                dataset_id=dataset_id, period_window=period_window, partition_key=partition_key,
                accounting_mode=mode, epsilon_debit=epsilon_debit, delta_debit=delta_debit,
                rdp_noise_multiplier=nm, cumulative_epsilon=rec_eps, cumulative_delta=rec_delta,
                status=status, query_hash=query_hash, prev_hash=prev_hash, entry_hash=entry_hash,
            )
        except PrivacyBudgetExhaustedError:
            raise
        except Exception:
            conn.execute("ROLLBACK;")
            raise
        finally:
            conn.close()

    @staticmethod
    def _current_spend(
        mode: AccountingMode,
        prior_rows: list[tuple[object, ...]],
        delta_max: float,
    ) -> tuple[float, float]:
        if not prior_rows:
            return 0.0, 0.0
        if mode == "basic":
            return (
                sum(float(str(r[1])) for r in prior_rows),
                sum(float(str(r[2])) for r in prior_rows),
            )
        if mode == "parallel":
            by_part: dict[str, tuple[float, float]] = {}
            for row in prior_rows:
                pk = str(row[0])
                e0, d0 = by_part.get(pk, (0.0, 0.0))
                by_part[pk] = (e0 + float(str(row[1])), d0 + float(str(row[2])))
            return (
                max(v[0] for v in by_part.values()),
                max(v[1] for v in by_part.values()),
            )
        nms = [float(str(r[3])) for r in prior_rows]
        return _compute_rdp_epsilon(nms, delta_max), delta_max

    @staticmethod
    def _compute_proposed_spend(
        *,
        mode: AccountingMode,
        prior_rows: list[tuple[object, ...]],
        epsilon_debit: float,
        delta_debit: float,
        partition_key: str,
        noise_multiplier: float,
        delta_max: float,
    ) -> tuple[float, float]:
        extended = [
            *prior_rows,
            (partition_key, epsilon_debit, delta_debit, noise_multiplier),
        ]
        return PrivacyBudgetLedger._current_spend(mode, extended, delta_max)

    def get_status(
        self,
        partnership_id: str,
        dataset_id: str,
        period_window: str,
    ) -> BudgetStatus:
        """Return current cumulative privacy budget status for a partnership window."""
        conn = self._connect()
        try:
            pol_row = conn.execute(
                """
                SELECT epsilon_max, delta_max, accounting_mode
                FROM budget_policies
                WHERE partnership_id = ? AND dataset_id = ? AND period_window = ?;
                """,
                (partnership_id, dataset_id, period_window),
            ).fetchone()
            if pol_row is None:
                raise DifferentialPrivacyError("Budget policy not found.")
            epsilon_max = float(pol_row[0])
            delta_max = float(pol_row[1])
            mode: AccountingMode = str(pol_row[2])  # type: ignore[assignment]

            approved = conn.execute(
                """
                SELECT partition_key, epsilon_debit, delta_debit, rdp_noise_multiplier
                FROM ledger_entries
                WHERE partnership_id = ? AND dataset_id = ?
                  AND period_window = ? AND status = 'APPROVED'
                ORDER BY seq ASC;
                """,
                (partnership_id, dataset_id, period_window),
            ).fetchall()
            blocked_row = conn.execute(
                """
                SELECT COUNT(*) FROM ledger_entries
                WHERE partnership_id = ? AND dataset_id = ?
                  AND period_window = ? AND status = 'BLOCKED';
                """,
                (partnership_id, dataset_id, period_window),
            ).fetchone()
            spent_eps, spent_delta = self._current_spend(mode, approved, delta_max)
            return BudgetStatus(
                partnership_id=partnership_id,
                dataset_id=dataset_id,
                period_window=period_window,
                accounting_mode=mode,
                epsilon_max=epsilon_max,
                delta_max=delta_max,
                spent_epsilon=spent_eps,
                spent_delta=spent_delta,
                remaining_epsilon=max(0.0, epsilon_max - spent_eps),
                approved_count=len(approved),
                blocked_count=int(blocked_row[0]) if blocked_row else 0,
            )
        finally:
            conn.close()

    def verify_chain(self) -> LedgerVerificationResult:
        """Verify SHA-256 hash-chain continuity across every entry in the ledger."""
        conn = self._connect()
        try:
            rows = conn.execute(
                """
                SELECT seq, timestamp_utc, partnership_id, dataset_id, period_window,
                       partition_key, accounting_mode, epsilon_debit, delta_debit,
                       rdp_noise_multiplier, cumulative_epsilon, cumulative_delta,
                       status, query_hash, prev_hash, entry_hash
                FROM ledger_entries
                ORDER BY seq ASC;
                """
            ).fetchall()
        finally:
            conn.close()

        expected_prev = _GENESIS_HASH
        for idx, r in enumerate(rows, start=1):
            seq = int(r[0])
            if seq != idx:
                return LedgerVerificationResult(
                    False, len(rows), seq, "Non-contiguous sequence id."
                )
            if str(r[14]) != expected_prev:
                return LedgerVerificationResult(False, len(rows), seq, "prev_hash mismatch.")
            row_payload: dict[str, object] = {
                "seq": seq, "timestamp_utc": str(r[1]), "partnership_id": str(r[2]),
                "dataset_id": str(r[3]), "period_window": str(r[4]), "partition_key": str(r[5]),
                "accounting_mode": str(r[6]), "epsilon_debit": float(r[7]),
                "delta_debit": float(r[8]), "rdp_noise_multiplier": float(r[9]),
                "cumulative_epsilon": float(r[10]), "cumulative_delta": float(r[11]),
                "status": str(r[12]), "query_hash": str(r[13]),
            }
            expected_hash = _canonical_entry_hash(row_payload, str(r[14]))
            if str(r[15]) != expected_hash:
                return LedgerVerificationResult(False, len(rows), seq, "entry_hash mismatch.")
            expected_prev = str(r[15])

        return LedgerVerificationResult(True, len(rows), None, "Hash-chain valid.")

    def assert_chain_valid(self) -> None:
        """Raise LedgerIntegrityError if any tampering is detected in the hash-chain."""
        res = self.verify_chain()
        if not res.valid:
            raise LedgerIntegrityError(res.broken_seq or 0, res.detail)
