"""Adversarial tests for SQLite WAL PrivacyBudgetLedger (Basic/Parallel/RDP + Hash-Chain)."""

from __future__ import annotations

import sqlite3
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from pcr_kit.dp import (
    LedgerIntegrityError,
    PrivacyBudgetExhaustedError,
    PrivacyBudgetLedger,
)
from pcr_kit.shield import ClientPathShield, ClientPathShieldError


def _make_ledger(tmp_path: Path, name: str = "ledger.db") -> PrivacyBudgetLedger:
    repo_root = tmp_path / "public_repo"
    repo_root.mkdir(exist_ok=True)
    shield = ClientPathShield(repo_root=repo_root, local_state_dir=tmp_path / "pcr_state")
    return PrivacyBudgetLedger(shield, filename=name)


def test_ledger_blocks_repo_path_and_enforces_basic_exhaustion(tmp_path: Path) -> None:
    """Ledger must obey ClientPathShield and log BLOCKED entry on budget exhaustion."""
    repo_root = tmp_path / "public_repo"
    repo_root.mkdir()
    shield = ClientPathShield(repo_root=repo_root, local_state_dir=tmp_path / "pcr_state")

    with pytest.raises(ClientPathShieldError):
        PrivacyBudgetLedger(shield, custom_path=repo_root / "forbidden.db")

    ledger = PrivacyBudgetLedger(shield, filename="basic.db")
    ledger.register_policy("p1", "d1", "2026-12", epsilon_max=1.0, delta_max=1e-5)

    e1 = ledger.debit("p1", "d1", "2026-12", epsilon_debit=0.6, query_hash="q1")
    assert e1.status == "APPROVED"

    with pytest.raises(PrivacyBudgetExhaustedError):
        ledger.debit("p1", "d1", "2026-12", epsilon_debit=0.5, query_hash="q2")

    status = ledger.get_status("p1", "d1", "2026-12")
    assert status.approved_count == 1
    assert status.blocked_count == 1
    assert status.spent_epsilon == pytest.approx(0.6)
    ledger.assert_chain_valid()


def test_parallel_and_rdp_composition_modes(tmp_path: Path) -> None:
    """Parallel composition takes max across partitions; RDP tightly composes Gaussian runs."""
    ledger = _make_ledger(tmp_path, "modes.db")
    ledger.register_policy(
        "p_par", "d1", "2026-12", epsilon_max=1.0, delta_max=1e-5, accounting_mode="parallel"
    )
    ledger.debit("p_par", "d1", "2026-12", epsilon_debit=0.8, partition_key="uf=SP")
    ledger.debit("p_par", "d1", "2026-12", epsilon_debit=0.8, partition_key="uf=AM")
    st_par = ledger.get_status("p_par", "d1", "2026-12")
    assert st_par.spent_epsilon == pytest.approx(0.8)

    ledger.register_policy(
        "p_rdp", "d1", "2026-12", epsilon_max=2.5, delta_max=1e-5, accounting_mode="rdp"
    )
    for idx in range(4):
        ledger.debit(
            "p_rdp",
            "d1",
            "2026-12",
            epsilon_debit=0.5,
            delta_debit=1e-5,
            rdp_noise_multiplier=6.0,
            query_hash=f"rdp_{idx}",
        )
    st_rdp = ledger.get_status("p_rdp", "d1", "2026-12")
    assert st_rdp.approved_count == 4
    assert st_rdp.spent_epsilon < 2.5
    ledger.assert_chain_valid()


def test_concurrent_wal_debits_never_overspend_budget(tmp_path: Path) -> None:
    """Concurrent BEGIN IMMEDIATE debits must never exceed epsilon_max."""
    ledger = _make_ledger(tmp_path, "race.db")
    ledger.register_policy("p_race", "d1", "2026-12", epsilon_max=1.0, delta_max=1e-5)

    def try_debit(idx: int) -> bool:
        try:
            ledger.debit("p_race", "d1", "2026-12", epsilon_debit=0.3, query_hash=f"t{idx}")
            return True
        except PrivacyBudgetExhaustedError:
            return False

    with ThreadPoolExecutor(max_workers=10) as pool:
        outcomes = list(pool.map(try_debit, range(10)))

    assert sum(1 for ok in outcomes if ok) == 3
    st = ledger.get_status("p_race", "d1", "2026-12")
    assert st.spent_epsilon <= 1.0 + 1e-9
    assert st.approved_count == 3
    assert st.blocked_count == 7
    ledger.assert_chain_valid()


def test_tampering_breaks_hash_chain_verification(tmp_path: Path) -> None:
    """Mutating a ledger row directly in SQLite must fail SHA-256 hash-chain verification."""
    ledger = _make_ledger(tmp_path, "tamper.db")
    ledger.register_policy("p_tamper", "d1", "2026-12", epsilon_max=2.0, delta_max=1e-5)
    ledger.debit("p_tamper", "d1", "2026-12", epsilon_debit=0.4, query_hash="q1")
    ledger.debit("p_tamper", "d1", "2026-12", epsilon_debit=0.4, query_hash="q2")
    ledger.assert_chain_valid()

    conn = sqlite3.connect(str(ledger.db_path))
    conn.execute("UPDATE ledger_entries SET epsilon_debit = 0.01 WHERE seq = 1;")
    conn.commit()
    conn.close()

    res = ledger.verify_chain()
    assert res.valid is False
    assert res.broken_seq == 1
    with pytest.raises(LedgerIntegrityError):
        ledger.assert_chain_valid()
