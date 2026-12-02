"""Adversarial tests for HardenedDuckDbCleanRoom k/l suppression and anti-differencing."""

from __future__ import annotations

from pathlib import Path

import pytest
from scripts.generate_synthetic_fixtures import generate_party_cohorts

from pcr_kit.cleanroom import (
    DifferencingAttackDetectedError,
    EphemeralSaltedPsi,
    HardenedDuckDbCleanRoom,
    derive_cohort_noise_seed,
)
from pcr_kit.contracts import load_cleanroom_contract

CONTRACT_PATH = Path(__file__).resolve().parents[2] / "catalog" / "cleanroom_contract.yaml"


def _build_tokenized_cohorts(
    n_records: int = 120,
    force_low_diversity_region: str | None = None,
) -> tuple[list[dict[str, object]], list[dict[str, object]]]:
    raw_a, raw_b = generate_party_cohorts(seed=42, n_records=n_records)
    if force_low_diversity_region is not None:
        for row in raw_a:
            if row["region"] == force_low_diversity_region:
                row["sensitive_health_tier"] = "tier_a"

    contract = load_cleanroom_contract(CONTRACT_PATH)
    with EphemeralSaltedPsi(session_id="test-session") as psi:
        tok_a, _ = psi.sanitize_and_tokenize(
            raw_a,
            blocked_pii_columns=contract.blocked_pii_columns,
        )
        tok_b, _ = psi.sanitize_and_tokenize(
            raw_b,
            blocked_pii_columns=contract.blocked_pii_columns,
        )
    return tok_a, tok_b


def test_cleanroom_enforces_k_anonymity_and_l_diversity() -> None:
    """Enterprise k=100 suppresses smaller regions; lab k=5 enforces l-diversity>=3."""
    contract = load_cleanroom_contract(CONTRACT_PATH)
    tok_a, tok_b = _build_tokenized_cohorts(n_records=120, force_low_diversity_region="MG")

    sql = (
        "SELECT a.region, COUNT(DISTINCT a.psi_token) AS users, SUM(b.spend_brl) AS spend "
        "FROM party_a_customers a "
        "JOIN party_b_transactions b ON a.psi_token = b.psi_token "
        "GROUP BY a.region"
    )

    with HardenedDuckDbCleanRoom(contract, tok_a, tok_b, profile="enterprise") as ent_room:
        ent_res = ent_room.execute_query(sql, partnership_id="p_ent")
        assert len(ent_res.rows) == 0
        assert ent_res.suppressed_k_cells == 4

    with HardenedDuckDbCleanRoom(contract, tok_a, tok_b, profile="lab") as lab_room:
        lab_res = lab_room.execute_query(sql, partnership_id="p_lab")
        returned_regions = {r["region"] for r in lab_res.rows}
        assert "MG" not in returned_regions
        assert lab_res.suppressed_l_cells >= 1
        assert returned_regions == {"SP", "RJ"}


def test_anti_differencing_blocks_s1_minus_s2_and_allows_exact_replay() -> None:
    """Subtracting one cohort from an overlapping cohort (|S1 ^ S2| < k_diff_min) must fail."""
    contract = load_cleanroom_contract(CONTRACT_PATH)
    tok_a, tok_b = _build_tokenized_cohorts(n_records=240)

    # First query: all SP users (segments: retail, prime, sme).
    q_all_sp = (
        "SELECT a.region, COUNT(DISTINCT a.psi_token) AS users "
        "FROM party_a_customers a "
        "WHERE a.region = 'SP' "
        "GROUP BY a.region"
    )
    # Remove a tiny 2-person subset by forcing only 2 users in SP to have channel='app' vs 'branch'.
    # Inject 2 extra SP users in tok_a? Easier: flip one segment in a 2nd cohort where diff = 1.
    tok_a_sp_only = [r for r in tok_a if r["region"] == "SP"]
    # Ensure one SP record has segment='sme' and all others have segment='retail' except 1.
    for idx, row in enumerate(tok_a_sp_only):
        row["segment"] = "sme" if idx == 0 else "retail"

    q_retail_only = (
        "SELECT a.region, COUNT(DISTINCT a.psi_token) AS users "
        "FROM party_a_customers a "
        "WHERE a.region = 'SP' AND a.segment = 'retail' "
        "GROUP BY a.region"
    )

    with HardenedDuckDbCleanRoom(contract, tok_a_sp_only, tok_b, profile="lab") as room:
        res1 = room.execute_query(q_all_sp, partnership_id="p_diff")
        assert len(res1.rows) == 1
        res_replay = room.execute_query(q_all_sp, partnership_id="p_diff")
        assert res_replay.cohort_hashes == res1.cohort_hashes

        seed_1 = derive_cohort_noise_seed(b"partner-key", res1.cohort_hashes[0], "spend_brl")
        seed_2 = derive_cohort_noise_seed(b"partner-key", res_replay.cohort_hashes[0], "spend_brl")
        assert seed_1 == seed_2

        with pytest.raises(DifferencingAttackDetectedError) as exc_info:
            room.execute_query(q_retail_only, partnership_id="p_diff")
        assert exc_info.value.symmetric_diff_size == 1
