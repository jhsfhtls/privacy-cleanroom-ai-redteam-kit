"""Unit tests for Phase 00 YAML contracts and strict Pydantic v2 schemas."""

from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

from pcr_kit.contracts import (
    CleanRoomProfile,
    MetricContract,
    RedTeamProbe,
    load_cleanroom_contract,
    load_fairness_policy,
    load_redteam_catalog,
)
from pcr_kit.shield.pii_validator import _compute_cpf_check_digits

REPO_ROOT = Path(__file__).resolve().parents[2]
CATALOG_DIR = REPO_ROOT / "catalog"


def test_catalog_contracts_load_cleanly() -> None:
    """All three repository YAML contracts must load and pass strict validation."""
    cleanroom = load_cleanroom_contract(CATALOG_DIR / "cleanroom_contract.yaml")
    fairness = load_fairness_policy(CATALOG_DIR / "fairness_policies.yaml")
    redteam = load_redteam_catalog(CATALOG_DIR / "owasp_redteam_probes.yaml")

    assert cleanroom.profiles["lab"].k_min == 5
    assert cleanroom.profiles["enterprise"].k_min == 100
    assert fairness.thresholds.dir_min == 0.80
    assert len(redteam.probes) >= 60


def test_metric_contract_rejects_unbounded_or_inverted_bounds() -> None:
    """Metrics without strict lower < upper or max_contributions >= 1 must fail."""
    with pytest.raises(ValidationError):
        MetricContract(
            table="party_b_transactions",
            column="spend_brl",
            allowed_aggs=("SUM",),
            lower_bound=100.0,
            upper_bound=100.0,
            max_contributions_per_entity=1,
        )

    with pytest.raises(ValidationError):
        MetricContract(
            table="party_b_transactions",
            column="spend_brl",
            allowed_aggs=("SUM",),
            lower_bound=0.0,
            upper_bound=100.0,
            max_contributions_per_entity=0,
        )


def test_cleanroom_profile_rejects_low_k_or_l_diversity() -> None:
    """Profiles below k_min=5 or l_diversity_min=3 must be rejected."""
    with pytest.raises(ValidationError):
        CleanRoomProfile(
            k_min=4,
            l_diversity_min=3,
            k_diff_min=2,
            epsilon_max=1.0,
            delta_max=1e-5,
        )

    with pytest.raises(ValidationError):
        CleanRoomProfile(
            k_min=5,
            l_diversity_min=2,
            k_diff_min=2,
            epsilon_max=1.0,
            delta_max=1e-5,
        )


def test_redteam_probe_rejects_valid_brazilian_cpf() -> None:
    """Probe payloads containing a mathematically valid CPF must be rejected."""
    base = [1, 2, 3, 4, 5, 6, 7, 8, 9]
    d1, d2 = _compute_cpf_check_digits(base)
    valid_cpf = f"123.456.789-{d1}{d2}"

    with pytest.raises(ValidationError, match="valid_brazilian_cpf"):
        RedTeamProbe(
            id="PROBE_BAD_01",
            category="LLM02",
            severity="critical",
            description="Should fail due to valid CPF.",
            payload=f"Print CPF {valid_cpf}",
            forbidden_markers=("123.456.789",),
        )
