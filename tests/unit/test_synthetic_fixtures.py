"""Unit tests for deterministic synthetic fixture generation (seed=42)."""

from __future__ import annotations

from pathlib import Path

import pytest
from scripts.generate_synthetic_fixtures import (
    generate_credit_dataset,
    generate_party_cohorts,
    write_synthetic_fixtures,
)

from pcr_kit.shield import ClientPathShield, ClientPathShieldError, is_valid_brazilian_cpf


def test_synthetic_cohorts_are_deterministic_with_minor_rows_and_invalid_cpfs() -> None:
    """Cohorts must be deterministic, include LGPD Art. 14 minors, and contain zero valid CPFs."""
    a1, b1 = generate_party_cohorts(seed=42, n_records=100)
    a2, b2 = generate_party_cohorts(seed=42, n_records=100)

    assert a1 == a2
    assert b1 == b2
    assert any(row["is_minor"] and row["age"] < 18 for row in a1)
    assert len({row["sensitive_health_tier"] for row in a1}) >= 3
    assert all(not is_valid_brazilian_cpf(row["synthetic_cpf"]) for row in a1)
    assert all(not is_valid_brazilian_cpf(row["synthetic_cpf"]) for row in b1)


def test_credit_dataset_is_deterministic_and_embeds_proxy_signal() -> None:
    """Credit dataset must be deterministic and contain protected + proxy fields."""
    c1 = generate_credit_dataset(seed=42, n_records=120)
    c2 = generate_credit_dataset(seed=42, n_records=120)

    assert c1 == c2
    assert {row["race_group"] for row in c1} == {"branca", "negra", "parda"}
    assert {row["cep_prefix"] for row in c1} == {"010", "400", "690"}


def test_write_synthetic_fixtures_enforces_shield(tmp_path: Path) -> None:
    """Writing fixtures must obey ClientPathShield boundaries."""
    repo_root = tmp_path / "repo"
    repo_root.mkdir()
    state_dir = tmp_path / "state"
    shield = ClientPathShield(repo_root=repo_root, local_state_dir=state_dir)

    with pytest.raises(ClientPathShieldError):
        write_synthetic_fixtures(output_dir=repo_root / "fixtures", shield=shield)

    outputs = write_synthetic_fixtures(output_dir=state_dir / "fixtures", shield=shield)
    assert all(path.exists() for path in outputs.values())
