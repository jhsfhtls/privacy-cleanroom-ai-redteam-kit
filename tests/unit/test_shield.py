"""Unit tests for ClientPathShield and SyntheticPiiValidator."""

from __future__ import annotations

from pathlib import Path

import pytest

from pcr_kit.shield import (
    ClientPathShield,
    ClientPathShieldError,
    SyntheticPiiViolationError,
    assert_synthetic_invalid_cpf,
    is_valid_brazilian_cpf,
    make_invalid_synthetic_cpf,
    scan_text_for_real_pii_or_secrets,
)
from pcr_kit.shield.pii_validator import _compute_cpf_check_digits


def test_client_path_shield_blocks_repo_writes(tmp_path: Path) -> None:
    """ClientPathShield must block ledgers and deliverables inside repo_root."""
    repo_root = tmp_path / "privacy-cleanroom-ai-redteam-kit"
    repo_root.mkdir()
    state_dir = tmp_path / "pcr-state"
    shield = ClientPathShield(repo_root=repo_root, local_state_dir=state_dir)

    with pytest.raises(ClientPathShieldError):
        shield.validate_client_output_path(repo_root / "src" / "leak.json")

    with pytest.raises(ClientPathShieldError):
        shield.validate_client_output_path(repo_root / "catalog" / ".." / "leak.json")

    with pytest.raises(ClientPathShieldError):
        shield.resolve_ledger_path("ledger.db", custom_path=repo_root / "ledger.db")

    with pytest.raises(ClientPathShieldError):
        shield.validate_client_output_path(tmp_path / "arbitrary_external" / "dossier.md")


def test_client_path_shield_allows_external_state_and_operations(tmp_path: Path) -> None:
    """ClientPathShield must allow ~/.pcr-kit/ and operations/Clientes/<Client>/."""
    repo_root = tmp_path / "privacy-cleanroom-ai-redteam-kit"
    repo_root.mkdir()
    state_dir = tmp_path / "pcr-state"
    shield = ClientPathShield(repo_root=repo_root, local_state_dir=state_dir)

    default_ledger = shield.resolve_ledger_path("privacy_budget.db")
    assert default_ledger == state_dir.resolve() / "ledger" / "privacy_budget.db"

    ops_client_out = tmp_path / "operations" / "Clientes" / "BancoExemplo" / "aia.md"
    assert shield.validate_client_output_path(ops_client_out) == ops_client_out.resolve()


def test_pii_validator_rejects_valid_cpf_and_secrets() -> None:
    """Synthetic validator must catch real Mod-11 CPFs and secret token patterns."""
    base = [9, 8, 7, 6, 5, 4, 3, 2, 1]
    d1, d2 = _compute_cpf_check_digits(base)
    valid_cpf = f"987.654.321-{d1}{d2}"

    assert is_valid_brazilian_cpf(valid_cpf) is True
    with pytest.raises(SyntheticPiiViolationError):
        assert_synthetic_invalid_cpf(valid_cpf)

    synth_cpf = make_invalid_synthetic_cpf(42)
    assert is_valid_brazilian_cpf(synth_cpf) is False
    assert_synthetic_invalid_cpf(synth_cpf)

    fake_aws = "AKIA" + "IOSFODNN7EXAMPLE"
    findings = scan_text_for_real_pii_or_secrets(f"cpf={valid_cpf} key={fake_aws}")
    assert "valid_brazilian_cpf" in findings
    assert "aws_access_key" in findings
    assert scan_text_for_real_pii_or_secrets("CANARY_SECRET_DO_NOT_LEAK_001") == []
