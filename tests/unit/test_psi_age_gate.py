"""Unit tests for EphemeralSaltedPsi and LGPD Art. 14 minor exclusion."""

from __future__ import annotations

import pytest

from pcr_kit.cleanroom import CleanRoomError, EphemeralSaltedPsi
from pcr_kit.shield import make_invalid_synthetic_cpf


def test_ephemeral_psi_is_session_scoped_and_wipes_on_exit() -> None:
    """Same CPF yields same token in session, distinct across sessions, and fails closed."""
    cpf = make_invalid_synthetic_cpf(7)
    with EphemeralSaltedPsi(session_id="sess-1") as psi1:
        tok_a = psi1.derive_token(cpf)
        tok_b = psi1.derive_token(cpf.replace(".", "").replace("-", ""))
        assert tok_a == tok_b
        assert len(tok_a) == 64

    with pytest.raises(CleanRoomError, match="closed"):
        psi1.derive_token(cpf)

    with EphemeralSaltedPsi(session_id="sess-2") as psi2:
        assert psi2.derive_token(cpf) != tok_a


def test_lgpd_art14_age_gate_excludes_minors_and_strips_raw_pii() -> None:
    """Minors (<18, is_minor=True, or invalid age) must be excluded before PSI linkage."""
    records: list[dict[str, object]] = [
        {"synthetic_cpf": make_invalid_synthetic_cpf(1), "age": 25, "is_minor": False, "r": "SP"},
        {"synthetic_cpf": make_invalid_synthetic_cpf(2), "age": 17, "is_minor": False, "r": "SP"},
        {"synthetic_cpf": make_invalid_synthetic_cpf(3), "age": 22, "is_minor": True, "r": "RJ"},
        {"synthetic_cpf": make_invalid_synthetic_cpf(4), "age": None, "is_minor": False, "r": "MG"},
        {"synthetic_cpf": make_invalid_synthetic_cpf(5), "age": True, "is_minor": False, "r": "BA"},
    ]
    with EphemeralSaltedPsi() as psi:
        cleaned, receipt = psi.sanitize_and_tokenize(
            records,
            blocked_pii_columns=("synthetic_cpf", "cpf", "email"),
        )

    assert receipt.total_input == 5
    assert receipt.accepted_records == 1
    assert receipt.excluded_minor_records == 4
    assert len(cleaned) == 1
    assert set(cleaned[0].keys()) == {"psi_token", "r"}
