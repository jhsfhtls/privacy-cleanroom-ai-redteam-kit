"""Repository isolation and anti-PII/secret shielding utilities (POP_T_154)."""

from __future__ import annotations

from pcr_kit.shield.path_shield import ClientPathShield, ClientPathShieldError
from pcr_kit.shield.pii_validator import (
    SyntheticPiiViolationError,
    assert_synthetic_invalid_cpf,
    is_valid_brazilian_cpf,
    make_invalid_synthetic_cpf,
    scan_text_for_real_pii_or_secrets,
)

__all__ = [
    "ClientPathShield",
    "ClientPathShieldError",
    "SyntheticPiiViolationError",
    "assert_synthetic_invalid_cpf",
    "is_valid_brazilian_cpf",
    "make_invalid_synthetic_cpf",
    "scan_text_for_real_pii_or_secrets",
]
