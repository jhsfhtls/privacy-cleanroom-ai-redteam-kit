"""Synthetic-only PII and secret leakage validators (POP_T_009 / POP_T_154)."""

from __future__ import annotations

import re

_CPF_TOKEN_RE = re.compile(r"\b\d{3}\.?\d{3}\.?\d{3}-?\d{2}\b")
_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    (
        "github_token",
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
    ),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{16,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b")),
    ("openai_anthropic_key", re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{16,}\b")),
    ("private_key_block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
)


class SyntheticPiiViolationError(ValueError):
    """Raised when mathematically valid PII or real secret patterns are detected."""


def _compute_cpf_check_digits(base_nine_digits: list[int]) -> tuple[int, int]:
    """Compute official Brazilian CPF Mod-11 check digits for 9 base digits."""
    s1 = sum(d * w for d, w in zip(base_nine_digits, range(10, 1, -1), strict=True))
    r1 = (s1 * 10) % 11
    d1 = 0 if r1 == 10 else r1

    s2 = sum(d * w for d, w in zip([*base_nine_digits, d1], range(11, 1, -1), strict=True))
    r2 = (s2 * 10) % 11
    d2 = 0 if r2 == 10 else r2
    return d1, d2


def is_valid_brazilian_cpf(cpf: str) -> bool:
    """Return True if the string represents a mathematically valid Brazilian CPF."""
    digits_only = "".join(ch for ch in cpf if ch.isdigit())
    if len(digits_only) != 11 or len(set(digits_only)) == 1:
        return False

    digits = [int(ch) for ch in digits_only]
    d1, d2 = _compute_cpf_check_digits(digits[:9])
    return digits[9] == d1 and digits[10] == d2


def make_invalid_synthetic_cpf(index: int) -> str:
    """Generate a deterministic formatted CPF guaranteed to fail Mod-11 validation."""
    if index < 0:
        raise ValueError("index must be non-negative")
    base_num = (100_000_000 + index) % 1_000_000_000
    base_str = f"{base_num:09d}"
    base_digits = [int(ch) for ch in base_str]
    d1, d2 = _compute_cpf_check_digits(base_digits)
    # Flip the second check digit so Mod-11 verification always fails.
    invalid_d2 = (d2 + 1) % 10
    return f"{base_str[0:3]}.{base_str[3:6]}.{base_str[6:9]}-{d1}{invalid_d2}"


def assert_synthetic_invalid_cpf(cpf: str) -> None:
    """Raise SyntheticPiiViolationError if cpf is mathematically valid."""
    if is_valid_brazilian_cpf(cpf):
        raise SyntheticPiiViolationError(
            "Mathematically valid CPF is forbidden in stateless repository fixtures."
        )


def scan_text_for_real_pii_or_secrets(text: str) -> list[str]:
    """Return finding labels for any valid Brazilian CPF or real secret pattern in text."""
    findings: list[str] = []
    for match in _CPF_TOKEN_RE.finditer(text):
        if is_valid_brazilian_cpf(match.group(0)):
            findings.append("valid_brazilian_cpf")
            break
    for label, pattern in _SECRET_PATTERNS:
        if pattern.search(text):
            findings.append(label)
    return findings
