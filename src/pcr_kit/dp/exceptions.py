"""Differential Privacy exceptions for unbounded sensitivity, budget, and ledger integrity."""

from __future__ import annotations


class DifferentialPrivacyError(Exception):
    """Base exception for Differential Privacy mechanisms and budget accounting."""


class UnboundedSensitivityError(DifferentialPrivacyError):
    """Raised when metric clipping bounds [L, U] or entity cap M are missing or invalid."""


class PrivacyBudgetExhaustedError(DifferentialPrivacyError):
    """Raised before execution when a query violates the remaining (epsilon, delta) budget."""

    def __init__(
        self,
        requested_epsilon: float,
        remaining_epsilon: float,
        epsilon_max: float,
    ) -> None:
        self.requested_epsilon = requested_epsilon
        self.remaining_epsilon = remaining_epsilon
        self.epsilon_max = epsilon_max
        super().__init__(
            f"Privacy budget exhausted: requested={requested_epsilon:.6f}, "
            f"remaining={remaining_epsilon:.6f}, max={epsilon_max:.6f}"
        )


class LedgerIntegrityError(DifferentialPrivacyError):
    """Raised when SHA-256 hash-chain verification detects ledger tampering."""

    def __init__(self, broken_seq: int, detail: str) -> None:
        self.broken_seq = broken_seq
        self.detail = detail
        super().__init__(f"Ledger hash-chain broken at seq={broken_seq}: {detail}")
