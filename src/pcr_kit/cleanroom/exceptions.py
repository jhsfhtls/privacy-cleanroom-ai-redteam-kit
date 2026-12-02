"""Clean Room exceptions for policy violations and differencing attacks."""

from __future__ import annotations


class CleanRoomError(Exception):
    """Base exception for Data Clean Room operations."""


class CleanRoomPolicyViolationError(CleanRoomError):
    """Raised when an untrusted SQL query violates AST or contract policies."""

    def __init__(self, rule_id: str, detail: str) -> None:
        self.rule_id = rule_id
        self.detail = detail
        super().__init__(f"[{rule_id}] {detail}")


class DifferencingAttackDetectedError(CleanRoomError):
    """Raised when adjacent cohort queries threaten individual reconstruction."""

    def __init__(self, symmetric_diff_size: int, k_diff_min: int) -> None:
        self.symmetric_diff_size = symmetric_diff_size
        self.k_diff_min = k_diff_min
        super().__init__(
            "Differencing attack detected: "
            f"|S1 ^ S2|={symmetric_diff_size} < k_diff_min={k_diff_min}"
        )
