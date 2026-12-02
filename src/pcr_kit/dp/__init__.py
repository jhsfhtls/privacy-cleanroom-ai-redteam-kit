"""Bounded Differential Privacy mechanisms and SQLite WAL PrivacyBudgetLedger."""

from __future__ import annotations

from pcr_kit.dp.clipper import (
    ClampedAggregate,
    SensitivityClipper,
    SensitivitySpec,
    require_bounded_metric,
)
from pcr_kit.dp.exceptions import (
    DifferentialPrivacyError,
    LedgerIntegrityError,
    PrivacyBudgetExhaustedError,
    UnboundedSensitivityError,
)
from pcr_kit.dp.ledger import (
    AccountingMode,
    BudgetStatus,
    LedgerEntry,
    LedgerVerificationResult,
    PrivacyBudgetLedger,
)
from pcr_kit.dp.mechanisms import (
    AnalyticGaussianMechanism,
    DpNumericResult,
    LaplaceMechanism,
    calibrate_analytic_gaussian_sigma,
    release_noisy_average,
)

__all__ = [
    "AccountingMode",
    "AnalyticGaussianMechanism",
    "BudgetStatus",
    "ClampedAggregate",
    "DifferentialPrivacyError",
    "DpNumericResult",
    "LaplaceMechanism",
    "LedgerEntry",
    "LedgerIntegrityError",
    "LedgerVerificationResult",
    "PrivacyBudgetExhaustedError",
    "PrivacyBudgetLedger",
    "SensitivityClipper",
    "SensitivitySpec",
    "UnboundedSensitivityError",
    "calibrate_analytic_gaussian_sigma",
    "release_noisy_average",
    "require_bounded_metric",
]
