"""Data Clean Room engine: ephemeral salted PSI, AST firewall, DuckDB RO, and anti-diff."""

from __future__ import annotations

from pcr_kit.cleanroom.anti_differencing import (
    AntiDifferencingGuard,
    compute_cohort_set_hash,
    derive_cohort_noise_seed,
)
from pcr_kit.cleanroom.exceptions import (
    CleanRoomError,
    CleanRoomPolicyViolationError,
    DifferencingAttackDetectedError,
)
from pcr_kit.cleanroom.executor import CleanRoomQueryResult, HardenedDuckDbCleanRoom
from pcr_kit.cleanroom.firewall import CleanRoomSqlFirewall, ValidatedQuery
from pcr_kit.cleanroom.psi import EphemeralSaltedPsi, PsiIngestionReceipt

__all__ = [
    "AntiDifferencingGuard",
    "CleanRoomError",
    "CleanRoomPolicyViolationError",
    "CleanRoomQueryResult",
    "CleanRoomSqlFirewall",
    "DifferencingAttackDetectedError",
    "EphemeralSaltedPsi",
    "HardenedDuckDbCleanRoom",
    "PsiIngestionReceipt",
    "ValidatedQuery",
    "compute_cohort_set_hash",
    "derive_cohort_noise_seed",
]
