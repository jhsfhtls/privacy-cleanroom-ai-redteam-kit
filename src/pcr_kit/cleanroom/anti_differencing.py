"""Anti-differencing guard and deterministic cohort-keyed noise seeding."""

from __future__ import annotations

import hashlib
import hmac

from pcr_kit.cleanroom.exceptions import DifferencingAttackDetectedError


def compute_cohort_set_hash(cohort_tokens: frozenset[str]) -> str:
    """Compute canonical SHA-256 hash over a sorted cohort of psi_tokens."""
    canonical = "\n".join(sorted(cohort_tokens)).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def derive_cohort_noise_seed(
    partnership_noise_key: bytes,
    cohort_set_hash: str,
    metric_id: str,
) -> bytes:
    """Derive deterministic HMAC-SHA256 seed bound to the exact cohort set and metric."""
    msg = f"{cohort_set_hash}||{metric_id}".encode()
    return hmac.new(partnership_noise_key, msg, hashlib.sha256).digest()


class AntiDifferencingGuard:
    """Detects adjacent cohort subtraction attacks (|S1 ^ S2| < k_diff_min)."""

    def __init__(self) -> None:
        self._history: dict[str, list[frozenset[str]]] = {}

    def check_and_register(
        self,
        partnership_id: str,
        cohort_tokens: frozenset[str],
        k_diff_min: int,
    ) -> str:
        """Verify cohort does not enable differencing against prior partnership queries."""
        prior_sets = self._history.setdefault(partnership_id, [])
        for prev in prior_sets:
            diff_size = len(cohort_tokens ^ prev)
            if 0 < diff_size < k_diff_min:
                raise DifferencingAttackDetectedError(
                    symmetric_diff_size=diff_size,
                    k_diff_min=k_diff_min,
                )

        if cohort_tokens not in prior_sets:
            prior_sets.append(cohort_tokens)
        return compute_cohort_set_hash(cohort_tokens)
