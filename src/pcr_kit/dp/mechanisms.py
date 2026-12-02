"""CSPRNG Differential Privacy mechanisms (Laplace, Analytic Gaussian, Noisy Average)."""

from __future__ import annotations

import hashlib
import math
import random
import secrets
from collections.abc import Callable
from dataclasses import dataclass
from typing import Literal

from pcr_kit.dp.clipper import ClampedAggregate, SensitivitySpec
from pcr_kit.dp.exceptions import DifferentialPrivacyError

_CSPRNG = secrets.SystemRandom()


@dataclass(frozen=True, slots=True)
class DpNumericResult:
    """Auditable differentially private release with test-mode safety flags."""

    value: float
    mechanism: Literal["laplace", "analytic_gaussian", "noisy_average"]
    epsilon: float
    delta: float
    sensitivity: float
    scale: float
    deterministic_test_unsafe_for_production: bool
    headers: dict[str, str]


class _UniformStream:
    """Tail-safe 53-bit uniform sampler strictly in (0, 1)."""

    def __init__(
        self,
        *,
        deterministic_test: bool,
        test_seed: int | None,
        cohort_noise_seed: bytes | None,
    ) -> None:
        if not deterministic_test and test_seed is not None:
            raise DifferentialPrivacyError(
                "Fixed test_seed is forbidden unless deterministic_test=True is explicitly set."
            )
        self._deterministic_test = deterministic_test
        self._rng = random.Random(test_seed) if deterministic_test else None
        self._cohort_seed = cohort_noise_seed
        self._counter = 0

    def next_unit(self) -> float:
        """Draw a uniform float strictly inside (0, 1) avoiding IEEE-754 log(0) edge cases."""
        if self._cohort_seed is not None:
            digest = hashlib.sha256(
                self._cohort_seed + self._counter.to_bytes(4, "big")
            ).digest()
            self._counter += 1
            bits53 = int.from_bytes(digest[:8], "big") >> 11
        elif self._rng is not None:
            bits53 = self._rng.getrandbits(53)
        else:
            bits53 = _CSPRNG.getrandbits(53)
        return (bits53 + 0.5) / float(1 << 53)


def _std_normal_cdf(t: float) -> float:
    return 0.5 * math.erfc(-t / math.sqrt(2.0))


def calibrate_analytic_gaussian_sigma(
    sensitivity: float,
    epsilon: float,
    delta: float,
) -> float:
    """Calibrate exact sigma via Balle & Wang (2018) Analytic Gaussian Mechanism."""
    if sensitivity <= 0.0:
        raise DifferentialPrivacyError("Sensitivity must be strictly positive.")
    if epsilon <= 0.0:
        raise DifferentialPrivacyError("Epsilon must be strictly positive.")
    if not (0.0 < delta < 1.0):
        raise DifferentialPrivacyError("Delta must lie strictly in (0, 1).")

    def delta_at(sigma: float) -> float:
        a = sensitivity / (2.0 * sigma)
        b = (epsilon * sigma) / sensitivity
        return _std_normal_cdf(a - b) - math.exp(epsilon) * _std_normal_cdf(-a - b)

    lo = 1e-6
    hi = max(1.0, sensitivity / epsilon)
    while delta_at(hi) > delta:
        hi *= 2.0
        if hi > 1e12:
            raise DifferentialPrivacyError("Failed to bracket Analytic Gaussian sigma.")

    for _ in range(90):
        mid = 0.5 * (lo + hi)
        if delta_at(mid) <= delta:
            hi = mid
        else:
            lo = mid
    return hi


def _build_sampler(
    deterministic_test: bool,
    test_seed: int | None,
    cohort_noise_seed: bytes | None,
) -> tuple[Callable[[], float], dict[str, str]]:
    stream = _UniformStream(
        deterministic_test=deterministic_test,
        test_seed=test_seed,
        cohort_noise_seed=cohort_noise_seed,
    )
    headers = (
        {"X-PCR-Deterministic-Test-Unsafe": "true"} if deterministic_test else {}
    )
    return stream.next_unit, headers


class LaplaceMechanism:
    """Pure epsilon-DP Laplace mechanism using OS CSPRNG by default."""

    @staticmethod
    def release(
        true_value: float,
        sensitivity: float,
        epsilon: float,
        *,
        deterministic_test: bool = False,
        test_seed: int | None = None,
        cohort_noise_seed: bytes | None = None,
    ) -> DpNumericResult:
        """Add Laplace(sensitivity / epsilon) noise to a bounded true_value."""
        if sensitivity <= 0.0 or epsilon <= 0.0:
            raise DifferentialPrivacyError("Sensitivity and epsilon must be strictly positive.")
        next_u, headers = _build_sampler(deterministic_test, test_seed, cohort_noise_seed)
        scale = sensitivity / epsilon
        u = next_u() - 0.5
        noise = -scale * math.copysign(1.0, u) * math.log(1.0 - 2.0 * abs(u))
        return DpNumericResult(
            value=true_value + noise,
            mechanism="laplace",
            epsilon=epsilon,
            delta=0.0,
            sensitivity=sensitivity,
            scale=scale,
            deterministic_test_unsafe_for_production=deterministic_test,
            headers=headers,
        )


class AnalyticGaussianMechanism:
    """(epsilon, delta)-DP Analytic Gaussian mechanism (Balle & Wang, 2018)."""

    @staticmethod
    def release(
        true_value: float,
        sensitivity: float,
        epsilon: float,
        delta: float,
        *,
        deterministic_test: bool = False,
        test_seed: int | None = None,
        cohort_noise_seed: bytes | None = None,
    ) -> DpNumericResult:
        """Add calibrated Gaussian noise satisfying (epsilon, delta)-DP."""
        sigma = calibrate_analytic_gaussian_sigma(sensitivity, epsilon, delta)
        next_u, headers = _build_sampler(deterministic_test, test_seed, cohort_noise_seed)
        u1 = next_u()
        u2 = next_u()
        z = math.sqrt(-2.0 * math.log(u1)) * math.cos(2.0 * math.pi * u2)
        return DpNumericResult(
            value=true_value + sigma * z,
            mechanism="analytic_gaussian",
            epsilon=epsilon,
            delta=delta,
            sensitivity=sensitivity,
            scale=sigma,
            deterministic_test_unsafe_for_production=deterministic_test,
            headers=headers,
        )


def release_noisy_average(
    clamped: ClampedAggregate,
    spec: SensitivitySpec,
    epsilon: float,
    *,
    sum_eps_fraction: float = 0.7,
    deterministic_test: bool = False,
    test_seed: int | None = None,
) -> DpNumericResult:
    """Compute post-processed DP average as noisy_clamped_sum / max(1, noisy_count)."""
    if not (0.1 <= sum_eps_fraction <= 0.9):
        raise DifferentialPrivacyError("sum_eps_fraction must lie in [0.1, 0.9].")
    if epsilon <= 0.0:
        raise DifferentialPrivacyError("Epsilon must be strictly positive.")

    eps_sum = epsilon * sum_eps_fraction
    eps_count = epsilon - eps_sum

    noisy_sum = LaplaceMechanism.release(
        clamped.clamped_sum,
        spec.sum_sensitivity,
        eps_sum,
        deterministic_test=deterministic_test,
        test_seed=test_seed,
    )
    count_seed = (test_seed + 1) if (deterministic_test and test_seed is not None) else None
    noisy_count = LaplaceMechanism.release(
        float(clamped.clamped_count),
        spec.count_sensitivity,
        eps_count,
        deterministic_test=deterministic_test,
        test_seed=count_seed,
    )
    denom = max(1.0, noisy_count.value)
    raw_avg = noisy_sum.value / denom
    bounded_avg = min(max(raw_avg, spec.lower_bound), spec.upper_bound)

    return DpNumericResult(
        value=bounded_avg,
        mechanism="noisy_average",
        epsilon=epsilon,
        delta=0.0,
        sensitivity=spec.sum_sensitivity,
        scale=noisy_sum.scale,
        deterministic_test_unsafe_for_production=deterministic_test,
        headers=noisy_sum.headers,
    )
