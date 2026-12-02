"""Unit tests for bounded sensitivity clipping, Laplace, Analytic Gaussian, and Noisy AVG."""

from __future__ import annotations

import math
import statistics
from pathlib import Path

import pytest

from pcr_kit.contracts import load_cleanroom_contract
from pcr_kit.dp import (
    AnalyticGaussianMechanism,
    DifferentialPrivacyError,
    LaplaceMechanism,
    SensitivityClipper,
    SensitivitySpec,
    UnboundedSensitivityError,
    calibrate_analytic_gaussian_sigma,
    release_noisy_average,
    require_bounded_metric,
)

CONTRACT_PATH = Path(__file__).resolve().parents[2] / "catalog" / "cleanroom_contract.yaml"


def test_unbounded_sensitivity_is_rejected() -> None:
    """Missing bounds, inverted bounds, or M < 1 must raise UnboundedSensitivityError."""
    with pytest.raises(UnboundedSensitivityError):
        SensitivitySpec(lower_bound=10.0, upper_bound=10.0, max_contributions_per_entity=1)

    with pytest.raises(UnboundedSensitivityError):
        SensitivitySpec(lower_bound=0.0, upper_bound=100.0, max_contributions_per_entity=0)

    contract = load_cleanroom_contract(CONTRACT_PATH)
    with pytest.raises(UnboundedSensitivityError):
        require_bounded_metric(contract, "undeclared_metric")

    spec = require_bounded_metric(contract, "spend_brl")
    assert spec.sum_sensitivity == 3 * 5000.0


def test_clipper_clamps_values_and_truncates_per_entity() -> None:
    """SensitivityClipper must truncate per entity to M and clamp values to [L, U]."""
    spec = SensitivitySpec(lower_bound=0.0, upper_bound=100.0, max_contributions_per_entity=2)
    records = [
        ("e1", 50.0),
        ("e1", 150.0),  # clamped to 100.0
        ("e1", 999.0),  # truncated (3rd contribution)
        ("e2", -20.0),  # clamped to 0.0
    ]
    agg = SensitivityClipper.clamp_and_truncate(records, spec)
    assert agg.clamped_sum == 150.0
    assert agg.clamped_count == 3
    assert agg.unique_entities == 2
    assert agg.truncated_contributions == 1
    assert agg.clamped_values == 2


def test_laplace_scale_and_csprng_guard() -> None:
    """Laplace empirical std must match sqrt(2)*scale and block fixed seed in prod mode."""
    with pytest.raises(DifferentialPrivacyError, match="deterministic_test=True"):
        LaplaceMechanism.release(100.0, sensitivity=10.0, epsilon=1.0, test_seed=42)

    det = LaplaceMechanism.release(
        100.0, sensitivity=10.0, epsilon=1.0, deterministic_test=True, test_seed=42
    )
    assert det.deterministic_test_unsafe_for_production is True
    assert det.headers["X-PCR-Deterministic-Test-Unsafe"] == "true"

    samples = [
        LaplaceMechanism.release(0.0, sensitivity=10.0, epsilon=2.0).value for _ in range(4000)
    ]
    expected_std = math.sqrt(2.0) * (10.0 / 2.0)
    assert abs(statistics.stdev(samples) - expected_std) / expected_std < 0.12


def test_analytic_gaussian_calibration_and_noisy_average() -> None:
    """Analytic Gaussian must satisfy Balle & Wang delta inequality; noisy AVG stays in [L, U]."""
    def _phi(t: float) -> float:
        return 0.5 * math.erfc(-t / math.sqrt(2.0))

    for eps in (0.5, 5.0):
        delta = 1e-5
        sens = 20.0
        sigma = calibrate_analytic_gaussian_sigma(sens, eps, delta)
        a = sens / (2.0 * sigma)
        b = (eps * sigma) / sens
        achieved_delta = _phi(a - b) - math.exp(eps) * _phi(-a - b)
        assert achieved_delta <= delta + 1e-12

    res = AnalyticGaussianMechanism.release(
        500.0, sensitivity=10.0, epsilon=1.0, delta=1e-5, cohort_noise_seed=b"k" * 32
    )
    res2 = AnalyticGaussianMechanism.release(
        500.0, sensitivity=10.0, epsilon=1.0, delta=1e-5, cohort_noise_seed=b"k" * 32
    )
    assert res.value == res2.value
    assert res.deterministic_test_unsafe_for_production is False

    spec = SensitivitySpec(lower_bound=0.0, upper_bound=100.0, max_contributions_per_entity=1)
    agg = SensitivityClipper.clamp_and_truncate([(f"u{i}", 60.0) for i in range(200)], spec)
    avg_res = release_noisy_average(agg, spec, epsilon=1.5, deterministic_test=True, test_seed=9)
    assert spec.lower_bound <= avg_res.value <= spec.upper_bound
