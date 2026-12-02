"""Proxy-leakage detection via Normalized Mutual Information (NMI) and Cramer's V."""

from __future__ import annotations

import math
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Literal

from pcr_kit.contracts.schemas import FairnessPolicy


@dataclass(frozen=True, slots=True)
class ProxyLeakageWarning:
    """Warning emitted when an operational feature strongly proxies a protected attribute."""

    feature: str
    protected_attribute: str
    nmi: float
    cramers_v: float
    severity: Literal["medium", "high"]
    message: str


def _entropy(counts: Counter[str], total: int) -> float:
    return -sum((c / total) * math.log(c / total) for c in counts.values() if c > 0)


def compute_nmi(x: Sequence[str], y: Sequence[str]) -> float:
    """Compute Normalized Mutual Information in [0.0, 1.0] between categorical sequences."""
    n = len(x)
    if n == 0 or n != len(y):
        return 0.0
    cx = Counter(x)
    cy = Counter(y)
    cxy = Counter(zip(x, y, strict=True))

    hx = _entropy(cx, n)
    hy = _entropy(cy, n)
    if hx <= 0.0 or hy <= 0.0:
        return 0.0

    mi = 0.0
    for (vx, vy), c_xy in cxy.items():
        p_xy = c_xy / n
        p_x = cx[vx] / n
        p_y = cy[vy] / n
        mi += p_xy * math.log(p_xy / (p_x * p_y))
    return min(1.0, max(0.0, (2.0 * mi) / (hx + hy)))


def compute_cramers_v(x: Sequence[str], y: Sequence[str]) -> float:
    """Compute Cramer's V association in [0.0, 1.0] between categorical sequences."""
    n = len(x)
    if n == 0 or n != len(y):
        return 0.0
    cx = Counter(x)
    cy = Counter(y)
    k, r = len(cx), len(cy)
    min_dim = min(k - 1, r - 1)
    if min_dim <= 0:
        return 0.0

    cxy = Counter(zip(x, y, strict=True))
    chi2 = 0.0
    for vx, count_x in cx.items():
        for vy, count_y in cy.items():
            expected = (count_x * count_y) / n
            if expected > 0.0:
                observed = cxy.get((vx, vy), 0)
                chi2 += ((observed - expected) ** 2) / expected
    return min(1.0, math.sqrt(chi2 / (n * min_dim)))


class ProxyLeakageDetector:
    """Detects indirect discrimination proxies despite Fairness-through-Blindness."""

    def __init__(self, policy: FairnessPolicy) -> None:
        self._policy = policy

    def detect(
        self,
        records: Sequence[Mapping[str, Any]],
        *,
        candidate_features: Sequence[str] | None = None,
        protected_attributes: Sequence[str] | None = None,
    ) -> tuple[ProxyLeakageWarning, ...]:
        """Flag candidate features exceeding NMI or Cramer's V thresholds."""
        if not records:
            return ()

        features = candidate_features or self._policy.proxy_candidates
        protected = protected_attributes or self._policy.protected_attributes
        th = self._policy.thresholds
        warnings: list[ProxyLeakageWarning] = []

        for feat in features:
            x_vals = [str(r.get(feat, "")) for r in records]
            for prot in protected:
                y_vals = [str(r.get(prot, "")) for r in records]
                nmi = compute_nmi(x_vals, y_vals)
                cv = compute_cramers_v(x_vals, y_vals)
                if nmi >= th.nmi_proxy_threshold or cv >= th.cramers_v_threshold:
                    high_flag = (
                        nmi >= th.nmi_proxy_threshold * 1.5
                        or cv >= th.cramers_v_threshold * 1.5
                    )
                    severity: Literal["medium", "high"] = "high" if high_flag else "medium"
                    warnings.append(
                        ProxyLeakageWarning(
                            feature=feat,
                            protected_attribute=prot,
                            nmi=nmi,
                            cramers_v=cv,
                            severity=severity,
                            message=(
                                f"Feature '{feat}' exhibits proxy correlation with '{prot}' "
                                f"(NMI={nmi:.3f}, CramersV={cv:.3f})."
                            ),
                        )
                    )
        return tuple(warnings)
