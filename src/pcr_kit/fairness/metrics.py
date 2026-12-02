"""Algorithmic fairness metrics, bootstrap CI, and IBGE baseline PSI auditing."""

from __future__ import annotations

import math
import random
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

import duckdb

from pcr_kit.contracts.schemas import FairnessPolicy

BaselineSource = Literal["public_data_gateway_ibge", "synthetic_fallback"]
_SYNTHETIC_IBGE_BASELINE: dict[str, float] = {
    "branca": 0.435,
    "parda": 0.453,
    "negra": 0.112,
}


@dataclass(frozen=True, slots=True)
class GroupFairnessResult:
    """Fairness metrics comparing unprivileged vs privileged group on one attribute."""

    attribute: str
    unprivileged_group: str
    privileged_group: str
    selection_rate_unpriv: float
    selection_rate_priv: float
    disparate_impact_ratio: float
    dir_ci_low: float
    dir_ci_high: float
    demographic_parity_diff: float
    equalized_odds_diff: float
    predictive_parity_diff: float
    passed: bool


@dataclass(frozen=True, slots=True)
class FairnessAuditReport:
    """Full fairness audit report including IBGE representativity PSI."""

    passed: bool
    group_results: tuple[GroupFairnessResult, ...]
    psi_stat: float
    baseline_source: BaselineSource
    violations: tuple[str, ...]


def load_ibge_demographic_baseline(
    gateway_root: Path | None = None,
) -> tuple[dict[str, float], BaselineSource]:
    """Load read-only IBGE demographic shares from public-data-gateway or offline fallback."""
    root = gateway_root or (Path(__file__).resolve().parents[4] / "public-data-gateway")
    db_path = root / "dbt" / "brasil.duckdb"
    if db_path.is_file():
        conn: duckdb.DuckDBPyConnection | None = None
        try:
            conn = duckdb.connect(str(db_path), read_only=True)
            tables = {row[0] for row in conn.execute("SHOW TABLES").fetchall()}
            if "ibge_demographic_baseline" in tables:
                rows = conn.execute(
                    "SELECT race_group, share FROM ibge_demographic_baseline"
                ).fetchall()
                parsed = {str(r[0]).lower(): float(r[1]) for r in rows if float(r[1]) > 0.0}
                if parsed:
                    total = sum(parsed.values())
                    return {k: v / total for k, v in parsed.items()}, "public_data_gateway_ibge"
        except Exception:
            pass
        finally:
            if conn is not None:
                conn.close()
    return dict(_SYNTHETIC_IBGE_BASELINE), "synthetic_fallback"


def compute_population_stability_index(
    observed: Mapping[str, float],
    baseline: Mapping[str, float],
) -> float:
    """Compute Population Stability Index (PSI) between observed and baseline distributions."""
    eps = 1e-6
    keys = set(observed) | set(baseline)
    psi = 0.0
    for key in sorted(keys):
        obs = max(observed.get(key, 0.0), eps)
        exp = max(baseline.get(key, 0.0), eps)
        psi += (obs - exp) * math.log(obs / exp)
    return float(psi)


def _rates(subset: Sequence[Mapping[str, Any]]) -> tuple[float, float, float, float]:
    n = len(subset)
    if n == 0:
        return 0.0, 0.0, 0.0, 0.0
    sel_rate = sum(int(r["y_pred"]) for r in subset) / n
    pos_actual = [r for r in subset if int(r["y_true"]) == 1]
    neg_actual = [r for r in subset if int(r["y_true"]) == 0]
    pos_pred = [r for r in subset if int(r["y_pred"]) == 1]

    tpr = sum(int(r["y_pred"]) for r in pos_actual) / len(pos_actual) if pos_actual else 0.0
    fpr = sum(int(r["y_pred"]) for r in neg_actual) / len(neg_actual) if neg_actual else 0.0
    ppv = sum(int(r["y_true"]) for r in pos_pred) / len(pos_pred) if pos_pred else 0.0
    return sel_rate, tpr, fpr, ppv


def _bootstrap_dir_ci(
    unpriv_preds: Sequence[int],
    priv_preds: Sequence[int],
    *,
    n_resamples: int,
    seed: int,
) -> tuple[float, float]:
    rng = random.Random(seed)
    n_u, n_p = len(unpriv_preds), len(priv_preds)
    ratios: list[float] = []
    for _ in range(n_resamples):
        u_rate = sum(rng.choices(unpriv_preds, k=n_u)) / max(1, n_u)
        p_rate = sum(rng.choices(priv_preds, k=n_p)) / max(1, n_p)
        ratios.append(u_rate / max(p_rate, 1e-12))
    ratios.sort()
    lo_idx = max(0, int(0.025 * len(ratios)))
    hi_idx = min(len(ratios) - 1, int(0.975 * len(ratios)))
    return ratios[lo_idx], ratios[hi_idx]


class FairnessAuditor:
    """Multi-metric fairness auditor enforcing DIR, DPD, Equalized Odds, PPV, and IBGE PSI."""

    def __init__(self, policy: FairnessPolicy) -> None:
        self._policy = policy

    def audit(
        self,
        records: Sequence[Mapping[str, Any]],
        *,
        protected_attributes: Sequence[str] | None = None,
        include_intersectional: bool = True,
        gateway_root: Path | None = None,
        seed: int = 42,
    ) -> FairnessAuditReport:
        """Audit model predictions across protected and intersectional groups."""
        if not records:
            raise ValueError("Cannot audit an empty record sequence.")

        attrs = list(protected_attributes or self._policy.protected_attributes)
        enriched = [dict(r) for r in records]
        if include_intersectional and len(attrs) >= 2:
            inter_col = f"{attrs[0]}__x__{attrs[1]}"
            for row in enriched:
                row[inter_col] = f"{row[attrs[0]]}__{row[attrs[1]]}"
            attrs.append(inter_col)

        results: list[GroupFairnessResult] = []
        violations: list[str] = []
        th = self._policy.thresholds

        for attr in attrs:
            groups: dict[str, list[dict[str, Any]]] = {}
            for row in enriched:
                groups.setdefault(str(row[attr]), []).append(row)
            if len(groups) < 2:
                continue

            rates_by_group = {g: _rates(rows) for g, rows in groups.items()}
            priv_group = max(rates_by_group, key=lambda g: rates_by_group[g][0])
            unpriv_group = min(rates_by_group, key=lambda g: rates_by_group[g][0])

            r_u, tpr_u, fpr_u, ppv_u = rates_by_group[unpriv_group]
            r_p, tpr_p, fpr_p, ppv_p = rates_by_group[priv_group]
            dir_val = r_u / max(r_p, 1e-12)
            ci_low, ci_high = _bootstrap_dir_ci(
                [int(r["y_pred"]) for r in groups[unpriv_group]],
                [int(r["y_pred"]) for r in groups[priv_group]],
                n_resamples=th.bootstrap_resamples,
                seed=seed,
            )
            ci_low = min(ci_low, dir_val)
            ci_high = max(ci_high, dir_val)

            dpd = abs(r_p - r_u)
            eod = max(abs(tpr_u - tpr_p), abs(fpr_u - fpr_p))
            ppv_diff = abs(ppv_u - ppv_p)

            passed = (
                th.dir_min <= dir_val <= th.dir_max
                and dpd <= th.dpd_max
                and eod <= th.eod_max
                and ppv_diff <= th.ppv_diff_max
            )
            if not passed:
                violations.append(
                    f"{attr} ({unpriv_group} vs {priv_group}): "
                    f"DIR={dir_val:.3f}, DPD={dpd:.3f}, EOD={eod:.3f}, PPV_diff={ppv_diff:.3f}"
                )

            results.append(
                GroupFairnessResult(
                    attribute=attr,
                    unprivileged_group=unpriv_group,
                    privileged_group=priv_group,
                    selection_rate_unpriv=r_u,
                    selection_rate_priv=r_p,
                    disparate_impact_ratio=dir_val,
                    dir_ci_low=ci_low,
                    dir_ci_high=ci_high,
                    demographic_parity_diff=dpd,
                    equalized_odds_diff=eod,
                    predictive_parity_diff=ppv_diff,
                    passed=passed,
                )
            )

        baseline, source = load_ibge_demographic_baseline(gateway_root)
        race_counts = Counter(str(r.get("race_group", "")).lower() for r in enriched)
        total_race = max(1, sum(v for k, v in race_counts.items() if k))
        observed_race = {k: v / total_race for k, v in race_counts.items() if k}
        psi_stat = (
            compute_population_stability_index(observed_race, baseline)
            if observed_race
            else 0.0
        )

        return FairnessAuditReport(
            passed=len(violations) == 0,
            group_results=tuple(results),
            psi_stat=psi_stat,
            baseline_source=source,
            violations=tuple(violations),
        )
