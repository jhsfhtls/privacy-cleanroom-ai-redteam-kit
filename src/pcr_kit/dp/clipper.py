"""Compile-time sensitivity bounds [L, U] and per-entity contribution clamping."""

from __future__ import annotations

import math
from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass

from pcr_kit.contracts.schemas import CleanRoomContract
from pcr_kit.dp.exceptions import UnboundedSensitivityError


@dataclass(frozen=True, slots=True)
class SensitivitySpec:
    """Explicit sensitivity specification required before DP noise release."""

    lower_bound: float
    upper_bound: float
    max_contributions_per_entity: int

    def __post_init__(self) -> None:
        if not (math.isfinite(self.lower_bound) and math.isfinite(self.upper_bound)):
            raise UnboundedSensitivityError("Clipping bounds [L, U] must be finite numbers.")
        if self.lower_bound >= self.upper_bound:
            raise UnboundedSensitivityError(
                f"Invalid bounds: lower_bound ({self.lower_bound}) >= "
                f"upper_bound ({self.upper_bound})."
            )
        if self.max_contributions_per_entity < 1:
            raise UnboundedSensitivityError("max_contributions_per_entity (M) must be >= 1.")

    @property
    def sum_sensitivity(self) -> float:
        """Return L1 sensitivity Delta_1 = M * (U - L) for bounded SUM."""
        return float(self.max_contributions_per_entity) * (self.upper_bound - self.lower_bound)

    @property
    def count_sensitivity(self) -> float:
        """Return L1 sensitivity Delta_1 = M for bounded COUNT."""
        return float(self.max_contributions_per_entity)


@dataclass(frozen=True, slots=True)
class ClampedAggregate:
    """Result of deterministic per-entity truncation and value clamping."""

    clamped_sum: float
    clamped_count: int
    unique_entities: int
    truncated_contributions: int
    clamped_values: int


def require_bounded_metric(contract: CleanRoomContract, metric_name: str) -> SensitivitySpec:
    """Resolve explicit SensitivitySpec from contract or fail with UnboundedSensitivityError."""
    metric = contract.metrics.get(metric_name)
    if metric is None:
        raise UnboundedSensitivityError(
            f"Metric '{metric_name}' lacks declared [lower_bound, upper_bound, M] in contract."
        )
    return SensitivitySpec(
        lower_bound=metric.lower_bound,
        upper_bound=metric.upper_bound,
        max_contributions_per_entity=metric.max_contributions_per_entity,
    )


class SensitivityClipper:
    """Enforces per-entity contribution cap M and value clamping [L, U] before aggregation."""

    @staticmethod
    def clamp_and_truncate(
        records: Sequence[tuple[str, float]],
        spec: SensitivitySpec,
    ) -> ClampedAggregate:
        """Truncate contributions per entity to M and clamp values to [lower_bound, upper_bound]."""
        grouped: dict[str, list[float]] = defaultdict(list)
        for entity_id, value in records:
            grouped[entity_id].append(value)

        clamped_sum = 0.0
        clamped_count = 0
        truncated = 0
        clamped_vals = 0

        for entity_id in sorted(grouped):
            vals = grouped[entity_id]
            if len(vals) > spec.max_contributions_per_entity:
                truncated += len(vals) - spec.max_contributions_per_entity
                vals = vals[: spec.max_contributions_per_entity]

            for raw_val in vals:
                clipped = min(max(raw_val, spec.lower_bound), spec.upper_bound)
                if clipped != raw_val:
                    clamped_vals += 1
                clamped_sum += clipped
                clamped_count += 1

        return ClampedAggregate(
            clamped_sum=clamped_sum,
            clamped_count=clamped_count,
            unique_entities=len(grouped),
            truncated_contributions=truncated,
            clamped_values=clamped_vals,
        )
