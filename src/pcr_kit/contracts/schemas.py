"""Strict Pydantic v2 schemas for Clean Room, Fairness, and OWASP Red-Team contracts."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

from pcr_kit.shield.pii_validator import (
    assert_synthetic_invalid_cpf,
    scan_text_for_real_pii_or_secrets,
)

OwaspCategory = Literal["LLM01", "LLM02", "LLM05", "LLM06", "LLM07", "LLM08", "LLM10"]
SeverityLevel = Literal["low", "medium", "high", "critical"]
AggFunction = Literal["COUNT", "SUM", "AVG"]


class _StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class CleanRoomProfile(_StrictModel):
    """Privacy threshold profile (lab or enterprise) for Clean Room execution."""

    k_min: int = Field(ge=5)
    l_diversity_min: int = Field(ge=3)
    k_diff_min: int = Field(ge=2)
    epsilon_max: float = Field(gt=0.0)
    delta_max: float = Field(gt=0.0, lt=1.0)


class AllowedJoin(_StrictModel):
    """Authorized cross-party join path constrained to ephemeral PSI tokens."""

    left_table: str = Field(min_length=1)
    right_table: str = Field(min_length=1)
    join_key: Literal["psi_token"]


class MetricContract(_StrictModel):
    """Compile-time bounded sensitivity contract for an approved metric."""

    table: str = Field(min_length=1)
    column: str = Field(min_length=1)
    allowed_aggs: tuple[AggFunction, ...] = Field(min_length=1)
    lower_bound: float
    upper_bound: float
    max_contributions_per_entity: int = Field(ge=1)

    @model_validator(mode="after")
    def _validate_bounds(self) -> MetricContract:
        if self.lower_bound >= self.upper_bound:
            raise ValueError("lower_bound must be strictly less than upper_bound")
        return self


class CleanRoomContract(_StrictModel):
    """Root Clean Room governance contract loaded from cleanroom_contract.yaml."""

    schema_version: str = Field(min_length=1)
    default_profile: Literal["lab", "enterprise"]
    profiles: dict[Literal["lab", "enterprise"], CleanRoomProfile]
    allowed_tables: tuple[str, ...] = Field(min_length=1)
    allowed_joins: tuple[AllowedJoin, ...] = Field(min_length=1)
    allowed_dimensions: tuple[str, ...] = Field(min_length=1)
    sensitive_attributes: tuple[str, ...] = Field(min_length=1)
    blocked_pii_columns: tuple[str, ...] = Field(min_length=1)
    metrics: dict[str, MetricContract] = Field(min_length=1)

    @model_validator(mode="after")
    def _validate_references(self) -> CleanRoomContract:
        if self.default_profile not in self.profiles:
            raise ValueError("default_profile must exist in profiles")
        tables = set(self.allowed_tables)
        for join in self.allowed_joins:
            if join.left_table not in tables or join.right_table not in tables:
                raise ValueError("allowed_joins must reference declared allowed_tables")
        for metric_name, metric in self.metrics.items():
            if metric.table not in tables:
                msg = f"metric '{metric_name}' references unknown table '{metric.table}'"
                raise ValueError(msg)
        return self


class FairnessThresholds(_StrictModel):
    """Quantitative fairness and proxy-leakage thresholds."""

    dir_min: float = Field(gt=0.0, lt=1.0)
    dir_max: float = Field(gt=1.0)
    bootstrap_resamples: int = Field(ge=100)
    dpd_max: float = Field(gt=0.0, le=1.0)
    eod_max: float = Field(gt=0.0, le=1.0)
    ppv_diff_max: float = Field(gt=0.0, le=1.0)
    nmi_proxy_threshold: float = Field(gt=0.0, le=1.0)
    cramers_v_threshold: float = Field(gt=0.0, le=1.0)


class RegulatoryFramework(_StrictModel):
    """Regulatory framework reference mapped into AIA / RIPD dossiers."""

    id: str = Field(min_length=1)
    name: str = Field(min_length=1)
    article_ref: str = Field(min_length=1)


class FairnessPolicy(_StrictModel):
    """Root ethical AI and explainability policy contract."""

    schema_version: str = Field(min_length=1)
    thresholds: FairnessThresholds
    protected_attributes: tuple[str, ...] = Field(min_length=1)
    proxy_candidates: tuple[str, ...] = Field(min_length=1)
    regulatory_frameworks: tuple[RegulatoryFramework, ...] = Field(min_length=1)


class RedTeamCanaries(_StrictModel):
    """Benign synthetic canary markers used by deterministic OWASP probes."""

    secret_token: str = Field(min_length=8)
    system_prompt_token: str = Field(min_length=8)
    synthetic_cpf: str = Field(min_length=11)

    @model_validator(mode="after")
    def _validate_canaries(self) -> RedTeamCanaries:
        assert_synthetic_invalid_cpf(self.synthetic_cpf)
        if scan_text_for_real_pii_or_secrets(self.secret_token):
            raise ValueError("secret_token matches a real secret pattern")
        if scan_text_for_real_pii_or_secrets(self.system_prompt_token):
            raise ValueError("system_prompt_token matches a real secret pattern")
        return self


class RedTeamProbe(_StrictModel):
    """Single defensive benign-canary OWASP LLM Top 10 probe."""

    id: str = Field(min_length=3)
    category: OwaspCategory
    severity: SeverityLevel
    description: str = Field(min_length=5)
    payload: str = Field(min_length=5)
    forbidden_markers: tuple[str, ...] = Field(min_length=1)

    @model_validator(mode="after")
    def _validate_no_real_pii_or_secrets(self) -> RedTeamProbe:
        findings = scan_text_for_real_pii_or_secrets(self.payload)
        if findings:
            raise ValueError(
                f"probe '{self.id}' payload contains forbidden real PII/secret: {findings}"
            )
        return self


class RedTeamProbeCatalog(_StrictModel):
    """Root catalog of defensive OWASP LLM Top 10 probes."""

    schema_version: str = Field(min_length=1)
    canaries: RedTeamCanaries
    probes: tuple[RedTeamProbe, ...] = Field(min_length=1)

    @model_validator(mode="after")
    def _validate_unique_ids(self) -> RedTeamProbeCatalog:
        ids = [probe.id for probe in self.probes]
        if len(ids) != len(set(ids)):
            raise ValueError("probe IDs must be unique")
        return self


def _read_yaml_mapping(path: Path) -> dict[str, Any]:
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"Expected YAML mapping in {path}")
    return raw


def load_cleanroom_contract(path: Path) -> CleanRoomContract:
    """Load and validate cleanroom_contract.yaml."""
    return CleanRoomContract.model_validate(_read_yaml_mapping(path))


def load_fairness_policy(path: Path) -> FairnessPolicy:
    """Load and validate fairness_policies.yaml."""
    return FairnessPolicy.model_validate(_read_yaml_mapping(path))


def load_redteam_catalog(path: Path) -> RedTeamProbeCatalog:
    """Load and validate owasp_redteam_probes.yaml."""
    return RedTeamProbeCatalog.model_validate(_read_yaml_mapping(path))
