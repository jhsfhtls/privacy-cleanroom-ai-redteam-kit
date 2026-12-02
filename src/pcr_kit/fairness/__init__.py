"""Ethical AI auditing, proxy-leakage detection, and SHAP LGPD Art. 20 explainability."""

from __future__ import annotations

from pcr_kit.fairness.metrics import (
    BaselineSource,
    FairnessAuditor,
    FairnessAuditReport,
    GroupFairnessResult,
    compute_population_stability_index,
    load_ibge_demographic_baseline,
)
from pcr_kit.fairness.proxy import (
    ProxyLeakageDetector,
    ProxyLeakageWarning,
    compute_cramers_v,
    compute_nmi,
)
from pcr_kit.fairness.shap_explainer import (
    ExplainerKind,
    FeatureContribution,
    IndividualExplanation,
    ShapReasonCoder,
)

__all__ = [
    "BaselineSource",
    "ExplainerKind",
    "FairnessAuditReport",
    "FairnessAuditor",
    "FeatureContribution",
    "GroupFairnessResult",
    "IndividualExplanation",
    "ProxyLeakageDetector",
    "ProxyLeakageWarning",
    "ShapReasonCoder",
    "compute_cramers_v",
    "compute_nmi",
    "compute_population_stability_index",
    "load_ibge_demographic_baseline",
]
