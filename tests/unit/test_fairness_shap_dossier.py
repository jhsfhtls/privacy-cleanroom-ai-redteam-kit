"""Unit tests for FairnessAuditor, ProxyLeakageDetector, ShapReasonCoder, and AIA/RIPD dossier."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import numpy as np
import pytest
from scripts.generate_synthetic_fixtures import generate_credit_dataset
from sklearn.linear_model import LogisticRegression
from sklearn.tree import DecisionTreeClassifier

from pcr_kit.contracts import load_fairness_policy
from pcr_kit.dossier import RegulatoryDossierGenerator
from pcr_kit.fairness import (
    FairnessAuditor,
    ProxyLeakageDetector,
    ShapReasonCoder,
)
from pcr_kit.shield import ClientPathShield, ClientPathShieldError

POLICY_PATH = Path(__file__).resolve().parents[2] / "catalog" / "fairness_policies.yaml"


def test_fairness_auditor_detects_direct_and_intersectional_bias(tmp_path: Path) -> None:
    """FairnessAuditor must detect DIR < 0.80, compute CI bounds, and fallback IBGE PSI."""
    policy = load_fairness_policy(POLICY_PATH)
    records = generate_credit_dataset(seed=42, n_records=400)
    auditor = FairnessAuditor(policy)

    missing_gateway = tmp_path / "nonexistent_gateway"
    report = auditor.audit(records, gateway_root=missing_gateway, seed=42)

    assert report.passed is False
    assert report.baseline_source == "synthetic_fallback"
    assert report.psi_stat > 0.0
    assert any("gender__x__race_group" == r.attribute for r in report.group_results)
    for res in report.group_results:
        assert res.dir_ci_low <= res.disparate_impact_ratio <= res.dir_ci_high
    assert len(report.violations) >= 1


def test_proxy_leakage_detector_flags_cep_prefix() -> None:
    """ProxyLeakageDetector must catch cep_prefix proxying race_group."""
    policy = load_fairness_policy(POLICY_PATH)
    records = generate_credit_dataset(seed=42, n_records=400)
    warnings = ProxyLeakageDetector(policy).detect(records)

    assert any(
        w.feature == "cep_prefix" and w.protected_attribute == "race_group" and w.nmi > 0.9
        for w in warnings
    )


def test_shap_reason_coder_additivity_across_tree_linear_and_permutation() -> None:
    """TreeExplainer, LinearExplainer, and Permutation fallback must satisfy SHAP additivity."""
    records = generate_credit_dataset(seed=42, n_records=240)
    x = np.asarray([[r["income_ratio"], float(r["employment_months"])] for r in records])
    y = np.asarray([r["y_pred"] for r in records])

    coder = ShapReasonCoder(["income_ratio", "employment_months"])
    bg = x[:40]
    rejected_candidates = [row for row, pred in zip(x, y, strict=True) if pred == 0]
    sample = rejected_candidates[0]

    tree = DecisionTreeClassifier(max_depth=3, random_state=42).fit(x, y)
    exp_tree = coder.explain_instance(tree, bg, sample, explainer_kind="tree")
    assert exp_tree.additivity_error <= 1e-3
    assert "Art. 20 da LGPD" in exp_tree.summary_pt
    assert len(exp_tree.reason_codes_pt) >= 1

    linear = LogisticRegression(random_state=42).fit(x, y)
    exp_linear = coder.explain_instance(linear, bg, sample, explainer_kind="linear")
    assert exp_linear.additivity_error <= 1e-3

    # Generic callable forces PermutationExplainer fallback; validate probability output works.
    exp_perm = coder.explain_instance(
        lambda arr: linear.predict_proba(arr)[:, 1],
        bg,
        sample,
        explainer_kind="auto",
    )
    assert exp_perm.explainer_kind == "permutation"
    assert exp_perm.additivity_error <= 1e-3


def test_regulatory_dossier_generator_enforces_shield_and_sha256(tmp_path: Path) -> None:
    """Dossier generator must reject repo writes and emit verifiable SHA-256 manifest."""
    policy = load_fairness_policy(POLICY_PATH)
    records = generate_credit_dataset(seed=42, n_records=300)
    report = FairnessAuditor(policy).audit(records, gateway_root=tmp_path / "missing_gw")
    warnings = ProxyLeakageDetector(policy).detect(records)

    repo_root = tmp_path / "public_repo"
    repo_root.mkdir()
    state_dir = tmp_path / "pcr_state"
    shield = ClientPathShield(repo_root=repo_root, local_state_dir=state_dir)
    gen = RegulatoryDossierGenerator(policy, shield)

    with pytest.raises(ClientPathShieldError):
        gen.generate(
            repo_root / "dossier_leak",
            system_name="CreditoVarejo",
            fairness_report=report,
            proxy_warnings=warnings,
        )

    bundle = gen.generate(
        state_dir / "dossiers" / "credito_v1",
        system_name="CreditoVarejo",
        fairness_report=report,
        proxy_warnings=warnings,
    )
    assert bundle.dossier_path.is_file()
    assert bundle.manifest_path.is_file()
    actual_sha = hashlib.sha256(bundle.dossier_path.read_bytes()).hexdigest()
    assert actual_sha == bundle.dossier_sha256
    manifest_data = json.loads(bundle.manifest_path.read_text(encoding="utf-8"))
    assert manifest_data["dossier_sha256"] == bundle.dossier_sha256
    assert "PL_2338_2023" in manifest_data["frameworks"]
