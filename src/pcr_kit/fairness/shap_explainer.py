"""SHAP explainability with additivity verification and LGPD Art. 20 Reason Codes (PT-BR)."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Literal

import numpy as np
import shap

ExplainerKind = Literal["tree", "linear", "permutation"]

_DEFAULT_FEATURE_LABELS_PT: dict[str, str] = {
    "income_ratio": "Comprometimento de renda mensal",
    "employment_months": "Tempo de estabilidade no emprego (meses)",
    "cep_prefix": "Prefixo de CEP residencial",
    "acquisition_channel": "Canal de aquisição",
}


@dataclass(frozen=True, slots=True)
class FeatureContribution:
    """Single feature SHAP attribution mapped to a Brazilian Portuguese label."""

    feature: str
    feature_label_pt: str
    feature_value: float
    shap_value: float


@dataclass(frozen=True, slots=True)
class IndividualExplanation:
    """Verified local SHAP explanation and LGPD Art. 20 adverse-action Reason Codes."""

    explainer_kind: ExplainerKind
    base_value: float
    predicted_value: float
    additivity_error: float
    contributions: tuple[FeatureContribution, ...]
    reason_codes_pt: tuple[str, ...]
    summary_pt: str


def _extract_scalar_and_vector(
    raw_values: Any,
    raw_base: Any,
) -> tuple[float, np.ndarray[Any, np.dtype[np.float64]]]:
    """Normalize SHAP output across binary-class and single-output shapes (positive class 1)."""
    if isinstance(raw_values, list):
        arr = np.asarray(raw_values[-1], dtype=np.float64)
        base_src = raw_base[-1] if isinstance(raw_base, (list, np.ndarray)) else raw_base
        base_arr = np.asarray(base_src, dtype=np.float64)
    else:
        arr = np.asarray(raw_values, dtype=np.float64)
        base_arr = np.asarray(raw_base, dtype=np.float64)
        if arr.ndim == 3:
            arr = arr[:, :, 1]
            if base_arr.ndim >= 1 and base_arr.size >= 2:
                base_arr = base_arr[..., 1]

    vec = arr[0] if arr.ndim == 2 else arr
    base_scalar = float(np.asarray(base_arr, dtype=np.float64).reshape(-1)[0])
    return base_scalar, vec.reshape(-1)


class ShapReasonCoder:
    """Computes SHAP local explanations, enforces additivity, and emits LGPD Art. 20 texts."""

    def __init__(
        self,
        feature_names: Sequence[str],
        *,
        feature_labels_pt: Mapping[str, str] | None = None,
        additivity_tolerance: float = 1e-3,
    ) -> None:
        self._feature_names = tuple(feature_names)
        self._labels_pt = {**_DEFAULT_FEATURE_LABELS_PT, **(feature_labels_pt or {})}
        self._tolerance = additivity_tolerance

    def explain_instance(
        self,
        model: Any,
        background_x: np.ndarray[Any, np.dtype[np.float64]],
        instance_x: np.ndarray[Any, np.dtype[np.float64]],
        *,
        explainer_kind: ExplainerKind | Literal["auto"] = "auto",
        top_k: int = 3,
    ) -> IndividualExplanation:
        """Compute local SHAP values, verify additivity, and build PT-BR Reason Codes."""
        row_2d = np.asarray(instance_x, dtype=np.float64).reshape(1, -1)
        bg_2d = np.asarray(background_x, dtype=np.float64)

        resolved_kind, predict_fn = self._resolve_kind(model, explainer_kind)
        if resolved_kind == "tree":
            explainer = shap.TreeExplainer(model)
            shap_vals = explainer.shap_values(row_2d)
            base_val, phi = _extract_scalar_and_vector(shap_vals, explainer.expected_value)
            predicted_val = float(np.asarray(predict_fn(row_2d), dtype=np.float64).reshape(-1)[0])
        elif resolved_kind == "linear":
            explainer = shap.LinearExplainer(model, bg_2d)
            shap_vals = explainer.shap_values(row_2d)
            base_val, phi = _extract_scalar_and_vector(shap_vals, explainer.expected_value)
            # LinearExplainer explains raw margin/log-odds rather than sigmoid probability.
            raw_fn = (
                model.decision_function if hasattr(model, "decision_function") else model.predict
            )
            predicted_val = float(np.asarray(raw_fn(row_2d), dtype=np.float64).reshape(-1)[0])
        else:
            explainer = shap.explainers.Permutation(predict_fn, bg_2d, seed=42)
            explanation = explainer(row_2d)
            base_val, phi = _extract_scalar_and_vector(explanation.values, explanation.base_values)
            predicted_val = float(np.asarray(predict_fn(row_2d), dtype=np.float64).reshape(-1)[0])

        additivity_err = abs((base_val + float(np.sum(phi))) - predicted_val)
        if additivity_err > self._tolerance:
            raise ValueError(
                f"SHAP additivity violated: error={additivity_err:.6f} > {self._tolerance}"
            )

        contribs = tuple(
            FeatureContribution(
                feature=name,
                feature_label_pt=self._labels_pt.get(name, name),
                feature_value=float(row_2d[0, idx]),
                shap_value=float(phi[idx]),
            )
            for idx, name in enumerate(self._feature_names)
        )
        ordered = sorted(contribs, key=lambda c: c.shap_value)
        negative_drivers = [c for c in ordered if c.shap_value < 0.0][:top_k]
        if not negative_drivers:
            by_abs = sorted(contribs, key=lambda c: abs(c.shap_value), reverse=True)
            negative_drivers = by_abs[:top_k]

        reason_codes = tuple(
            f"{c.feature_label_pt} (valor={c.feature_value:.3g}, impacto={c.shap_value:+.4f})"
            for c in negative_drivers
        )
        reasons_joined = "; ".join(reason_codes)
        summary_pt = (
            "Conforme o Art. 20 da LGPD, os principais fatores determinantes para esta "
            f"decisão automatizada foram: {reasons_joined}. Nenhum atributo sensível "
            "protegido deve ser utilizado de forma discriminatória."
        )

        return IndividualExplanation(
            explainer_kind=resolved_kind,
            base_value=base_val,
            predicted_value=predicted_val,
            additivity_error=additivity_err,
            contributions=contribs,
            reason_codes_pt=reason_codes,
            summary_pt=summary_pt,
        )

    @staticmethod
    def _resolve_kind(
        model: Any,
        requested: ExplainerKind | Literal["auto"],
    ) -> tuple[ExplainerKind, Callable[[np.ndarray[Any, np.dtype[np.float64]]], Any]]:
        def _predict_fn(x: np.ndarray[Any, np.dtype[np.float64]]) -> Any:
            if hasattr(model, "predict_proba"):
                probs = np.asarray(model.predict_proba(x), dtype=np.float64)
                return probs[:, 1] if probs.ndim == 2 and probs.shape[1] >= 2 else probs.reshape(-1)
            return np.asarray(model(x), dtype=np.float64).reshape(-1)

        if requested != "auto":
            return requested, _predict_fn
        cls_name = type(model).__name__.lower()
        if "tree" in cls_name or "forest" in cls_name or "boost" in cls_name:
            return "tree", _predict_fn
        if "linear" in cls_name or "logistic" in cls_name:
            return "linear", _predict_fn
        return "permutation", _predict_fn
