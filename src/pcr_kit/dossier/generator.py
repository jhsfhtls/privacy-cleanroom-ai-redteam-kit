"""Brazilian Portuguese AIA / RIPD regulatory dossier generator with SHA-256 manifest."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from pcr_kit.contracts.schemas import FairnessPolicy
from pcr_kit.fairness.metrics import FairnessAuditReport
from pcr_kit.fairness.proxy import ProxyLeakageWarning
from pcr_kit.fairness.shap_explainer import IndividualExplanation
from pcr_kit.shield.path_shield import ClientPathShield


@dataclass(frozen=True, slots=True)
class DossierBundle:
    """Generated regulatory AIA / RIPD Markdown dossier and signed SHA-256 manifest."""

    dossier_path: Path
    manifest_path: Path
    dossier_sha256: str
    manifest_sha256: str


class RegulatoryDossierGenerator:
    """Generates PT-BR AIA/RIPD dossiers mapped to PL 2.338, EU AI Act, BACEN, and SOC 2."""

    def __init__(self, policy: FairnessPolicy, shield: ClientPathShield) -> None:
        self._policy = policy
        self._shield = shield

    def generate(
        self,
        output_dir: Path,
        *,
        system_name: str,
        fairness_report: FairnessAuditReport,
        proxy_warnings: Sequence[ProxyLeakageWarning],
        sample_explanation: IndividualExplanation | None = None,
    ) -> DossierBundle:
        """Write deterministic PT-BR AIA/RIPD dossier and SHA-256 manifest outside repo."""
        safe_dir = self._shield.validate_client_output_path(output_dir)
        safe_dir.mkdir(parents=True, exist_ok=True)

        status_label = "APROVADO" if fairness_report.passed else "REPROVADO / REQUER MITIGACAO"
        lines: list[str] = [
            f"# Relatório de Impacto Algorítmico (AIA) & RIPD — {system_name}",
            "",
            f"- **Veredito de Equidade:** `{status_label}`",
            f"- **Baseline Demográfico IBGE:** `{fairness_report.baseline_source}` "
            f"(PSI = `{fairness_report.psi_stat:.4f}`)",
            "",
            "## 1. Métricas de Equidade Algorítmica (Regra dos 80% & Paridade)",
            "",
            (
                "| Atributo | Desfavorecido vs Privilegiado | DIR (IC 95%) "
                "| DPD | EOD | PPV Diff | Status |"
            ),
            "| :--- | :--- | :---: | :---: | :---: | :---: | :---: |",
        ]
        for res in fairness_report.group_results:
            verdict = "OK" if res.passed else "VIOLACAO"
            lines.append(
                f"| `{res.attribute}` | `{res.unprivileged_group}` vs `{res.privileged_group}` | "
                f"{res.disparate_impact_ratio:.3f} ({res.dir_ci_low:.3f}–{res.dir_ci_high:.3f}) | "
                f"{res.demographic_parity_diff:.3f} | {res.equalized_odds_diff:.3f} | "
                f"{res.predictive_parity_diff:.3f} | **{verdict}** |"
            )

        lines.extend(["", "## 2. Detector de Vazamento por Variáveis Proxy", ""])
        if proxy_warnings:
            for warn in proxy_warnings:
                lines.append(
                    f"- **[{warn.severity.upper()}]** `{warn.feature}` -> "
                    f"`{warn.protected_attribute}` "
                    f"(NMI={warn.nmi:.3f}, Cramér's V={warn.cramers_v:.3f})"
                )
        else:
            lines.append("- Nenhum vazamento relevante por variável proxy detectado.")

        lines.extend(["", "## 3. Explicabilidade Local SHAP (LGPD Art. 20)", ""])
        if sample_explanation is not None:
            lines.append(
                f"- **Explainer:** `{sample_explanation.explainer_kind}` | "
                f"**Erro de Aditividade:** `{sample_explanation.additivity_error:.2e}`"
            )
            lines.append(f"- **Resumo ao Titular:** {sample_explanation.summary_pt}")
        else:
            lines.append("- Nenhuma explicação individual anexada nesta execução.")

        lines.extend(["", "## 4. Matriz Regulatória (`P07` & `P08`)", ""])
        for fw in self._policy.regulatory_frameworks:
            lines.append(f"- **{fw.name}** (`{fw.id}`): {fw.article_ref}")

        dossier_text = "\n".join(lines) + "\n"
        dossier_path = safe_dir / "aia_ripd_dossier.md"
        dossier_path.write_bytes(dossier_text.encode("utf-8"))
        dossier_sha256 = hashlib.sha256(dossier_path.read_bytes()).hexdigest()

        manifest = {
            "schema_version": "1.0",
            "system_name": system_name,
            "dossier_file": dossier_path.name,
            "dossier_sha256": dossier_sha256,
            "fairness_passed": fairness_report.passed,
            "psi_stat": round(fairness_report.psi_stat, 6),
            "baseline_source": fairness_report.baseline_source,
            "proxy_warning_count": len(proxy_warnings),
            "frameworks": [fw.id for fw in self._policy.regulatory_frameworks],
        }
        manifest_bytes = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")
        manifest_path = safe_dir / "evidence_manifest.json"
        manifest_path.write_bytes(manifest_bytes)
        manifest_sha256 = hashlib.sha256(manifest_bytes).hexdigest()

        return DossierBundle(
            dossier_path=dossier_path,
            manifest_path=manifest_path,
            dossier_sha256=dossier_sha256,
            manifest_sha256=manifest_sha256,
        )
