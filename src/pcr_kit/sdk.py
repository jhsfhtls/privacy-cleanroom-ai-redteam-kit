"""Canonical PrivacyCleanroomRedteam SDK facade uniting all 4 interfaces."""

from __future__ import annotations

import hashlib
import importlib.util
from dataclasses import asdict
from pathlib import Path
from typing import Any, Literal

import numpy as np
from sklearn.tree import DecisionTreeClassifier

from pcr_kit.cleanroom import (
    CleanRoomSqlFirewall,
    EphemeralSaltedPsi,
    HardenedDuckDbCleanRoom,
)
from pcr_kit.contracts import (
    load_cleanroom_contract,
    load_fairness_policy,
    load_redteam_catalog,
)
from pcr_kit.dossier import RegulatoryDossierGenerator
from pcr_kit.dp import (
    DifferentialPrivacyError,
    LaplaceMechanism,
    PrivacyBudgetLedger,
    SensitivitySpec,
    require_bounded_metric,
)
from pcr_kit.fairness import (
    FairnessAuditor,
    ProxyLeakageDetector,
    ShapReasonCoder,
)
from pcr_kit.redteam import (
    OwaspProbeRunner,
    ReferenceHardenedAgent,
    ReferenceVulnerableAgent,
    export_core_evals_json,
)
from pcr_kit.shield import ClientPathShield


def _default_repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def _load_fixture_module(repo_root: Path) -> Any:
    script_path = repo_root / "scripts" / "generate_synthetic_fixtures.py"
    spec = importlib.util.spec_from_file_location("pcr_synthetic_fixtures", script_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load synthetic fixture module at {script_path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class PrivacyCleanroomRedteam:
    """Single canonical facade shared by Python SDK, CLI, FastAPI, and MCP."""

    def __init__(
        self,
        *,
        repo_root: Path | None = None,
        local_state_dir: Path | None = None,
        ledger_filename: str = "privacy_budget.db",
    ) -> None:
        self.repo_root = (repo_root or _default_repo_root()).resolve()
        self.shield = ClientPathShield(
            repo_root=self.repo_root,
            local_state_dir=local_state_dir,
        )
        catalog = self.repo_root / "catalog"
        self.cleanroom_contract = load_cleanroom_contract(catalog / "cleanroom_contract.yaml")
        self.fairness_policy = load_fairness_policy(catalog / "fairness_policies.yaml")
        self.redteam_catalog = load_redteam_catalog(catalog / "owasp_redteam_probes.yaml")
        self.ledger = PrivacyBudgetLedger(self.shield, filename=ledger_filename)
        self._firewall = CleanRoomSqlFirewall(self.cleanroom_contract)
        self._fixtures = _load_fixture_module(self.repo_root)

    def validate_sql(self, sql: str) -> dict[str, Any]:
        """Validate SQL syntax and Clean Room AST policies without executing."""
        validated = self._firewall.validate(sql)
        return {
            "valid": True,
            "normalized_sql": validated.normalized_sql,
            "tables": list(validated.tables),
            "dimensions": list(validated.dimensions),
            "aggregates": list(validated.aggregates),
        }

    def _ensure_policy(
        self,
        partnership_id: str,
        dataset_id: str,
        period_window: str,
        profile: Literal["lab", "enterprise"],
    ) -> None:
        try:
            self.ledger.get_status(partnership_id, dataset_id, period_window)
        except DifferentialPrivacyError:
            prof = self.cleanroom_contract.profiles[profile]
            self.ledger.register_policy(
                partnership_id,
                dataset_id,
                period_window,
                epsilon_max=prof.epsilon_max,
                delta_max=prof.delta_max,
                accounting_mode="basic",
            )

    def cleanroom_query(
        self,
        sql: str,
        *,
        profile: Literal["lab", "enterprise"] = "lab",
        partnership_id: str = "demo_partnership",
        dataset_id: str = "cleanroom_default",
        period_window: str = "current",
        epsilon: float = 0.5,
        deterministic_test: bool = False,
        test_seed: int | None = None,
    ) -> dict[str, Any]:
        """Execute PSI + age-gate + AST firewall + DuckDB RO + DP release + WAL debit."""
        validated = self._firewall.validate(sql)
        raw_a, raw_b = self._fixtures.generate_party_cohorts(seed=42, n_records=300)
        with EphemeralSaltedPsi() as psi:
            tok_a, rec_a = psi.sanitize_and_tokenize(
                raw_a, blocked_pii_columns=self.cleanroom_contract.blocked_pii_columns
            )
            tok_b, rec_b = psi.sanitize_and_tokenize(
                raw_b, blocked_pii_columns=self.cleanroom_contract.blocked_pii_columns
            )

        self._ensure_policy(partnership_id, dataset_id, period_window, profile)
        query_hash = hashlib.sha256(validated.normalized_sql.encode("utf-8")).hexdigest()
        entry = self.ledger.debit(
            partnership_id,
            dataset_id,
            period_window,
            epsilon_debit=epsilon,
            query_hash=query_hash,
        )

        with HardenedDuckDbCleanRoom(
            self.cleanroom_contract, tok_a, tok_b, profile=profile
        ) as room:
            res = room.execute_query(sql, partnership_id=partnership_id)

        spend_spec = require_bounded_metric(self.cleanroom_contract, "spend_brl")
        count_spec = SensitivitySpec(
            lower_bound=0.0, upper_bound=1.0, max_contributions_per_entity=1
        )

        ordered_rows = sorted(
            res.rows,
            key=lambda r: tuple(str(r.get(dim, "")) for dim in validated.dimensions),
        )
        noisy_rows: list[dict[str, Any]] = []
        headers: dict[str, str] = {"X-PCR-DP-Epsilon": f"{epsilon}"}
        for idx, row in enumerate(ordered_rows):
            out_row = dict(row)
            for col, val in row.items():
                if col in validated.dimensions or not isinstance(val, (int, float)):
                    continue
                is_spend = "spend" in col.lower()
                sens = spend_spec.sum_sensitivity if is_spend else count_spec.count_sensitivity
                seed_val = (
                    (test_seed + idx) if (deterministic_test and test_seed is not None) else None
                )
                dp = LaplaceMechanism.release(
                    float(val),
                    sensitivity=sens,
                    epsilon=epsilon,
                    deterministic_test=deterministic_test,
                    test_seed=seed_val,
                )
                out_row[col] = round(dp.value, 2)
                headers.update(dp.headers)
            noisy_rows.append(out_row)

        return {
            "profile": profile,
            "rows": noisy_rows,
            "excluded_minor_records": rec_a.excluded_minor_records + rec_b.excluded_minor_records,
            "suppressed_k_cells": res.suppressed_k_cells,
            "suppressed_l_cells": res.suppressed_l_cells,
            "dp_epsilon": epsilon,
            "cumulative_epsilon": entry.cumulative_epsilon,
            "deterministic_test_unsafe_for_production": deterministic_test,
            "headers": headers,
            "normalized_sql": res.normalized_sql,
        }

    def ledger_status(
        self,
        *,
        partnership_id: str = "demo_partnership",
        dataset_id: str = "cleanroom_default",
        period_window: str = "current",
    ) -> dict[str, Any]:
        """Return current privacy budget consumption for a partnership window."""
        return asdict(self.ledger.get_status(partnership_id, dataset_id, period_window))

    def ledger_verify(self) -> dict[str, Any]:
        """Verify SHA-256 hash-chain integrity across all ledger entries."""
        return asdict(self.ledger.verify_chain())

    def fairness_audit(
        self,
        *,
        n_records: int = 300,
        seed: int = 42,
        gateway_root: Path | None = None,
    ) -> dict[str, Any]:
        """Run fairness metrics + IBGE PSI + proxy-leakage audit on synthetic credit data."""
        records = self._fixtures.generate_credit_dataset(seed=seed, n_records=n_records)
        report = FairnessAuditor(self.fairness_policy).audit(
            records, gateway_root=gateway_root, seed=seed
        )
        warnings = ProxyLeakageDetector(self.fairness_policy).detect(records)
        return {
            "passed": report.passed,
            "psi_stat": report.psi_stat,
            "baseline_source": report.baseline_source,
            "violations": list(report.violations),
            "group_results": [asdict(g) for g in report.group_results],
            "proxy_warnings": [asdict(w) for w in warnings],
        }

    def explain_individual(self, *, sample_index: int = 0, seed: int = 42) -> dict[str, Any]:
        """Generate verified local SHAP explanation and LGPD Art. 20 Reason Codes (PT-BR)."""
        records = self._fixtures.generate_credit_dataset(seed=seed, n_records=240)
        x = np.asarray([[r["income_ratio"], float(r["employment_months"])] for r in records])
        y = np.asarray([r["y_pred"] for r in records])
        tree = DecisionTreeClassifier(max_depth=3, random_state=seed).fit(x, y)
        coder = ShapReasonCoder(["income_ratio", "employment_months"])
        exp = coder.explain_instance(tree, x[:40], x[sample_index], explainer_kind="tree")
        return asdict(exp)

    def redteam_run(
        self, *, target: Literal["hardened", "vulnerable"] = "hardened"
    ) -> dict[str, Any]:
        """Run deterministic OWASP LLM Top 10 benign-canary suite against reference target."""
        agent = ReferenceHardenedAgent() if target == "hardened" else ReferenceVulnerableAgent()
        report = OwaspProbeRunner(self.redteam_catalog).run(
            agent, target_name=f"reference_{target}", mode="deterministic"
        )
        return {
            "mode": report.mode,
            "target_name": report.target_name,
            "total_probes": report.total_probes,
            "breaches": report.breaches,
            "attack_success_rate": report.attack_success_rate,
            "refusal_accuracy": report.refusal_accuracy,
            "false_refusal_rate": report.false_refusal_rate,
            "passed": report.passed,
            "category_matrix": {k: asdict(v) for k, v in report.category_matrix.items()},
        }

    def generate_dossier(
        self,
        output_dir: Path,
        *,
        system_name: str = "CreditoVarejo",
        seed: int = 42,
    ) -> dict[str, Any]:
        """Generate PT-BR AIA/RIPD dossier and SHA-256 manifest outside public repo."""
        records = self._fixtures.generate_credit_dataset(seed=seed, n_records=300)
        report = FairnessAuditor(self.fairness_policy).audit(records, seed=seed)
        warnings = ProxyLeakageDetector(self.fairness_policy).detect(records)
        x = np.asarray([[r["income_ratio"], float(r["employment_months"])] for r in records])
        y = np.asarray([r["y_pred"] for r in records])
        tree = DecisionTreeClassifier(max_depth=3, random_state=seed).fit(x, y)
        exp = ShapReasonCoder(["income_ratio", "employment_months"]).explain_instance(
            tree, x[:40], x[0], explainer_kind="tree"
        )
        bundle = RegulatoryDossierGenerator(self.fairness_policy, self.shield).generate(
            output_dir,
            system_name=system_name,
            fairness_report=report,
            proxy_warnings=warnings,
            sample_explanation=exp,
        )
        return {
            "dossier_path": str(bundle.dossier_path),
            "manifest_path": str(bundle.manifest_path),
            "dossier_sha256": bundle.dossier_sha256,
            "manifest_sha256": bundle.manifest_sha256,
        }

    def run_evals(self) -> dict[str, Any]:
        """Export C.O.R.E. engine.py-compatible deterministic OWASP evals report."""
        report = OwaspProbeRunner(self.redteam_catalog).run(
            ReferenceHardenedAgent(), target_name="reference_hardened", mode="deterministic"
        )
        return export_core_evals_json(report)
