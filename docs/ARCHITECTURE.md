# Architecture — `privacy-cleanroom-ai-redteam-kit`

## Overview

`privacy-cleanroom-ai-redteam-kit` is a 100% stateless Open-Core engine built around five architectural decisions (`docs/adr/ADR-001.md`..`ADR-005.md`) and a single canonical Python facade (`PrivacyCleanroomRedteam`).

```mermaid
flowchart TD
    PARTY["Synthetic Cohorts (Party A/B) or IBGE Baseline"] --> PSI["EphemeralSaltedPsi (HKDF + HMAC-SHA256) + Age-Gate LGPD Art. 14"]
    PSI --> AST{"CleanRoomSqlFirewall (sqlglot AST) + AntiDifferencingGuard"}
    AST -->|"Policy / Differencing Violation"| BLK["CleanRoomPolicyViolationError / DifferencingAttackDetectedError"]
    AST -->|"Approved Aggregate"| DP["SensitivityClipper [L,U,M] + Laplace/AnalyticGaussian CSPRNG"]
    DP <-->|"Atomic WAL + Hash-Chain"| LEDGER["PrivacyBudgetLedger (SQLite WAL Basic/Parallel/RDP)"]
    MODEL["Tabular Credit/Risk Model"] --> FAIR["FairnessAuditor + ProxyLeakageDetector + ShapReasonCoder (Art. 20)"]
    AGENT["Hardened/Vulnerable Mock or 127.0.0.1 Target"] --> RED["OwaspProbeRunner (63 Benign-Canary Probes)"]
    DP --> SDK["PrivacyCleanroomRedteam + ClientPathShield (POP_T_154)"]
    FAIR --> SDK
    RED --> SDK
    SDK --> DOSSIER["PT-BR AIA/RIPD Dossier + SHA-256 Manifest"]
    SDK --> IFACES["SDK | CLI pcr | FastAPI 127.0.0.1:8040 | pcr-mcp (<untrusted_data>)"]
```

## Module Layout

- `src/pcr_kit/shield/`: `ClientPathShield` (`POP_T_154`) and `SyntheticPiiValidator` (Mod-11 CPF rejection + secret regex scan).
- `src/pcr_kit/contracts/`: Strict Pydantic v2 loaders for `catalog/*.yaml`.
- `src/pcr_kit/cleanroom/`: `EphemeralSaltedPsi`, `CleanRoomSqlFirewall` (`sqlglot`), `HardenedDuckDbCleanRoom` (`read_only=True`, `enable_external_access=false`, `lock_configuration=true`), *k*-anonymity, *l*-diversity, and `AntiDifferencingGuard`.
- `src/pcr_kit/dp/`: Compile-time `SensitivitySpec`/`SensitivityClipper`, CSPRNG `LaplaceMechanism` and `AnalyticGaussianMechanism`, and `SQLite WAL` `PrivacyBudgetLedger`.
- `src/pcr_kit/fairness/` & `src/pcr_kit/dossier/`: `FairnessAuditor`, `ProxyLeakageDetector`, `ShapReasonCoder`, and `RegulatoryDossierGenerator`.
- `src/pcr_kit/redteam/`: 63 benign-canary OWASP LLM Top 10 probes, `ReferenceHardenedAgent`, `ReferenceVulnerableAgent`, `HttpTargetAdapter` (anti-SSRF), and `export_core_evals_json`.
- `src/pcr_kit/sdk.py`, `cli.py`, `api/app.py`, `mcp/server.py`: 4-interface parity layer.
