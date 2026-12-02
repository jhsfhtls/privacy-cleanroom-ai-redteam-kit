# privacy-cleanroom-ai-redteam-kit

Stateless Open-Core engine for **Data Clean Rooms (Salted PSI + Bounded Differential Privacy)**, **Ethical AI Auditing (Fairness + SHAP + AIA/RIPD)**, and **Defensive OWASP LLM Top 10 Red Teaming**.

## Core Pillars

1. **Data Clean Room (`P06` / `POP_T_126`):** Ephemeral session-keyed `HMAC-SHA256` PSI, pre-ingestion minor exclusion (LGPD Art. 14), `sqlglot` AST SQL firewall on read-only DuckDB, *k*-anonymity / *l*-diversity enforcement, and anti-differencing guards.
2. **Bounded Differential Privacy:** Compile-time clipping bounds `[L, U]` and per-entity contribution caps `M`, OS CSPRNG (`secrets.SystemRandom`), and transactional `SQLite WAL` `PrivacyBudgetLedger` with SHA-256 hash-chain and Basic/Parallel/RDP accounting.
3. **Ethical AI & Explainability (`P08` / `POP_T_024`):** `DIR` Four-Fifths rule (`[0.80, 1.25]`), Equalized Odds, proxy-leakage detection (`NMI` / `Cramér's V`), SHAP Art. 20 Reason Codes, and PT-BR `AIA`/`RIPD` regulatory dossiers (`PL 2.338/2023`, `EU AI Act`, `BACEN 4.893`, `SOC 2`).
4. **Defensive AI Red Teaming (`P08` / `POP_T_021`):** `>= 60` benign-canary OWASP LLM Top 10 probes running 100% deterministically offline in CI (`USD 0.00`) with `evals/engine.py` JSON compatibility.

## Stateless Repository Boundary (`POP_T_154`)

This public repository contains **zero real PII**, **zero client artifacts**, **zero credentials**, and **zero destructive offensive payloads**. Local state routes to `~/.pcr-kit/` and real client deliverables route strictly outside the repository (`../operations/Clientes/<Client>/`).

## Standardized Interfaces (Target Roadmap)

- **Phase 00:** Foundation, YAML/Pydantic contracts, ADRs, `ClientPathShield`, and deterministic synthetic fixtures (`seed=42`).
- **Phase 01:** Data Clean Room engine (`EphemeralSaltedPsi`, `CleanRoomSqlFirewall`, DuckDB RO, anti-differencing).
- **Phase 02:** Bounded DP mechanisms & `PrivacyBudgetLedger` (`SQLite WAL` + hash-chain + RDP).
- **Phase 03:** Fairness auditor, IBGE baseline bridge, SHAP Reason Codes & PT-BR `AIA`/`RIPD` dossier generator.
- **Phase 04:** Defensive OWASP LLM Top 10 harness (`>= 60` benign-canary probes).
- **Phase 05:** Unified `PrivacyCleanroomRedteam` SDK, `pcr` CLI (`Typer`), `FastAPI /api/v1/*` (`127.0.0.1:8040`), and `pcr-mcp`.
