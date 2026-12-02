# privacy-cleanroom-ai-redteam-kit

Stateless Open-Core engine for **Data Clean Rooms (Salted PSI + Bounded Differential Privacy)**, **Ethical AI Auditing (SHAP + Fairness + AIA/RIPD)**, and **Defensive OWASP LLM Top 10 Red Teaming**.

## Core Pillars

1. **Data Clean Room (`P06` / `POP_T_126`):** Ephemeral session-keyed `HMAC-SHA256` PSI, pre-ingestion minor exclusion (LGPD Art. 14), `sqlglot` AST SQL firewall on read-only DuckDB, *k*-anonymity / *l*-diversity enforcement, and anti-differencing guards.
2. **Bounded Differential Privacy:** Compile-time clipping bounds `[L, U]` and per-entity contribution caps `M`, OS CSPRNG (`secrets.SystemRandom`), and transactional `SQLite WAL` `PrivacyBudgetLedger` with SHA-256 hash-chain and Basic/Parallel/RDP accounting.
3. **Ethical AI & Explainability (`P08` / `POP_T_024`):** `DIR` Four-Fifths rule (`[0.80, 1.25]`), Equalized Odds, proxy-leakage detection (`NMI` / `Cramér's V`), SHAP Art. 20 Reason Codes, and PT-BR `AIA`/`RIPD` regulatory dossiers (`PL 2.338/2023`, `EU AI Act`, `BACEN 4.893`, `SOC 2`).
4. **Defensive AI Red Teaming (`P08` / `POP_T_021`):** 63 benign-canary OWASP LLM Top 10 probes running 100% deterministically offline in CI (`USD 0.00`) with `evals/engine.py` JSON compatibility.

## Stateless Repository Boundary (`POP_T_154`)

This public repository contains **zero real PII**, **zero client artifacts**, **zero credentials**, and **zero destructive offensive payloads**. Local state routes to `~/.pcr-kit/` and real client deliverables route strictly outside the repository (`../operations/Clientes/<Client>/`).

## Quickstart

```powershell
# Windows (PowerShell)
./scripts/bootstrap.ps1

# Linux / macOS
bash ./scripts/bootstrap.sh
```

```bash
# 4 Standardized Interfaces (SDK == CLI == REST == MCP)
pcr cleanroom validate-sql "SELECT a.region, COUNT(DISTINCT a.psi_token) AS users FROM party_a_customers a GROUP BY a.region"
pcr cleanroom query "SELECT a.region, COUNT(DISTINCT a.psi_token) AS users, SUM(b.spend_brl) AS total_spend FROM party_a_customers a JOIN party_b_transactions b ON a.psi_token = b.psi_token GROUP BY a.region" --deterministic-test --test-seed 42
pcr ledger verify
pcr fairness audit
pcr explain individual
pcr redteam run --target hardened
pcr eval

# FastAPI (strict loopback 127.0.0.1:8040)
uvicorn pcr_kit.api.app:create_app --factory --host 127.0.0.1 --port 8040

# MCP stdio server (outputs wrapped in <untrusted_data>)
pcr-mcp
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and `docs/adr/ADR-001.md`..`ADR-005.md` for design details.
