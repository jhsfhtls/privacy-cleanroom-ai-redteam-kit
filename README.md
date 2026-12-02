# privacy-cleanroom-ai-redteam-kit

> **Stateless Privacy, Auditing & AI Security Engine:** Ephemeral Salted PSI + Bounded Differential Privacy Data Clean Rooms, Ethical AI Auditing (`SHAP` + Fairness + `AIA`/`RIPD`), and Defensive OWASP LLM Top 10 Red Teaming (`Python`, `DuckDB`, `sqlglot`, `scikit-learn`, `SHAP`, `FastAPI`, `MCP`).

---

## 1. Architecture & Core Pillars

```mermaid
flowchart LR
    IN["Synthetic Fixtures / External Inputs"] --> CR["Data Clean Room (HMAC-SHA256 PSI + sqlglot AST Firewall + DuckDB RO)"]
    CR --> DP["Bounded Differential Privacy + SQLite WAL Budget Ledger (SHA-256 Chain)"]
    IN --> AI["Ethical AI Auditor (DIR, Equalized Odds, NMI/Cramér's V, SHAP, AIA/RIPD)"]
    IN --> RT["Defensive OWASP LLM Top 10 Red-Team Harness (Offline Benign-Canary Probes)"]
    DP --> IFACE["SDK | CLI pcr | FastAPI /api/v1/* | MCP pcr-mcp"]
    AI --> IFACE
    RT --> IFACE
```

### Core Capabilities

1. **Data Clean Room:** Ephemeral session-keyed `HMAC-SHA256` Private Set Intersection (PSI), pre-ingestion minor exclusion (LGPD Art. 14), `sqlglot` AST SQL firewall over read-only DuckDB, *k*-anonymity / *l*-diversity enforcement, and anti-differencing guards.
2. **Bounded Differential Privacy:** Compile-time clipping bounds `[L, U]` and per-entity contribution caps `M`, OS CSPRNG (`secrets.SystemRandom`), and a transactional `SQLite WAL` `PrivacyBudgetLedger` with a SHA-256 hash chain and Basic/Parallel/RDP privacy accounting.
3. **Ethical AI & Explainability:** Disparate Impact Ratio (`DIR` Four-Fifths rule `[0.80, 1.25]`), Equalized Odds, proxy-leakage detection (`NMI` / `Cramér's V`), SHAP Art. 20 Reason Codes, and Portuguese `AIA`/`RIPD` regulatory dossiers aligned with `PL 2.338/2023`, `EU AI Act`, `BACEN 4.893`, and `SOC 2`.
4. **Defensive OWASP LLM Red Teaming:** Deterministic offline benign-canary probes mapped to OWASP LLM Top 10 categories with structured JSON evaluation output.

### Stateless Privacy Boundary

This public repository contains **zero real PII**, **zero client artifacts**, **zero credentials**, and **zero destructive offensive payloads**. Ephemeral local state routes to `~/.pcr-kit/`, while private deliverables remain strictly outside the repository tree.

---

## 2. Quickstart & Standardized Interfaces (`SDK == CLI == REST == MCP`)

```powershell
# Windows (PowerShell)
./scripts/bootstrap.ps1
```

```bash
# Linux / macOS
bash ./scripts/bootstrap.sh
```

```bash
# Clean Room SQL firewall, PSI join & ledger verification
pcr cleanroom validate-sql "SELECT a.region, COUNT(DISTINCT a.psi_token) AS users FROM party_a_customers a GROUP BY a.region"
pcr cleanroom query "SELECT a.region, COUNT(DISTINCT a.psi_token) AS users, SUM(b.spend_brl) AS total_spend FROM party_a_customers a JOIN party_b_transactions b ON a.psi_token = b.psi_token GROUP BY a.region" --deterministic-test --test-seed 42
pcr ledger verify

# Ethical AI auditing, SHAP reason codes & defensive red teaming
pcr fairness audit
pcr explain individual
pcr redteam run --target hardened
pcr eval

# FastAPI REST Gateway (strict loopback 127.0.0.1:8040) & stdio MCP server
uvicorn pcr_kit.api.app:create_app --factory --host 127.0.0.1 --port 8040
pcr-mcp
```

---

## 3. Repository Map

| Path | Purpose |
| :--- | :--- |
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) & [`docs/adr/`](docs/adr/) | System architecture and Architecture Decision Records (`ADR-001`..`ADR-005`) |
| [`catalog/`](catalog/) | Declarative fairness thresholds, DP policy configs, and OWASP LLM probe registries |
| [`src/pcr_kit/`](src/pcr_kit/) | Core Python SDK (`PrivacyCleanroomRedteam`), CLI (`pcr`), FastAPI app, and `pcr-mcp` server |
| [`scripts/`](scripts/) & [`tests/`](tests/) | Bootstrap utilities and deterministic offline test suite |
