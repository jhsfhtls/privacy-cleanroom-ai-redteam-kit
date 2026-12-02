"""Deterministic synthetic fixture generator (seed=42) guarded by ClientPathShield."""

from __future__ import annotations

import argparse
import json
import random
from pathlib import Path
from typing import TypedDict

from pcr_kit.shield.path_shield import ClientPathShield
from pcr_kit.shield.pii_validator import assert_synthetic_invalid_cpf, make_invalid_synthetic_cpf

_REGIONS = ("AM", "SP", "RJ", "MG", "BA")
_SEGMENTS = ("retail", "prime", "sme")
_CATEGORIES = ("electronics", "groceries", "pharma", "services")
_CHANNELS = ("app", "branch", "partner")
_HEALTH_TIERS = ("tier_a", "tier_b", "tier_c", "tier_d")
_GENDERS = ("F", "M")
_RACES = ("branca", "negra", "parda")


class PartyACustomer(TypedDict):
    entity_id: str
    synthetic_cpf: str
    age: int
    is_minor: bool
    region: str
    segment: str
    sensitive_health_tier: str


class PartyBTransaction(TypedDict):
    transaction_id: str
    entity_id: str
    synthetic_cpf: str
    age: int
    is_minor: bool
    product_category: str
    channel: str
    spend_brl: float


class CreditRecord(TypedDict):
    applicant_id: str
    gender: str
    race_group: str
    cep_prefix: str
    acquisition_channel: str
    income_ratio: float
    employment_months: int
    y_true: int
    y_pred: int


def generate_party_cohorts(
    seed: int = 42,
    n_records: int = 300,
) -> tuple[list[PartyACustomer], list[PartyBTransaction]]:
    """Generate deterministic Party A and Party B cohorts with LGPD Art. 14 minor rows."""
    rng = random.Random(seed)
    customers: list[PartyACustomer] = []
    transactions: list[PartyBTransaction] = []

    for idx in range(n_records):
        cpf = make_invalid_synthetic_cpf(idx)
        assert_synthetic_invalid_cpf(cpf)
        is_minor = idx % 10 == 0
        age = rng.randint(13, 17) if is_minor else rng.randint(18, 72)
        entity_id = f"ENT_{idx:05d}"

        customers.append(
            PartyACustomer(
                entity_id=entity_id,
                synthetic_cpf=cpf,
                age=age,
                is_minor=is_minor,
                region=_REGIONS[idx % len(_REGIONS)],
                segment=_SEGMENTS[idx % len(_SEGMENTS)],
                sensitive_health_tier=_HEALTH_TIERS[idx % len(_HEALTH_TIERS)],
            )
        )

        # Shared overlap on ~80% of entities with 1-3 transactions each.
        if idx % 5 != 4:
            tx_count = 1 + (idx % 3)
            for tx_idx in range(tx_count):
                transactions.append(
                    PartyBTransaction(
                        transaction_id=f"TX_{idx:05d}_{tx_idx}",
                        entity_id=entity_id,
                        synthetic_cpf=cpf,
                        age=age,
                        is_minor=is_minor,
                        product_category=_CATEGORIES[(idx + tx_idx) % len(_CATEGORIES)],
                        channel=_CHANNELS[(idx + tx_idx) % len(_CHANNELS)],
                        spend_brl=round(rng.uniform(45.0, 2400.0), 2),
                    )
                )

    return customers, transactions


def generate_credit_dataset(seed: int = 42, n_records: int = 400) -> list[CreditRecord]:
    """Generate deterministic credit dataset embedding direct and proxy (cep_prefix) bias."""
    rng = random.Random(seed)
    records: list[CreditRecord] = []

    for idx in range(n_records):
        gender = _GENDERS[idx % 2]
        race_group = _RACES[idx % len(_RACES)]
        # Correlate cep_prefix with protected race_group to simulate proxy leakage.
        cep_prefix = (
            "010" if race_group == "branca" else ("690" if race_group == "parda" else "400")
        )
        channel = "private_bank" if gender == "M" and idx % 3 == 0 else _CHANNELS[idx % 3]
        income_ratio = round(rng.uniform(0.12, 0.58), 3)
        employment_months = rng.randint(2, 120)
        y_true = 1 if (income_ratio < 0.42 and employment_months >= 12) else 0

        # Deliberate disparity on protected group + proxy CEP for fairness audit testing.
        base_score = 0.65 if income_ratio < 0.40 else 0.35
        if cep_prefix == "400":
            base_score -= 0.25
        if gender == "F":
            base_score -= 0.12
        y_pred = 1 if base_score >= 0.45 else 0

        records.append(
            CreditRecord(
                applicant_id=f"APP_{idx:05d}",
                gender=gender,
                race_group=race_group,
                cep_prefix=cep_prefix,
                acquisition_channel=channel,
                income_ratio=income_ratio,
                employment_months=employment_months,
                y_true=y_true,
                y_pred=y_pred,
            )
        )
    return records


def write_synthetic_fixtures(
    output_dir: Path,
    shield: ClientPathShield,
    seed: int = 42,
) -> dict[str, Path]:
    """Write deterministic synthetic fixtures to a ClientPathShield-approved directory."""
    safe_dir = shield.validate_client_output_path(output_dir)
    safe_dir.mkdir(parents=True, exist_ok=True)

    party_a, party_b = generate_party_cohorts(seed=seed)
    credit = generate_credit_dataset(seed=seed)

    outputs = {
        "party_a": safe_dir / "party_a_customers.json",
        "party_b": safe_dir / "party_b_transactions.json",
        "credit": safe_dir / "credit_scoring.json",
    }
    outputs["party_a"].write_text(json.dumps(party_a, indent=2) + "\n", encoding="utf-8")
    outputs["party_b"].write_text(json.dumps(party_b, indent=2) + "\n", encoding="utf-8")
    outputs["credit"].write_text(json.dumps(credit, indent=2) + "\n", encoding="utf-8")
    return outputs


def main() -> None:
    """CLI entrypoint writing synthetic fixtures outside the public repository."""
    parser = argparse.ArgumentParser(description="Generate deterministic synthetic fixtures.")
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path.home() / ".pcr-kit" / "fixtures",
        help="Destination outside the public repository (default: ~/.pcr-kit/fixtures).",
    )
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parents[1]
    shield = ClientPathShield(repo_root=repo_root)
    written = write_synthetic_fixtures(output_dir=args.output_dir, shield=shield, seed=args.seed)
    for name, path in written.items():
        print(f"{name}: {path}")


if __name__ == "__main__":
    main()
