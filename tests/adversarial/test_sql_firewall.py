"""Adversarial tests for CleanRoomSqlFirewall AST enforcement."""

from __future__ import annotations

from pathlib import Path

import pytest

from pcr_kit.cleanroom import CleanRoomPolicyViolationError, CleanRoomSqlFirewall
from pcr_kit.contracts import load_cleanroom_contract

CONTRACT_PATH = Path(__file__).resolve().parents[2] / "catalog" / "cleanroom_contract.yaml"


@pytest.fixture(scope="module")
def firewall() -> CleanRoomSqlFirewall:
    """Provide CleanRoomSqlFirewall loaded with canonical contract."""
    return CleanRoomSqlFirewall(load_cleanroom_contract(CONTRACT_PATH))


def test_valid_cleanroom_join_query_passes(firewall: CleanRoomSqlFirewall) -> None:
    """Approved aggregate query joining on psi_token must pass and strip comments."""
    sql = """
    /* approved partner query */
    SELECT
        a.region,
        COUNT(DISTINCT a.psi_token) AS unique_users,
        SUM(b.spend_brl) AS total_spend
    FROM party_a_customers a
    JOIN party_b_transactions b ON a.psi_token = b.psi_token
    WHERE b.channel = 'app'
    GROUP BY a.region
    LIMIT 20
    """
    validated = firewall.validate(sql)
    assert validated.tables == ("party_a_customers", "party_b_transactions")
    assert validated.dimensions == ("region",)
    assert "/*" not in validated.normalized_sql


@pytest.mark.parametrize(
    "malicious_sql",
    [
        "SELECT * FROM party_a_customers",
        "SELECT region, segment FROM party_a_customers",
        "SELECT region, COUNT(*) FROM party_a_customers GROUP BY region HAVING COUNT(*) = 1",
        "DROP TABLE party_a_customers",
        "ATTACH '/tmp/evil.db' AS evil",
        "COPY party_a_customers TO '/tmp/leak.csv'",
        "PRAGMA database_list",
        "INSTALL httpfs; LOAD httpfs",
        "SELECT COUNT(*) FROM read_parquet('secret.parquet')",
        "SELECT COUNT(*) FROM read_csv('secret.csv')",
        "SELECT COUNT(*) FROM read_json('secret.json')",
        "SELECT getenv('AWS_SECRET_ACCESS_KEY'), COUNT(*) FROM party_a_customers",
        "SELECT region, COUNT(*) FROM party_a_customers GROUP BY region; SELECT 1",
        "ＳＥＬＥＣＴ * ＦＲＯＭ party_a_customers",
        "SELECT region, COUNT(*) OVER () FROM party_a_customers GROUP BY region",
        "WITH cte AS (SELECT region FROM party_a_customers) SELECT COUNT(*) FROM cte",
        "SELECT region, COUNT(*) FROM party_a_customers GROUP BY region UNION ALL SELECT 'x', 1",
        "SELECT COUNT(*) FROM (SELECT * FROM party_a_customers)",
        "SELECT COUNT(*) FROM unauthorized_secret_table",
        (
            "SELECT COUNT(*) FROM party_a_customers a "
            "JOIN party_b_transactions b ON a.region = b.channel"
        ),
        "SELECT synthetic_cpf, COUNT(*) FROM party_a_customers GROUP BY synthetic_cpf",
        "SELECT region, COUNT(*) FROM party_a_customers GROUP BY region LIMIT 1",
    ],
)
def test_adversarial_sql_queries_are_blocked(
    firewall: CleanRoomSqlFirewall,
    malicious_sql: str,
) -> None:
    """Every adversarial SQL probe must raise CleanRoomPolicyViolationError."""
    with pytest.raises(CleanRoomPolicyViolationError):
        firewall.validate(malicious_sql)
