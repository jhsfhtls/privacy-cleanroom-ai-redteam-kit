"""Typer CLI `pcr` delegating strictly to PrivacyCleanroomRedteam."""

from __future__ import annotations

import json
import os
from collections.abc import Callable
from pathlib import Path
from typing import Annotated, Any, Literal

import typer

from pcr_kit.cleanroom import CleanRoomError
from pcr_kit.dp import DifferentialPrivacyError
from pcr_kit.sdk import PrivacyCleanroomRedteam
from pcr_kit.shield import ClientPathShieldError

app = typer.Typer(help="Privacy Clean Room, Ethical AI & OWASP Red Teaming CLI.")
cleanroom_app = typer.Typer(help="Data Clean Room AST firewall and DP query commands.")
ledger_app = typer.Typer(help="Privacy budget SQLite WAL ledger commands.")
fairness_app = typer.Typer(help="Algorithmic fairness and proxy-leakage audit commands.")
explain_app = typer.Typer(help="SHAP LGPD Art. 20 explanation commands.")
redteam_app = typer.Typer(help="Defensive OWASP LLM Top 10 red teaming commands.")
dossier_app = typer.Typer(help="PT-BR AIA / RIPD regulatory dossier generator.")

app.add_typer(cleanroom_app, name="cleanroom")
app.add_typer(ledger_app, name="ledger")
app.add_typer(fairness_app, name="fairness")
app.add_typer(explain_app, name="explain")
app.add_typer(redteam_app, name="redteam")
app.add_typer(dossier_app, name="dossier")


def _sdk_from_ctx(ctx: typer.Context) -> PrivacyCleanroomRedteam:
    state_dir = ctx.obj.get("state_dir") if isinstance(ctx.obj, dict) else None
    return PrivacyCleanroomRedteam(local_state_dir=state_dir)


def _run_and_emit(fn: Callable[[], dict[str, Any]]) -> None:
    try:
        payload = fn()
        typer.echo(json.dumps(payload, indent=2, ensure_ascii=False))
    except (
        CleanRoomError,
        DifferentialPrivacyError,
        ClientPathShieldError,
        ValueError,
    ) as exc:
        typer.echo(json.dumps({"error": type(exc).__name__, "detail": str(exc)}), err=True)
        raise typer.Exit(code=2) from exc


@app.callback()
def main_callback(
    ctx: typer.Context,
    state_dir: Annotated[
        Path | None,
        typer.Option("--state-dir", help="Override ~/.pcr-kit state directory."),
    ] = None,
) -> None:
    """Configure optional external state directory for CLI invocation."""
    env_dir = os.environ.get("PCR_STATE_DIR")
    resolved = state_dir or (Path(env_dir) if env_dir else None)
    ctx.obj = {"state_dir": resolved}


@cleanroom_app.command("validate-sql")
def cleanroom_validate_sql(ctx: typer.Context, sql: str) -> None:
    """Validate SQL query against CleanRoomSqlFirewall."""
    _run_and_emit(lambda: _sdk_from_ctx(ctx).validate_sql(sql))


@cleanroom_app.command("query")
def cleanroom_query(
    ctx: typer.Context,
    sql: str,
    profile: Literal["lab", "enterprise"] = typer.Option("lab", "--profile"),
    partnership_id: str = typer.Option("demo_partnership", "--partnership"),
    epsilon: float = typer.Option(0.5, "--epsilon"),
    deterministic_test: bool = typer.Option(False, "--deterministic-test"),
    test_seed: int | None = typer.Option(None, "--test-seed"),
) -> None:
    """Execute Clean Room query with PSI, DuckDB RO, DP noise, and ledger debit."""
    _run_and_emit(
        lambda: _sdk_from_ctx(ctx).cleanroom_query(
            sql,
            profile=profile,
            partnership_id=partnership_id,
            epsilon=epsilon,
            deterministic_test=deterministic_test,
            test_seed=test_seed,
        )
    )


@ledger_app.command("status")
def ledger_status(
    ctx: typer.Context,
    partnership_id: str = typer.Option("demo_partnership", "--partnership"),
) -> None:
    """Show privacy budget consumption status."""
    _run_and_emit(lambda: _sdk_from_ctx(ctx).ledger_status(partnership_id=partnership_id))


@ledger_app.command("verify")
def ledger_verify(ctx: typer.Context) -> None:
    """Verify SHA-256 hash-chain integrity of PrivacyBudgetLedger."""
    _run_and_emit(lambda: _sdk_from_ctx(ctx).ledger_verify())


@fairness_app.command("audit")
def fairness_audit(ctx: typer.Context, n_records: int = typer.Option(300, "--n-records")) -> None:
    """Run fairness metrics and proxy-leakage audit."""
    _run_and_emit(lambda: _sdk_from_ctx(ctx).fairness_audit(n_records=n_records))


@explain_app.command("individual")
def explain_individual(
    ctx: typer.Context, sample_index: int = typer.Option(0, "--sample-index")
) -> None:
    """Generate SHAP LGPD Art. 20 explanation in Brazilian Portuguese."""
    _run_and_emit(lambda: _sdk_from_ctx(ctx).explain_individual(sample_index=sample_index))


@redteam_app.command("run")
def redteam_run(
    ctx: typer.Context,
    target: Literal["hardened", "vulnerable"] = typer.Option("hardened", "--target"),
) -> None:
    """Run OWASP LLM Top 10 benign-canary probe suite."""
    _run_and_emit(lambda: _sdk_from_ctx(ctx).redteam_run(target=target))


@dossier_app.command("generate")
def dossier_generate(
    ctx: typer.Context,
    output_dir: Annotated[Path, typer.Option("--output-dir")],
    system_name: Annotated[str, typer.Option("--system-name")] = "CreditoVarejo",
) -> None:
    """Generate PT-BR AIA/RIPD dossier and SHA-256 manifest outside public repo."""
    _run_and_emit(
        lambda: _sdk_from_ctx(ctx).generate_dossier(output_dir, system_name=system_name)
    )


@app.command("eval")
def run_eval(ctx: typer.Context) -> None:
    """Run deterministic OWASP evals and emit C.O.R.E.-compatible JSON."""
    _run_and_emit(lambda: _sdk_from_ctx(ctx).run_evals())
