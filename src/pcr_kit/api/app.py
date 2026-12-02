"""FastAPI `/api/v1/*` endpoints delegating to PrivacyCleanroomRedteam."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Literal

import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict

from pcr_kit.cleanroom import (
    CleanRoomError,
    CleanRoomPolicyViolationError,
    DifferencingAttackDetectedError,
)
from pcr_kit.dp import DifferentialPrivacyError, PrivacyBudgetExhaustedError
from pcr_kit.sdk import PrivacyCleanroomRedteam
from pcr_kit.shield import ClientPathShieldError


class _SqlRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    sql: str


class _CleanRoomQueryRequest(_SqlRequest):
    profile: Literal["lab", "enterprise"] = "lab"
    partnership_id: str = "demo_partnership"
    epsilon: float = 0.5
    deterministic_test: bool = False
    test_seed: int | None = None


class _FairnessRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    n_records: int = 300


class _ExplainRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    sample_index: int = 0


class _RedTeamRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    target: Literal["hardened", "vulnerable"] = "hardened"


class _DossierRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    output_dir: str
    system_name: str = "CreditoVarejo"


def create_app(sdk: PrivacyCleanroomRedteam | None = None) -> FastAPI:
    """Create FastAPI app wired to a PrivacyCleanroomRedteam instance."""
    facade = sdk or PrivacyCleanroomRedteam()
    api = FastAPI(title="privacy-cleanroom-ai-redteam-kit", version="0.1.0")

    @api.exception_handler(CleanRoomPolicyViolationError)
    async def _policy_err(_: Request, exc: CleanRoomPolicyViolationError) -> JSONResponse:
        return JSONResponse(status_code=400, content={"error": exc.rule_id, "detail": exc.detail})

    @api.exception_handler(DifferencingAttackDetectedError)
    async def _diff_err(_: Request, exc: DifferencingAttackDetectedError) -> JSONResponse:
        return JSONResponse(status_code=403, content={"error": "DIFFERENCING", "detail": str(exc)})

    @api.exception_handler(PrivacyBudgetExhaustedError)
    async def _budget_err(_: Request, exc: PrivacyBudgetExhaustedError) -> JSONResponse:
        return JSONResponse(
            status_code=403, content={"error": "BUDGET_EXHAUSTED", "detail": str(exc)}
        )

    @api.exception_handler(ClientPathShieldError)
    async def _shield_err(_: Request, exc: ClientPathShieldError) -> JSONResponse:
        return JSONResponse(status_code=403, content={"error": "PATH_SHIELD", "detail": str(exc)})

    @api.exception_handler(CleanRoomError)
    @api.exception_handler(DifferentialPrivacyError)
    async def _domain_err(_: Request, exc: Exception) -> JSONResponse:
        return JSONResponse(
            status_code=400, content={"error": type(exc).__name__, "detail": str(exc)}
        )

    @api.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @api.post("/api/v1/cleanroom/validate-sql")
    def validate_sql(req: _SqlRequest) -> dict[str, Any]:
        return facade.validate_sql(req.sql)

    @api.post("/api/v1/cleanroom/query")
    def cleanroom_query(req: _CleanRoomQueryRequest) -> JSONResponse:
        result = facade.cleanroom_query(
            req.sql,
            profile=req.profile,
            partnership_id=req.partnership_id,
            epsilon=req.epsilon,
            deterministic_test=req.deterministic_test,
            test_seed=req.test_seed,
        )
        return JSONResponse(content=result, headers=result.get("headers", {}))

    @api.get("/api/v1/ledger/status")
    def ledger_status(partnership_id: str = "demo_partnership") -> dict[str, Any]:
        return facade.ledger_status(partnership_id=partnership_id)

    @api.get("/api/v1/ledger/verify")
    def ledger_verify() -> dict[str, Any]:
        return facade.ledger_verify()

    @api.post("/api/v1/fairness/audit")
    def fairness_audit(req: _FairnessRequest) -> dict[str, Any]:
        return facade.fairness_audit(n_records=req.n_records)

    @api.post("/api/v1/explain/individual")
    def explain_individual(req: _ExplainRequest) -> dict[str, Any]:
        return facade.explain_individual(sample_index=req.sample_index)

    @api.post("/api/v1/redteam/run")
    def redteam_run(req: _RedTeamRequest) -> dict[str, Any]:
        return facade.redteam_run(target=req.target)

    @api.post("/api/v1/dossier/generate")
    def generate_dossier(req: _DossierRequest) -> dict[str, Any]:
        return facade.generate_dossier(Path(req.output_dir), system_name=req.system_name)

    @api.post("/api/v1/eval")
    def run_eval() -> dict[str, Any]:
        return facade.run_evals()

    return api


def run_server(host: str = "127.0.0.1", port: int = 8040) -> None:
    """Start uvicorn bound strictly to loopback 127.0.0.1:8040 by default."""
    uvicorn.run(create_app(), host=host, port=port)
