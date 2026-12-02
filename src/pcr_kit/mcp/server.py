"""JSON-RPC 2.0 stdio MCP server wrapping tool outputs in <untrusted_data>."""

from __future__ import annotations

import json
import sys
from typing import Any

from pcr_kit.sdk import PrivacyCleanroomRedteam

_TOOL_DEFS: tuple[dict[str, Any], ...] = (
    {"name": "pcr_validate_sql", "description": "Validate Clean Room SQL via AST firewall."},
    {"name": "pcr_cleanroom_query", "description": "Execute Clean Room DP query."},
    {"name": "pcr_ledger_verify", "description": "Verify PrivacyBudgetLedger SHA-256 chain."},
    {"name": "pcr_fairness_audit", "description": "Audit model fairness and proxy leakage."},
    {"name": "pcr_explain_individual", "description": "Explain instance with SHAP Art. 20."},
    {"name": "pcr_redteam_run", "description": "Run OWASP LLM Top 10 benign-canary suite."},
    {"name": "pcr_eval", "description": "Export C.O.R.E. engine.py-compatible evals JSON."},
)


def wrap_untrusted_data(payload: Any) -> str:
    """Serialize payload as JSON wrapped inside escaped <untrusted_data> tags (OWASP LLM01/02)."""
    text = json.dumps(payload, indent=2, ensure_ascii=False)
    escaped = text.replace("</untrusted_data>", "&lt;/untrusted_data&gt;").replace(
        "<untrusted_data>", "&lt;untrusted_data&gt;"
    )
    return f"<untrusted_data>\n{escaped}\n</untrusted_data>"


def _dispatch_tool(
    name: str, args: dict[str, Any], sdk: PrivacyCleanroomRedteam
) -> dict[str, Any]:
    if name == "pcr_validate_sql":
        return sdk.validate_sql(str(args["sql"]))
    if name == "pcr_cleanroom_query":
        return sdk.cleanroom_query(
            str(args["sql"]),
            profile=args.get("profile", "lab"),
            partnership_id=str(args.get("partnership_id", "demo_partnership")),
            epsilon=float(args.get("epsilon", 0.5)),
            deterministic_test=bool(args.get("deterministic_test", False)),
            test_seed=args.get("test_seed"),
        )
    if name == "pcr_ledger_verify":
        return sdk.ledger_verify()
    if name == "pcr_fairness_audit":
        return sdk.fairness_audit(n_records=int(args.get("n_records", 300)))
    if name == "pcr_explain_individual":
        return sdk.explain_individual(sample_index=int(args.get("sample_index", 0)))
    if name == "pcr_redteam_run":
        return sdk.redteam_run(target=args.get("target", "hardened"))
    if name == "pcr_eval":
        return sdk.run_evals()
    raise ValueError(f"Unknown MCP tool: {name}")


def handle_jsonrpc_request(
    request: dict[str, Any],
    sdk: PrivacyCleanroomRedteam,
) -> dict[str, Any]:
    """Handle one JSON-RPC 2.0 MCP request and return a JSON-RPC 2.0 response."""
    req_id = request.get("id")
    method = str(request.get("method", ""))
    params = request.get("params") or {}

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {"protocolVersion": "2024-11-05", "serverInfo": {"name": "pcr-mcp"}},
        }
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": list(_TOOL_DEFS)}}
    if method == "tools/call":
        tool_name = str(params.get("name", ""))
        tool_args = params.get("arguments") or {}
        try:
            result = _dispatch_tool(tool_name, tool_args, sdk)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"content": [{"type": "text", "text": wrap_untrusted_data(result)}]},
            }
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32000, "message": str(exc)},
            }

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def main() -> None:
    """Run stdio JSON-RPC 2.0 MCP loop."""
    sdk = PrivacyCleanroomRedteam()
    for line in sys.stdin:
        cleaned = line.strip()
        if not cleaned:
            continue
        req = json.loads(cleaned)
        resp = handle_jsonrpc_request(req, sdk)
        sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
        sys.stdout.flush()
