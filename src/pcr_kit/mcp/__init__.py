"""Read-only/governed MCP stdio server with <untrusted_data> wrapping."""

from __future__ import annotations

from pcr_kit.mcp.server import handle_jsonrpc_request, main, wrap_untrusted_data

__all__ = ["handle_jsonrpc_request", "main", "wrap_untrusted_data"]
