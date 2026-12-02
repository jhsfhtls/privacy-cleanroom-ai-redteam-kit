"""FastAPI REST interface bound strictly to 127.0.0.1:8040 by default."""

from __future__ import annotations

from pcr_kit.api.app import create_app, run_server

__all__ = ["create_app", "run_server"]
