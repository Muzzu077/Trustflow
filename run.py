"""
run.py — ASGI entry point for TrustFlow.

Exports `api.main.app`, which mounts modular domain routers under `/api`
and automatically registers `/api/v1/*` route aliases.
"""

from __future__ import annotations

from api.main import app as _starlette_app

app = _starlette_app
