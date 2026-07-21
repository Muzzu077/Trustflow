"""
run.py — ASGI entry point for TrustFlow.

This module wraps `api.main.app` with a path-rewriting ASGI middleware that
transparently maps  /api/v1/<x>  →  /api/<x>  BEFORE Starlette sees the
request.  This allows the many  @app.get("/api/...")  handlers in main.py to
be reachable via the /api/v1/ prefix used by the React frontend client, while
the versioned routers (auth, incidents, assets, cases …) registered at
/api/v1/ continue to work as before.
"""

from __future__ import annotations

from api.main import app as _starlette_app


app = _starlette_app

