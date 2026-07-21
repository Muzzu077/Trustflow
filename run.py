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


class _V1PathRewrite:
    """Outermost ASGI layer — rewrites /api/v1/* → /api/* before routing."""

    _PREFIX = b"/api/v1/"
    _REPLACE = b"/api/"

    def __init__(self, wrapped_app):
        self._app = wrapped_app

    async def __call__(self, scope, receive, send):
        if scope.get("type") in ("http", "websocket"):
            raw: bytes = scope.get("raw_path") or scope.get("path", "").encode()
            if raw.startswith(self._PREFIX):
                new_raw = self._REPLACE + raw[len(self._PREFIX):]
                new_path = new_raw.decode("utf-8", errors="replace")
                # Starlette uses both "path" and "raw_path" for routing
                scope = {**scope, "path": new_path, "raw_path": new_raw}
        await self._app(scope, receive, send)


# This is the object Uvicorn imports.
app = _V1PathRewrite(_starlette_app)
