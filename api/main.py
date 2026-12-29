"""
TrustFlow FastAPI Backend Entry Point (Modular Architecture)
REST + WebSocket API for the React frontend dashboard.
Multi-tenant SaaS with JWT auth and API key support.
"""
import sys
import os
import asyncio
import json
import logging
import time
from contextlib import asynccontextmanager

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from dotenv import load_dotenv
load_dotenv(os.path.join(os.path.dirname(__file__), '..', '.env'))


class JSONFormatter(logging.Formatter):
    def format(self, record):
        log_record = {
            "timestamp": self.formatTime(record, self.datefmt),
            "level": record.levelname,
            "message": record.getMessage(),
            "module": record.module,
            "filename": record.filename,
            "lineno": record.lineno
        }
        if record.exc_info:
            log_record["exc_info"] = self.formatException(record.exc_info)
        return json.dumps(log_record)


json_handler = logging.StreamHandler()
json_handler.setFormatter(JSONFormatter())

for logger_name in ["uvicorn.access", "uvicorn.error", "fastapi"]:
    l = logging.getLogger(logger_name)
    l.handlers = [json_handler]
    l.propagate = False

root_logger = logging.getLogger()
root_logger.addHandler(json_handler)
root_logger.setLevel(logging.INFO)

from fastapi import Depends, FastAPI, HTTPException, Request, WebSocket
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import PlainTextResponse

from src import metrics as _metrics
from src.database import db, User
from src.auth import decode_access_token
from utils.telegram_bot import start_polling_thread as start_telegram_bot


# ─── WebSocket Connection Manager & Broadcaster ──────────────────────────────

class ConnectionManager:
    def __init__(self):
        self.connections: dict = {}

    async def connect(self, websocket: WebSocket, tenant_id: int, user_role: str):
        await websocket.accept()
        self.connections[websocket] = {"tenant_id": tenant_id, "user_role": user_role}

    def disconnect(self, websocket: WebSocket):
        self.connections.pop(websocket, None)

    async def broadcast_to_tenant(self, message: dict, event_tenant_id):
        dead = []
        for ws, ctx in list(self.connections.items()):
            # Strict tenant scoping: never send frames or side-channel heartbeats to other tenants
            if ctx["user_role"] != "admin" and ctx["tenant_id"] != event_tenant_id:
                continue
            try:
                await ws.send_json(message)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.disconnect(ws)


manager = ConnectionManager()
_last_broadcast_event_id = 0


async def broadcast_live_events():
    global _last_broadcast_event_id
    while True:
        try:
            events, _ = db.fetch_events_paginated(
                page=1, limit=200, min_risk=0, tenant_id=None, user_role="admin"
            )
            new_events = []
            for e in events:
                if e.id > _last_broadcast_event_id:
                    new_events.append(e)
                    _last_broadcast_event_id = e.id

            for event in reversed(new_events):
                payload = {
                    "type": "new_event",
                    "data": {
                        "id": event.id,
                        "timestamp": event.timestamp.isoformat(),
                        "user": event.user,
                        "action": event.action,
                        "ip": event.ip,
                        "risk_score": event.risk_score,
                        "attack_type": event.attack_type or "unknown",
                        "country": event.country or "UNKNOWN",
                        "status": event.status,
                        "resource": event.resource
                    }
                }
                await manager.broadcast_to_tenant(payload, event.tenant_id)
        except Exception:
            pass
        await asyncio.sleep(15)


async def forward_live_from_redis():
    global _last_broadcast_event_id
    while True:
        pubsub = None
        try:
            import redis.asyncio as aioredis
            url = os.getenv("REDIS_URL", "redis://localhost:6379/0")
            r = aioredis.from_url(url, socket_connect_timeout=2, decode_responses=True)
            pubsub = r.pubsub()
            await pubsub.subscribe("trustflow:live")
            async for msg in pubsub.listen():
                if msg.get("type") != "message":
                    continue
                try:
                    wrapper = json.loads(msg["data"])
                    payload = wrapper.get("payload") or {}
                    tenant_id = wrapper.get("tenant_id")
                    event_id = (payload.get("data") or {}).get("id") or 0
                    if event_id > _last_broadcast_event_id:
                        _last_broadcast_event_id = event_id
                    await manager.broadcast_to_tenant(payload, tenant_id)
                except Exception:
                    continue
        except asyncio.CancelledError:
            raise
        except Exception:
            pass
        finally:
            try:
                if pubsub is not None:
                    await pubsub.close()
            except Exception:
                pass
        await asyncio.sleep(10)


@asynccontextmanager
async def lifespan(app: FastAPI):
    task = asyncio.create_task(broadcast_live_events())
    bridge = asyncio.create_task(forward_live_from_redis())
    start_telegram_bot()
    yield
    task.cancel()
    bridge.cancel()


# ─── App Setup ────────────────────────────────────────────────────────────────

app = FastAPI(
    title="TrustFlow API",
    description="Hybrid Threat Detection, Automated Response & Security Operations Platform",
    version="1.0.0",
    lifespan=lifespan
)

_cors_default = "http://localhost:3000,http://localhost:5173,http://127.0.0.1:3000,http://127.0.0.1:5173"
_cors_env = os.getenv("CORS_ALLOWED_ORIGINS", _cors_default)
_cors_origins = [o.strip() for o in _cors_env.split(",") if o.strip()]

app.add_middleware(
    CORSMiddleware,
    allow_origins=_cors_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-API-Key", "Accept", "Accept-Language", "Content-Language"],
)


@app.middleware("http")
async def _security_headers_and_metrics(request: Request, call_next):
    t0 = time.perf_counter()
    try:
        response = await call_next(request)
        status = str(response.status_code)
    except Exception:
        status = "500"
        raise
    else:
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        if request.url.scheme == "https" or request.headers.get("x-forwarded-proto") == "https":
            response.headers.setdefault("Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload")
        return response
    finally:
        elapsed = time.perf_counter() - t0
        # Use matched route template only to avoid unbounded cardinality DoS on 404s
        route_obj = request.scope.get("route")
        route = getattr(route_obj, "path", None) or "__unmatched__"
        labels = {"method": request.method, "path": route, "status": status}
        _metrics.counter_inc(
            "trustflow_http_requests_total",
            "Total HTTP requests handled by the API",
            labels=labels,
        )
        _metrics.histogram_observe(
            "trustflow_http_request_duration_seconds",
            elapsed,
            "HTTP request duration in seconds",
            labels={"method": request.method, "path": route},
        )


@app.get("/metrics", include_in_schema=False, response_class=PlainTextResponse)
def prometheus_metrics(request: Request):
    metrics_token = os.getenv("METRICS_TOKEN", "").strip()
    auth_header = request.headers.get("Authorization", "")
    if metrics_token:
        if auth_header != f"Bearer {metrics_token}":
            raise HTTPException(status_code=401, detail="Unauthorized metrics scrape")
    elif auth_header.startswith("Bearer "):
        payload = decode_access_token(auth_header[7:])
        if not payload or payload.get("role") != "admin":
            raise HTTPException(status_code=403, detail="Admin role required")
    else:
        # In production (METRICS_TOKEN unset), only allow loopback scraping
        client_host = request.client.host if request.client else ""
        if client_host not in ("127.0.0.1", "::1", "testclient"):
            raise HTTPException(status_code=401, detail="Authentication required for /metrics")
    return PlainTextResponse(
        _metrics.render_prometheus(),
        media_type="text/plain; version=0.0.4; charset=utf-8",
    )


# ─── Include Modular Domain Routers ──────────────────────────────────────────

from api.auth import router as auth_router
from api.admin import router as admin_router
from api.incidents import router as incidents_router
from api.cases import router as cases_router
from api.assets import router as assets_router
from api.hunting import router as hunting_router
from api.playbooks import router as playbooks_router
from api.asm import router as asm_router
from api.ingest import router as ingest_router
from api.copilot import router as copilot_router
from api.compliance import router as compliance_router
from api.health import router as health_router
from api.websocket import router as websocket_router

app.include_router(auth_router, prefix="/api")
app.include_router(admin_router, prefix="/api")
app.include_router(incidents_router, prefix="/api")
app.include_router(cases_router, prefix="/api")
app.include_router(assets_router, prefix="/api")
app.include_router(hunting_router, prefix="/api")
app.include_router(playbooks_router, prefix="/api")
app.include_router(asm_router, prefix="/api")
app.include_router(ingest_router, prefix="/api")
app.include_router(copilot_router, prefix="/api")
app.include_router(compliance_router, prefix="/api")
app.include_router(health_router)
app.include_router(websocket_router)
app.include_router(websocket_router, prefix="/api")


# ─── API v1 Route Aliases ─────────────────────────────────────────────────────

def _register_v1_aliases():
    """Register /api/v1/<x> aliases for any /api/<x> HTTP routes missing a v1 mirror."""
    from fastapi.routing import APIRoute
    _API_PREFIX = "/api/"
    _V1_PREFIX = "/api/v1/"

    existing_v1 = {
        r.path
        for r in app.routes
        if isinstance(r, APIRoute) and r.path.startswith(_V1_PREFIX)
    }

    to_alias = [
        r for r in list(app.routes)
        if isinstance(r, APIRoute)
        and r.path.startswith(_API_PREFIX)
        and not r.path.startswith(_V1_PREFIX)
    ]

    added = 0
    for route in to_alias:
        v1_path = _V1_PREFIX + route.path[len(_API_PREFIX):]
        if v1_path in existing_v1:
            continue

        app.add_api_route(
            v1_path,
            route.endpoint,
            methods=route.methods,
            response_model=route.response_model,
            status_code=route.status_code,
            tags=route.tags or [],
            dependencies=route.dependencies,
            summary=(route.summary or "") + " (v1 alias)",
            include_in_schema=False,
            response_class=route.response_class,
        )
        existing_v1.add(v1_path)
        added += 1

    logging.getLogger(__name__).info(f"Registered {added} /api/v1/ route aliases.")


_register_v1_aliases()


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("api.main:app", host="0.0.0.0", port=8000, reload=True)
