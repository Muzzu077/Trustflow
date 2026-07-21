"""
TrustFlow FastAPI Backend
REST + WebSocket API for the React frontend dashboard.
Multi-tenant SaaS with JWT auth and API key support.
"""
import sys
import os

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from dotenv import load_dotenv
load_dotenv(os.path.join(os.path.dirname(__file__), '..', '.env'))

import logging
import json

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

# Override default loggers with structured JSON logger
for logger_name in ["uvicorn.access", "uvicorn.error", "fastapi"]:
    l = logging.getLogger(logger_name)
    l.handlers = [json_handler]
    l.propagate = False

root_logger = logging.getLogger()
root_logger.addHandler(json_handler)
root_logger.setLevel(logging.INFO)

import asyncio  # noqa: E402
import io  # noqa: E402
import json  # noqa: E402
import random as _random  # noqa: E402
import re as _re  # noqa: E402
import time  # noqa: E402
from contextlib import asynccontextmanager  # noqa: E402
from datetime import datetime, timedelta  # noqa: E402
from typing import List, Optional  # noqa: E402
from urllib.parse import unquote as _url_decode  # noqa: E402

import pandas as pd  # noqa: E402
from fastapi import (  # noqa: E402
    BackgroundTasks,
    Body,
    Depends,
    FastAPI,
    File,
    HTTPException,
    Query,
    Request,
    Response,
    UploadFile,
    Form,
    WebSocket,
    WebSocketDisconnect,
)
from fastapi.middleware.cors import CORSMiddleware  # noqa: E402
from fastapi.responses import PlainTextResponse  # noqa: E402
from pydantic import BaseModel  # noqa: E402

from src import metrics as _metrics  # noqa: E402

from src.database import db, User, ApiKey, Application, NotificationPreference, Playbook, LogEvent, Asset, Vulnerability, Case, CaseComment, AuditLog, AsmFinding, Incident  # noqa: E402
from src.auth import (  # noqa: E402
    hash_password, verify_password,
    create_access_token, create_refresh_token, create_mfa_token, decode_token,
    get_current_user, revoke_refresh_token, validate_refresh_token,
    require_admin, AuthenticationError, blacklist_token,
    create_password_reset_token, verify_password_reset_token,
    PASSWORD_RESET_EXPIRE_MINUTES,
)
from utils.mailer import send_email as _send_email_smtp, render_password_reset_email, is_configured as _mailer_configured  # noqa: E402
from src.api_keys import generate_api_key, get_api_key_user  # noqa: E402
from src.attack_graph import build_graph, graph_to_json, get_attack_chains  # noqa: E402
from src.ml_engine import get_ml_metrics  # noqa: E402
from src.threat_intel import check_ip, get_known_bad_ips  # noqa: E402
from src.response_engine import execute_response, get_response_log, get_blocked_ips, get_disabled_accounts  # noqa: E402
from src.mitre_mapping import get_mitre_mapping, get_all_techniques  # noqa: E402
from src.explainability_shap import load_cached_shap, get_static_feature_importance  # noqa: E402
from src.threat_predictor import get_prediction_from_db_events  # noqa: E402
from src.ueba import analyze_event_ueba, get_user_profile, get_all_profiles  # noqa: E402
from src.event_pipeline import (  # noqa: E402
    process_sdk_event,
    _analyze_sdk_event, _ip_to_country, _map_http_status, _parse_sdk_timestamp,
    _THREAT_PATTERNS, _COMPILED_PATTERNS,
)
from src.soar_playbooks import get_all_playbooks, evaluate_playbook, execute_playbook  # noqa: E402
from src.osint_feeds import get_feed_summary, check_ip_osint, fetch_urlhaus_recent  # noqa: E402
from src.feedback_loop import record_feedback, get_feedback_stats, get_drift_metrics  # noqa: E402
from src.adversarial_test import run_adversarial_tests, get_cached_results  # noqa: E402
from src.threat_intel_extended import extended_check_ip, check_domain_virustotal  # noqa: E402
from utils.telegram_alerter import send_system_status, get_bot_info  # noqa: E402
from utils.gemini_client import generate_security_summary  # noqa: E402
from utils.alert_dispatcher import dispatch_alert, dispatch_alert_for_user  # noqa: E402
from utils.log_parsers import parse_log_file  # noqa: E402
from utils.telegram_bot import start_polling_thread as start_telegram_bot  # noqa: E402

# ─── Access Token Blacklist (for logout) ─────────────────────────────────────
_revoked_access_tokens: set = set()

# ─── Helpers: tenant scoping ────────────────────────────────────────────────

def _tenant_args(user: User) -> dict:
    """Return tenant_id and user_role kwargs for DB queries."""
    if user is None:
        raise AuthenticationError("Authentication required")
    return {"tenant_id": user.id, "user_role": user.role}

# ─── Self-Logging: track TrustFlow's own auth events ────────────────────────

def _get_client_ip(request: Request) -> str:
    """Extract the real client IP from proxy headers, falling back to direct connection."""
    forwarded = request.headers.get("X-Forwarded-For", "")
    if forwarded:
        return forwarded.split(",")[0].strip()
    real_ip = request.headers.get("X-Real-IP", "")
    if real_ip:
        return real_ip.strip()
    if request.client:
        return request.client.host
    return "unknown"


async def _log_auth_event(
    *,
    email: str,
    ip: str,
    action: str,
    resource: str,
    status: str,
    tenant_id: int | None = None,
    detail: str = "",
):
    """Record a TrustFlow platform auth event as a LogEvent.

    Runs the same threat-detection pipeline that SDK-ingested events go
    through, so failed logins trigger brute-force detection, show up on
    the live feed, and create incidents when risk exceeds the threshold.
    """
    from datetime import datetime as _dt

    ts = _dt.utcnow()
    status_norm = "failure" if status == "failure" else "success"

    # Run the same lightweight threat detection used for SDK events.
    # _analyze_sdk_event is defined further down; it's available at call
    # time because this function is only called from route handlers.
    analysis = _analyze_sdk_event(action, status_norm, resource, ip)
    country = _ip_to_country(ip)
    risk = analysis["risk_score"]

    # UEBA analysis
    try:
        ueba_event = {
            "user": email or "anonymous",
            "ip": ip,
            "country": country,
            "action": action,
            "resource": resource,
            "hour": ts.hour,
            "timestamp": ts.isoformat(),
        }
        ueba_anomalies = analyze_event_ueba(ueba_event)
        for anomaly in ueba_anomalies:
            risk = min(100, risk + anomaly.get("risk_boost", 0))
    except Exception:
        pass

    # Tier clamping (same logic as SDK ingest)
    _MEDIUM_ATTACKS = {"xss", "directory_traversal", "ssrf", "port_scan"}
    _HIGH_ATTACKS = {"sql_injection", "command_injection", "malware_upload",
                     "data_exfiltration", "privilege_escalation", "brute_force"}
    atype = analysis["attack_type"]
    if atype == "normal":
        risk = min(risk, 30.0)
    elif atype in _MEDIUM_ATTACKS:
        risk = max(31.0, min(risk, 65.0))
    elif atype in _HIGH_ATTACKS:
        risk = max(66.0, risk)

    explanation = analysis["explanation"]
    if detail:
        explanation = f"{explanation} | {detail}"

    event_dict = {
        "timestamp": ts,
        "user": email or "anonymous",
        "role": "platform",
        "ip": ip,
        "action": action,
        "status": status_norm,
        "resource": resource,
        "anomaly_score": 0.0,
        "risk_score": risk,
        "time_risk": 0.0,
        "role_risk": 0.0,
        "resource_risk": 0.0,
        "explanation": explanation,
        "attack_type": analysis["attack_type"],
        "ml_confidence": analysis["ml_confidence"],
        "country": country,
        "threat_intel_score": 0.0,
        "threat_intel_reason": "",
        "response_actions": "",
        "tenant_id": tenant_id,
        "application_id": None,
    }

    event_id, incident_id = db.insert_event(event_dict)

    # Broadcast to live feed (same as SDK ingest)
    if event_id:
        try:
            live_payload = {
                "type": "new_event",
                "data": {
                    "id": event_id,
                    "timestamp": ts.isoformat(),
                    "user": event_dict["user"],
                    "action": event_dict["action"],
                    "ip": event_dict["ip"],
                    "risk_score": round(risk, 1),
                    "attack_type": event_dict["attack_type"],
                    "country": country,
                    "status": status_norm,
                    "resource": resource,
                },
            }
            global _last_broadcast_event_id
            if event_id > _last_broadcast_event_id:
                _last_broadcast_event_id = event_id
            await manager.broadcast_to_tenant(live_payload, tenant_id)
        except Exception:
            pass

    return event_id, incident_id

# ─── WebSocket Connection Manager ────────────────────────────────────────────

class ConnectionManager:
    """Per-tenant WebSocket fan-out.

    Each connection carries (tenant_id, user_role). Events are routed
    only to connections whose tenant matches the event's tenant_id, or
    to admin connections (which see everything for ops monitoring).
    """
    def __init__(self):
        # connection -> {"tenant_id": int, "user_role": str}
        self.connections: dict = {}

    async def connect(self, websocket: WebSocket, tenant_id: int, user_role: str):
        await websocket.accept()
        self.connections[websocket] = {"tenant_id": tenant_id, "user_role": user_role}

    def disconnect(self, websocket: WebSocket):
        self.connections.pop(websocket, None)

    async def broadcast_to_tenant(self, message: dict, event_tenant_id):
        """Send message to every connection that should see this event."""
        dead = []
        for ws, ctx in list(self.connections.items()):
            # Admins see all tenants' traffic; users see only their own.
            if ctx["user_role"] != "admin" and ctx["tenant_id"] != event_tenant_id:
                continue
            try:
                await ws.send_json(message)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.disconnect(ws)

manager = ConnectionManager()

# ─── Background Task: Event Broadcaster ──────────────────────────────────────

_last_broadcast_event_id = 0

async def broadcast_live_events():
    """Safety-net poller for the live feed.

    /api/v1/ingest now broadcasts events immediately, so this loop is
    primarily a fallback for events written via paths that don't push
    (legacy ingestion, manual DB seeds, replays). Limit is generous so
    a burst can't slip past the cursor unseen.
    """
    global _last_broadcast_event_id
    while True:
        try:
            # Pull recent events globally, but route them per-tenant below.
            # user_role="admin" bypasses the DB tenant filter so we can see
            # every fresh event and decide who to forward it to.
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
    """Bridge worker → WebSocket: subscribe to the `trustflow:live` pub/sub
    channel where the ingest worker publishes processed events, and fan them
    out to the right tenant's WebSocket connections.

    The 15s poller above remains as a safety net for events written by
    paths that don't publish (legacy ingestion, manual seeds).
    """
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
        await asyncio.sleep(10)  # Redis unavailable — retry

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
    description="AI-Powered Threat Detection and Risk Scoring Platform",
    version="3.0.0",
    lifespan=lifespan
)

_cors_default = "http://localhost:5173,http://localhost:3000,http://127.0.0.1:5173"
_cors_env = os.getenv("CORS_ALLOWED_ORIGINS", _cors_default)
_cors_origins = [o.strip() for o in _cors_env.split(",") if o.strip()]

app.add_middleware(
    CORSMiddleware,
    allow_origins=_cors_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-API-Key"],
)

# ─── /api/v1/ → /api/ Path Alias ASGI Middleware ─────────────────────────────
# The frontend API client uses the /api/v1/ prefix for all requests.
# Versioned routers (auth, incidents, assets, cases, playbooks, admin, hunting,
# health) are explicitly mounted at /api/v1/.  The many @app.get("/api/...")
# inline endpoints in this file are registered only at /api/.
#
# This raw ASGI middleware transparently rewrites /api/v1/<path> → /api/<path>
# BEFORE Starlette's router sees the request, so both versioned and legacy
# handlers are reachable from the /api/v1/ base URL.
class _ApiV1RewriteMiddleware:
    """ASGI middleware: rewrites /api/v1/<x> scope paths to /api/<x>.

    Runs before Starlette routing so @app.get('/api/...') handlers are
    accessible from the /api/v1/ URL prefix used by the React frontend.
    """
    _PREFIX = b"/api/v1/"
    _REPLACE = b"/api/"

    def __init__(self, app):
        self._app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] in ("http", "websocket"):
            raw = scope.get("raw_path", scope["path"].encode())
            if raw.startswith(self._PREFIX):
                new_raw = self._REPLACE + raw[len(self._PREFIX):]
                new_path = new_raw.decode("utf-8")
                scope = dict(scope)
                scope["path"] = new_path
                scope["raw_path"] = new_raw
        await self._app(scope, receive, send)

app.add_middleware(_ApiV1RewriteMiddleware)


# ─── Request Metrics Middleware ──────────────────────────────────────────────
@app.middleware("http")
async def _record_request_metrics(request: Request, call_next):
    """Increment counters and record latency for every HTTP request.

    Uses the route template as a label instead of raw path so we don't blow
    up cardinality with per-ID URLs (e.g. /api/incidents/12345).
    """
    t0 = time.perf_counter()
    try:
        response = await call_next(request)
        status = str(response.status_code)
    except Exception:
        status = "500"
        raise
    finally:
        elapsed = time.perf_counter() - t0
        # Prefer FastAPI's matched route path over raw request.url.path (cardinality safe).
        route = getattr(request.scope.get("route", None), "path", None) or request.url.path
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
    return response


# ─── Prometheus Metrics Endpoint ─────────────────────────────────────────────
@app.get("/metrics", include_in_schema=False, response_class=PlainTextResponse)
def prometheus_metrics():
    """Prometheus scrape endpoint. No auth by design — scrape from a private network."""
    return PlainTextResponse(
        _metrics.render_prometheus(),
        media_type="text/plain; version=0.0.4; charset=utf-8",
    )

# ─── Modular Router Registration ──────────────────────────────────────────────
from api.auth import router as auth_router
from api.incidents import router as incidents_router
from api.assets import router as assets_router
from api.cases import router as cases_router
from api.playbooks import router as playbooks_router
from api.admin import router as admin_router
from api.hunting import router as hunting_router
from api.websocket import router as websocket_router
from api.health import router as health_router

# Include API v1 Versioned routers
app.include_router(auth_router, prefix="/api/v1")
app.include_router(incidents_router, prefix="/api/v1")
app.include_router(assets_router, prefix="/api/v1")
app.include_router(cases_router, prefix="/api/v1")
app.include_router(playbooks_router, prefix="/api/v1")
app.include_router(admin_router, prefix="/api/v1")
app.include_router(websocket_router, prefix="/api/v1")
app.include_router(health_router, prefix="/api/v1")

# Include backward-compatible routers
app.include_router(auth_router, prefix="/api")
app.include_router(incidents_router, prefix="/api")
app.include_router(assets_router, prefix="/api")
app.include_router(cases_router, prefix="/api")
app.include_router(playbooks_router, prefix="/api")
app.include_router(admin_router, prefix="/api")
app.include_router(hunting_router, prefix="/api")
app.include_router(websocket_router, prefix="/api")
app.include_router(health_router, prefix="/api")

# ─── Pydantic Schemas ─────────────────────────────────────────────────────────

class StatusUpdate(BaseModel):
    status: str
    owner: Optional[str] = "Admin"

class ResponseTrigger(BaseModel):
    force: Optional[bool] = False

class LogEventSchema(BaseModel):
    timestamp: str
    user: str
    ip: str
    action: str
    status: str
    resource: str

class LogBatchSchema(BaseModel):
    events: List[LogEventSchema]

class RegisterRequest(BaseModel):
    email: str
    password: str
    display_name: Optional[str] = ""

class LoginRequest(BaseModel):
    email: str
    password: str

class MfaVerifyRequest(BaseModel):
    code: str

class MfaDisableRequest(BaseModel):
    password: str
    code: str

class MfaLoginRequest(BaseModel):
    mfa_token: str
    code: str

class EdrEventSchema(BaseModel):
    hostname: str
    username: str
    timestamp: str
    process_name: str
    parent_process: str
    command_line: str
    pid: int
    sha256: str
    network_connections: Optional[list] = []
    event_type: str

class EdrBatch(BaseModel):
    events: List[EdrEventSchema]

class AssetCreateRequest(BaseModel):
    hostname: str
    ip_address: str
    owner: Optional[str] = "Unknown"
    environment: Optional[str] = "Production"
    criticality: Optional[str] = "Medium"
    asset_type: Optional[str] = "server"
    tags: Optional[str] = ""

class CaseCreateRequest(BaseModel):
    title: str
    description: Optional[str] = ""
    severity: Optional[str] = "Medium"
    assigned_to: Optional[str] = "Unassigned"

class CaseUpdateRequest(BaseModel):
    status: Optional[str] = None
    assigned_to: Optional[str] = None
    resolution_notes: Optional[str] = None
    attachments: Optional[str] = None

class CommentCreateRequest(BaseModel):
    comment: str

class CopilotChatRequest(BaseModel):
    message: str


class RefreshRequest(BaseModel):
    refresh_token: str

class LogoutRequest(BaseModel):
    refresh_token: str

class CreateApiKeyRequest(BaseModel):
    name: Optional[str] = "Default"
    application_id: Optional[int] = None

class CreateApplicationRequest(BaseModel):
    name: str
    description: Optional[str] = ""
    environment: Optional[str] = "production"

class UpdateApplicationRequest(BaseModel):
    name: Optional[str] = None
    description: Optional[str] = None
    environment: Optional[str] = None
    status: Optional[str] = None


class NotificationPrefsRequest(BaseModel):
    telegram_chat_id: Optional[str] = None
    whatsapp_number: Optional[str] = None
    email_address: Optional[str] = None
    enable_telegram: Optional[bool] = None
    enable_whatsapp: Optional[bool] = None
    enable_email: Optional[bool] = None
    min_severity: Optional[str] = None
    # SIEM export (Phase 3)
    siem_type:   Optional[str] = None
    siem_url:    Optional[str] = None
    siem_token:  Optional[str] = None
    siem_index:  Optional[str] = None
    enable_siem: Optional[bool] = None


class NotificationTestRequest(BaseModel):
    channel: str  # "telegram" | "whatsapp" | "email"


class PlaybookStep(BaseModel):
    type: str
    params: Optional[dict] = {}

class CustomPlaybookRequest(BaseModel):
    name: str
    description: Optional[str] = ""
    enabled: Optional[bool] = True
    trigger_attack_types: Optional[str] = ""
    trigger_min_risk: Optional[float] = 70.0
    trigger_application_id: Optional[int] = None
    steps: List[PlaybookStep] = []

class CustomPlaybookUpdate(BaseModel):
    name: Optional[str] = None
    description: Optional[str] = None
    enabled: Optional[bool] = None
    trigger_attack_types: Optional[str] = None
    trigger_min_risk: Optional[float] = None
    trigger_application_id: Optional[int] = None
    steps: Optional[List[PlaybookStep]] = None

class PlaybookDryRunRequest(BaseModel):
    sample_event: dict

class IngestEvent(BaseModel):
    timestamp: str
    user: str
    ip: str
    action: str
    status: str
    resource: str

class IngestBatch(BaseModel):
    events: List[IngestEvent]

# ─── Helper: serialize ORM event ─────────────────────────────────────────────

def serialize_event(e) -> dict:
    return {
        "id": e.id,
        "timestamp": e.timestamp.isoformat() if e.timestamp else None,
        "user": e.user,
        "role": e.role,
        "ip": e.ip,
        "action": e.action,
        "status": e.status,
        "resource": e.resource,
        "risk_score": round(e.risk_score or 0, 1),
        "anomaly_score": round(e.anomaly_score or 0, 2),
        "attack_type": e.attack_type or "unknown",
        "ml_confidence": round(e.ml_confidence or 0, 1),
        "country": e.country or "UNKNOWN",
        "threat_intel_score": e.threat_intel_score or 0,
        "explanation": e.explanation or "",
    }

def serialize_incident(inc) -> dict:
    return {
        "id": inc.id,
        "timestamp": inc.timestamp.isoformat() if inc.timestamp else None,
        "status": inc.status,
        "owner": inc.owner,
        "note": inc.note or "",
        "risk_score": round(inc.risk_score or 0, 1),
        "user": inc.user,
        "action": inc.action,
        "attack_type": inc.attack_type or "unknown",
        "response_actions": inc.response_actions or "",
        "log_event_id": inc.log_event_id
    }

def serialize_user(user: User) -> dict:
    return {
        "id": user.id,
        "email": user.email,
        "display_name": user.display_name,
        "role": user.role,
        "created_at": user.created_at.isoformat() if user.created_at else None,
    }

def serialize_application(app: Application, stats: dict = None) -> dict:
    return {
        "id": app.id,
        "tenant_id": app.tenant_id,
        "name": app.name,
        "slug": app.slug,
        "description": app.description or "",
        "environment": app.environment,
        "status": app.status,
        "created_at": app.created_at.isoformat() if app.created_at else None,
        "updated_at": app.updated_at.isoformat() if app.updated_at else None,
        "stats": stats or {},
    }


def _slugify(name: str, suffix: int = 0) -> str:
    import re as _re_local
    s = _re_local.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-") or "app"
    return f"{s}-{suffix}" if suffix else s


def _validate_password(password: str) -> None:
    """Raise 400 unless the password is >= 8 chars with at least one letter and one digit."""
    if len(password) < 8:
        raise HTTPException(status_code=400, detail="Password must be at least 8 characters")
    if not any(c.isalpha() for c in password):
        raise HTTPException(status_code=400, detail="Password must contain at least one letter")
    if not any(c.isdigit() for c in password):
        raise HTTPException(status_code=400, detail="Password must contain at least one digit")


_AUTH_RATE_LIMITS = {
    "login":    (int(os.getenv("AUTH_RATE_LIMIT_LOGIN", "10")), 60),
    "register": (int(os.getenv("AUTH_RATE_LIMIT_REGISTER", "5")), 300),
    "refresh":  (int(os.getenv("AUTH_RATE_LIMIT_REFRESH", "30")), 60),
    "forgot":   (int(os.getenv("AUTH_RATE_LIMIT_FORGOT", "5")), 900),   # 5 / 15 min per IP
    "reset":    (int(os.getenv("AUTH_RATE_LIMIT_RESET",  "10")), 900),  # 10 / 15 min per IP
}


def _enforce_auth_rate_limit(ip: str, route: str) -> None:
    """Per-IP sliding-window rate limit on auth endpoints. Fails open without Redis."""
    from src import redis_cache
    limit, window = _AUTH_RATE_LIMITS[route]
    count = redis_cache.incr_with_window(f"trustflow:rl:auth:{route}:{ip}", window)
    if count > limit:
        raise HTTPException(
            status_code=429,
            detail="Too many attempts. Please try again later.",
            headers={"Retry-After": str(window)},
        )

# ─── Auth Routes ─────────────────────────────────────────────────────────────

@app.post("/api/auth/register")
async def auth_register(body: RegisterRequest, request: Request):
    ip = _get_client_ip(request)
    _enforce_auth_rate_limit(ip, "register")
    _validate_password(body.password)
    existing = db.get_user_by_email(body.email)
    if existing:
        raise HTTPException(status_code=409, detail="Email already registered")

    pw_hash = hash_password(body.password)
    user = db.create_user(
        email=body.email,
        password_hash=pw_hash,
        display_name=body.display_name or body.email.split("@")[0],
    )
    access_token = create_access_token(user.id, user.email)
    refresh_token = create_refresh_token(user.id)

    # Self-log: new account registration
    await _log_auth_event(
        email=body.email, ip=ip, action="register",
        resource="/api/auth/register", status="success",
        tenant_id=user.id,
        detail=f"New account created: {body.email}",
    )

    return {
        "user": serialize_user(user),
        "access_token": access_token,
        "refresh_token": refresh_token,
    }

# ─── Password Reset (Forgot Password) ────────────────────────────────────────

class ForgotPasswordRequest(BaseModel):
    email: str


class ResetPasswordRequest(BaseModel):
    token: str
    password: str


@app.post("/api/auth/forgot-password")
async def auth_forgot_password(body: ForgotPasswordRequest, request: Request):
    """
    Kick off a password reset. Always returns the same generic 200 payload —
    never leaks whether the email exists (enumeration protection).

    If the email matches an active account AND SMTP is configured, we generate
    a short-lived JWT bound to the current password hash and email the operator
    a link back to /reset-password?token=<jwt>.
    """
    ip = _get_client_ip(request)
    _enforce_auth_rate_limit(ip, "forgot")

    generic = {
        "ok": True,
        "message": "If an account exists with that email, a reset link has been sent.",
    }

    email = (body.email or "").strip().lower()
    if not email:
        return generic

    user = db.get_user_by_email(email)
    # Silently do nothing on unknown / inactive accounts.
    if not user or not user.is_active:
        return generic

    if not _mailer_configured():
        # Log so operators can see why the flow silently succeeds.
        logging.warning("forgot-password: SMTP not configured; refusing to send reset link for %s", email)
        return generic

    token = create_password_reset_token(user.id, user.email, user.password_hash)

    # Build the reset URL from the incoming Origin header (works behind Nginx
    # + Dokploy) with a safe fallback for local dev.
    origin = request.headers.get("origin") or request.headers.get("referer") or ""
    if origin:
        base = origin.rstrip("/")
        # If the Referer includes a path, strip everything after the host.
        try:
            from urllib.parse import urlparse
            u = urlparse(base)
            base = f"{u.scheme}://{u.netloc}"
        except Exception:
            pass
    else:
        base = os.getenv("APP_BASE_URL", "http://localhost")

    reset_url = f"{base}/reset-password?token={token}"

    html, text = render_password_reset_email(
        display_name=user.display_name or user.email,
        reset_url=reset_url,
        minutes_valid=PASSWORD_RESET_EXPIRE_MINUTES,
    )
    sent = _send_email_smtp(
        to=user.email,
        subject="Reset your TrustFlow access key",
        html=html,
        text=text,
    )

    await _log_auth_event(
        email=email, ip=ip, action="forgot_password",
        resource="/api/auth/forgot-password",
        status="success" if sent else "failure",
        tenant_id=user.id,
        detail=f"Password reset link {'sent' if sent else 'attempted but SMTP failed'} for {email}",
    )

    return generic


@app.post("/api/auth/reset-password")
async def auth_reset_password(body: ResetPasswordRequest, request: Request):
    """
    Complete a password reset. Requires the JWT that was emailed in step 1.
    The token is single-use because its fingerprint is bound to the current
    password_hash, which changes as soon as we save the new one.
    """
    ip = _get_client_ip(request)
    _enforce_auth_rate_limit(ip, "reset")
    _validate_password(body.password)

    # Decode without verifying fingerprint first so we can look up the user
    # and then re-verify against their current password hash.
    try:
        peek = decode_token(body.token)
    except HTTPException:
        raise HTTPException(status_code=400, detail="This reset link has expired. Please request a new one.")

    if peek.get("type") != "password_reset":
        raise HTTPException(status_code=400, detail="Invalid reset token")

    user_id = int(peek.get("sub", 0))
    user = db.get_user_by_id(user_id) if hasattr(db, "get_user_by_id") else None
    if not user:
        # Fall back: look up by email embedded in the token payload
        user = db.get_user_by_email(peek.get("email", ""))
    if not user or not user.is_active:
        raise HTTPException(status_code=400, detail="Invalid reset token")

    # This will raise HTTPException 400 if the fingerprint doesn't match
    # (i.e. the token has already been consumed).
    verify_password_reset_token(body.token, user.password_hash)

    # Persist new password.
    new_hash = hash_password(body.password)
    session = db.Session()
    try:
        from src.database import User as _User
        u = session.get(_User, user.id)
        if not u:
            raise HTTPException(status_code=400, detail="Invalid reset token")
        u.password_hash = new_hash
        session.commit()
    finally:
        session.close()

    await _log_auth_event(
        email=user.email, ip=ip, action="reset_password",
        resource="/api/auth/reset-password", status="success",
        tenant_id=user.id,
        detail=f"Password reset completed for {user.email}",
    )

    return {"ok": True, "message": "Password reset successful. You can now sign in with your new access key."}


@app.post("/api/auth/login")
async def auth_login(body: LoginRequest, request: Request):
    ip = _get_client_ip(request)
    _enforce_auth_rate_limit(ip, "login")
    user = db.get_user_by_email(body.email)
    if not user or not verify_password(body.password, user.password_hash):
        # Self-log: FAILED login — this triggers brute-force detection
        await _log_auth_event(
            email=body.email, ip=ip, action="POST",
            resource="/api/auth/login", status="failure",
            tenant_id=user.id if user else None,
            detail=f"Failed login attempt for {body.email}",
        )
        raise HTTPException(status_code=401, detail="Invalid email or password")
    if not user.is_active:
        await _log_auth_event(
            email=body.email, ip=ip, action="POST",
            resource="/api/auth/login", status="failure",
            tenant_id=user.id,
            detail=f"Login attempt on deactivated account: {body.email}",
        )
        raise HTTPException(status_code=403, detail="Account is deactivated")

    if user.mfa_enabled:
        mfa_token = create_mfa_token(user.id)
        await _log_auth_event(
            email=body.email, ip=ip, action="login_mfa_pending",
            resource="/api/auth/login", status="success",
            tenant_id=user.id,
            detail=f"Successful password verify, MFA pending: {body.email}",
        )
        return {
            "mfa_required": True,
            "mfa_token": mfa_token
        }

    access_token = create_access_token(user.id, user.email)
    refresh_token = create_refresh_token(user.id)

    # Self-log: SUCCESSFUL login
    await _log_auth_event(
        email=body.email, ip=ip, action="login",
        resource="/api/auth/login", status="success",
        tenant_id=user.id,
        detail=f"Successful login: {body.email}",
    )

    return {
        "user": serialize_user(user),
        "access_token": access_token,
        "refresh_token": refresh_token,
    }

@app.post("/api/auth/mfa/setup")
async def mfa_setup(current_user: User = Depends(get_current_user)):
    import pyotp
    import qrcode
    import io
    import base64
    
    secret = pyotp.random_base32()
    totp = pyotp.TOTP(secret)
    prov_url = totp.provisioning_uri(name=current_user.email, issuer_name="TrustFlow")
    
    qr = qrcode.QRCode(version=1, box_size=10, border=5)
    qr.add_data(prov_url)
    qr.make(fit=True)
    
    img = qr.make_image(fill_color="black", back_color="white")
    buffered = io.BytesIO()
    img.save(buffered, format="PNG")
    qr_base64 = base64.b64encode(buffered.getvalue()).decode()
    qr_uri = f"data:image/png;base64,{qr_base64}"
    
    db.update_user_mfa(current_user.id, mfa_enabled=False, mfa_secret=secret)
    
    return {
        "secret": secret,
        "qr_code": qr_uri
    }

@app.post("/api/auth/mfa/verify")
async def mfa_verify(body: MfaVerifyRequest, current_user: User = Depends(get_current_user)):
    import pyotp
    user = db.get_user_by_id(current_user.id)
    if not user or not user.mfa_secret:
        raise HTTPException(status_code=400, detail="MFA setup has not been initiated")
        
    totp = pyotp.TOTP(user.mfa_secret)
    if not totp.verify(body.code):
        raise HTTPException(status_code=400, detail="Invalid verification code")
        
    import secrets
    backup_list = [secrets.token_hex(4) for _ in range(5)]
    # Store hashed backup codes in database
    hashed_list = [hash_password(c) for c in backup_list]
    backup_str = ",".join(hashed_list)
    
    db.update_user_mfa(user.id, mfa_enabled=True, mfa_backup_codes=backup_str)
    
    return {
        "verified": True,
        "backup_codes": backup_list
    }

@app.post("/api/auth/mfa/disable")
async def mfa_disable(body: MfaDisableRequest, current_user: User = Depends(get_current_user)):
    import pyotp
    user = db.get_user_by_id(current_user.id)
    if not user or not user.mfa_enabled:
        raise HTTPException(status_code=400, detail="MFA is not enabled")
        
    if not verify_password(body.password, user.password_hash):
        raise HTTPException(status_code=400, detail="Invalid password")
        
    verified = False
    if user.mfa_secret:
        totp = pyotp.TOTP(user.mfa_secret)
        if totp.verify(body.code):
            verified = True
            
    if not verified and user.mfa_backup_codes:
        hashed_codes = [c.strip() for c in user.mfa_backup_codes.split(",") if c.strip()]
        for h in hashed_codes:
            if verify_password(body.code, h):
                verified = True
                hashed_codes.remove(h)
                db.update_user_mfa(user.id, mfa_enabled=True, mfa_backup_codes=",".join(hashed_codes))
                break
                
    if not verified:
        raise HTTPException(status_code=400, detail="Invalid verification or backup code")
        
    db.update_user_mfa(current_user.id, mfa_enabled=False, mfa_secret="", mfa_backup_codes="")
    return {"message": "MFA has been successfully disabled"}

@app.post("/api/auth/login/mfa")
async def login_mfa(body: MfaLoginRequest, request: Request):
    import pyotp
    ip = _get_client_ip(request)
    
    try:
        payload = decode_token(body.mfa_token)
        if payload.get("type") != "mfa_pending":
            raise HTTPException(status_code=401, detail="Invalid MFA token type")
        user_id = int(payload["sub"])
    except Exception:
        raise HTTPException(status_code=401, detail="Invalid or expired MFA token")
        
    user = db.get_user_by_id(user_id)
    if not user or not user.is_active:
        raise HTTPException(status_code=401, detail="Invalid session")
        
    verified = False
    is_backup = False
    
    if user.mfa_secret:
        totp = pyotp.TOTP(user.mfa_secret)
        if totp.verify(body.code):
            verified = True
            
    if not verified and user.mfa_backup_codes:
        hashed_codes = [c.strip() for c in user.mfa_backup_codes.split(",") if c.strip()]
        for h in hashed_codes:
            if verify_password(body.code, h):
                verified = True
                is_backup = True
                hashed_codes.remove(h)
                db.update_user_mfa(user.id, mfa_enabled=True, mfa_backup_codes=",".join(hashed_codes))
                break
            
    if not verified:
        await _log_auth_event(
            email=user.email, ip=ip, action="POST",
            resource="/api/auth/login/mfa", status="failure",
            tenant_id=user.id,
            detail=f"Failed MFA code check for {user.email}",
        )
        raise HTTPException(status_code=401, detail="Invalid MFA code")
        
    access_token = create_access_token(user.id, user.email)
    refresh_token = create_refresh_token(user.id)
    
    await _log_auth_event(
        email=user.email, ip=ip, action="login_mfa_success",
        resource="/api/auth/login/mfa", status="success",
        tenant_id=user.id,
        detail=f"Successful login via MFA{' (Backup Code)' if is_backup else ''}: {user.email}",
    )
    
    return {
        "user": serialize_user(user),
        "access_token": access_token,
        "refresh_token": refresh_token,
    }

@app.post("/api/auth/refresh")
async def auth_refresh(body: RefreshRequest, request: Request):
    ip = _get_client_ip(request)
    _enforce_auth_rate_limit(ip, "refresh")
    user_id = validate_refresh_token(body.refresh_token)
    user = db.get_user_by_id(user_id)
    if not user:
        raise HTTPException(status_code=401, detail="User not found")
    # Revoke old, issue new
    revoke_refresh_token(body.refresh_token)
    access_token = create_access_token(user.id, user.email)
    new_refresh = create_refresh_token(user.id)

    # Self-log: token refresh
    await _log_auth_event(
        email=user.email, ip=ip, action="token_refresh",
        resource="/api/auth/refresh", status="success",
        tenant_id=user.id,
        detail=f"Token refreshed for {user.email}",
    )

    # Return the current user payload too — clients use this to refresh role
    # after a promotion/demotion without forcing a logout.
    return {
        "access_token": access_token,
        "refresh_token": new_refresh,
        "user": serialize_user(user),
    }

@app.post("/api/auth/logout")
async def auth_logout(request: Request, body: LogoutRequest = Body(default=None)):
    ip = _get_client_ip(request)
    # Revoke refresh token if provided
    if body and body.refresh_token:
        revoke_refresh_token(body.refresh_token)
    # Blacklist the access token so it can't be reused
    auth_header = request.headers.get("Authorization", "")
    token_user_email = "unknown"
    if auth_header.startswith("Bearer "):
        blacklist_token(auth_header[7:])
        # Try to extract email from the JWT for logging
        try:
            import jwt
            payload = jwt.decode(auth_header[7:], options={"verify_signature": False})
            token_user_email = payload.get("email", payload.get("sub", "unknown"))
        except Exception:
            pass

    # Self-log: logout
    await _log_auth_event(
        email=token_user_email, ip=ip, action="logout",
        resource="/api/auth/logout", status="success",
        detail=f"User logged out: {token_user_email}",
    )

    return {"success": True}

@app.get("/api/auth/me")
def auth_me(current_user: User = Depends(get_current_user)):
    return {"user": serialize_user(current_user)}

# ─── Admin: User Management ──────────────────────────────────────────────────

@app.get("/api/admin/users")
def list_users(current_user: User = Depends(require_admin)):
    session = db.Session()
    try:
        users = session.query(User).order_by(User.created_at.desc()).all()
        out = []
        for u in users:
            apps = session.query(Application).filter(Application.tenant_id == u.id).count()
            out.append({**serialize_user(u), "is_active": u.is_active, "applications_count": apps})
        return {"data": out}
    finally:
        session.close()

# ─── Notification Preferences ────────────────────────────────────────────────

_VALID_SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")

def serialize_notification_prefs(pref: NotificationPreference) -> dict:
    if pref is None:
        return {
            "telegram_chat_id": "",
            "whatsapp_number": "",
            "email_address": "",
            "enable_telegram": False,
            "enable_whatsapp": False,
            "enable_email": False,
            "min_severity": "HIGH",
            "siem_type": "",
            "siem_url": "",
            "siem_token": "",
            "siem_index": "trustflow",
            "enable_siem": False,
            "configured": False,
        }
    # Mask the SIEM token in API responses — return only a short prefix
    token = pref.siem_token or ""
    masked_token = (token[:6] + "…" + token[-4:]) if len(token) > 12 else ("•" * len(token) if token else "")
    return {
        "telegram_chat_id": pref.telegram_chat_id or "",
        "whatsapp_number": pref.whatsapp_number or "",
        "email_address": pref.email_address or "",
        "enable_telegram": bool(pref.enable_telegram),
        "enable_whatsapp": bool(pref.enable_whatsapp),
        "enable_email": bool(pref.enable_email),
        "min_severity": pref.min_severity or "HIGH",
        "siem_type": pref.siem_type or "",
        "siem_url": pref.siem_url or "",
        "siem_token": masked_token,
        "siem_token_set": bool(token),
        "siem_index": pref.siem_index or "trustflow",
        "enable_siem": bool(pref.enable_siem),
        "configured": True,
        "updated_at": pref.updated_at.isoformat() if pref.updated_at else None,
    }


@app.get("/api/notifications/preferences")
def get_notification_prefs(current_user: User = Depends(get_current_user)):
    pref = db.get_notification_preferences(current_user.id)
    return serialize_notification_prefs(pref)


_VALID_SIEM_TYPES = ("", "splunk", "elastic", "datadog", "webhook")

@app.put("/api/notifications/preferences")
def update_notification_prefs(body: NotificationPrefsRequest, current_user: User = Depends(get_current_user)):
    if body.min_severity is not None and body.min_severity.upper() not in _VALID_SEVERITIES:
        raise HTTPException(status_code=400, detail=f"min_severity must be one of {_VALID_SEVERITIES}")
    if body.siem_type is not None and body.siem_type.lower() not in _VALID_SIEM_TYPES:
        raise HTTPException(status_code=400, detail=f"siem_type must be one of {_VALID_SIEM_TYPES}")

    fields = body.model_dump(exclude_unset=True)
    if "min_severity" in fields and fields["min_severity"]:
        fields["min_severity"] = fields["min_severity"].upper()
    if "siem_type" in fields and fields["siem_type"]:
        fields["siem_type"] = fields["siem_type"].lower()

    # Drop the token field if it looks masked (user re-saved without retyping it)
    token = fields.get("siem_token")
    if token is not None and ("…" in token or all(c == "•" for c in token)):
        fields.pop("siem_token", None)

    pref = db.upsert_notification_preferences(current_user.id, **fields)
    return serialize_notification_prefs(pref)


@app.post("/api/siem/test")
def siem_test_connection(current_user: User = Depends(get_current_user)):
    """Send a heartbeat event to the user's configured SIEM."""
    from src.siem_export import test_connection
    pref = db.get_notification_preferences(current_user.id)
    if not pref or not pref.siem_type:
        raise HTTPException(status_code=400, detail="No SIEM configured")
    return test_connection(pref)


@app.post("/api/notifications/test")
def send_test_notification(body: NotificationTestRequest, current_user: User = Depends(get_current_user)):
    """Send a test alert via the requested channel using the user's saved preferences."""
    from utils.alert_dispatcher import dispatch_alert_for_user

    channel = body.channel.lower()
    if channel not in ("telegram", "whatsapp", "email"):
        raise HTTPException(status_code=400, detail="channel must be telegram, whatsapp, or email")

    pref = db.get_notification_preferences(current_user.id)
    if not pref:
        raise HTTPException(status_code=400, detail="No notification preferences set yet")

    test_event = {
        "user": current_user.email,
        "ip": "test.test.test.test",
        "risk_score": 99.0,
        "attack_type": "test_alert",
        "explanation": f"This is a TrustFlow test alert from your {channel} channel — if you got it, you're wired up.",
    }

    result = dispatch_alert_for_user(
        test_event,
        incident_id=0,
        user=current_user,
        prefs=pref,
        only_channel=channel,
    )
    return {"channel": channel, "delivered": result.get(channel, False), "all": result}

@app.post("/api/admin/users/{user_id}/role")
def set_user_role(user_id: int, body: dict, current_user: User = Depends(require_admin)):
    role = body.get("role", "")
    if role not in ("user", "admin"):
        raise HTTPException(status_code=400, detail="role must be 'user' or 'admin'")
    if user_id == current_user.id and role != "admin":
        raise HTTPException(status_code=400, detail="Cannot demote yourself")
    session = db.Session()
    try:
        u = session.query(User).filter(User.id == user_id).first()
        if not u:
            raise HTTPException(status_code=404, detail="User not found")
        u.role = role
        session.commit()
        return {"success": True, "user_id": user_id, "role": role}
    finally:
        session.close()


@app.delete("/api/admin/users/{user_id}")
def delete_user(user_id: int, current_user: User = Depends(require_admin)):
    """Hard-delete a user and every record that hangs off them.

    Wipes (in FK-safe order): incidents, attack chains, log events,
    custom playbooks, notification prefs, refresh tokens, api keys,
    applications, and finally the user row. Returns counts so the
    caller can verify what was removed.
    """
    if user_id == current_user.id:
        raise HTTPException(status_code=400, detail="Cannot delete yourself")
    from src.database import Incident, AttackChain, RefreshToken
    session = db.Session()
    try:
        u = session.query(User).filter(User.id == user_id).first()
        if not u:
            raise HTTPException(status_code=404, detail="User not found")
        email = u.email

        # Delete in FK-safe order. tenant_id and user_id both reference users.id.
        counts = {
            "incidents":     session.query(Incident).filter(Incident.tenant_id == user_id).delete(synchronize_session=False),
            "attack_chains": session.query(AttackChain).filter(AttackChain.tenant_id == user_id).delete(synchronize_session=False),
            "log_events":    session.query(LogEvent).filter(LogEvent.tenant_id == user_id).delete(synchronize_session=False),
            "playbooks":     session.query(Playbook).filter(Playbook.tenant_id == user_id).delete(synchronize_session=False),
            "notif_prefs":   session.query(NotificationPreference).filter(NotificationPreference.user_id == user_id).delete(synchronize_session=False),
            "refresh_tokens": session.query(RefreshToken).filter(RefreshToken.user_id == user_id).delete(synchronize_session=False),
            "api_keys":      session.query(ApiKey).filter(ApiKey.user_id == user_id).delete(synchronize_session=False),
            "applications":  session.query(Application).filter(Application.tenant_id == user_id).delete(synchronize_session=False),
        }
        session.delete(u)
        session.commit()
        return {"success": True, "user_id": user_id, "email": email, "deleted": counts}
    except HTTPException:
        raise
    except Exception as e:
        session.rollback()
        raise HTTPException(status_code=500, detail=f"Delete failed: {e}")
    finally:
        session.close()

# ─── Application Routes ──────────────────────────────────────────────────────

def _ensure_default_application(user: User) -> Application:
    """Get-or-create a Default Application for the given user."""
    apps = db.list_applications(tenant_id=user.id, user_role=user.role)
    own = [a for a in apps if a.tenant_id == user.id]
    if own:
        return own[0]
    return db.create_application(
        tenant_id=user.id,
        name="Default Application",
        slug=_slugify("default", suffix=user.id),
        description="Auto-created default application.",
        environment="production",
    )


@app.get("/api/applications")
def list_applications(current_user: User = Depends(get_current_user)):
    apps = db.list_applications(tenant_id=current_user.id, user_role=current_user.role)
    out = []
    for a in apps:
        stats = db.get_application_stats(a.id, tenant_id=current_user.id, user_role=current_user.role)
        out.append(serialize_application(a, stats))
    return {"data": out}


@app.post("/api/applications")
def create_application(body: CreateApplicationRequest, current_user: User = Depends(get_current_user)):
    if not body.name or not body.name.strip():
        raise HTTPException(status_code=400, detail="Application name is required")
    if body.environment not in ("production", "staging", "development"):
        raise HTTPException(status_code=400, detail="environment must be production, staging, or development")

    # Build a unique slug per-tenant
    base_slug = _slugify(body.name)
    existing_slugs = {a.slug for a in db.list_applications(tenant_id=current_user.id, user_role="user")}
    slug = base_slug
    n = 1
    while slug in existing_slugs:
        n += 1
        slug = f"{base_slug}-{n}"

    app_obj = db.create_application(
        tenant_id=current_user.id,
        name=body.name.strip(),
        slug=slug,
        description=body.description or "",
        environment=body.environment,
    )
    return serialize_application(app_obj, {})


@app.get("/api/applications/{app_id}")
def get_application(app_id: int, current_user: User = Depends(get_current_user)):
    app_obj = db.get_application(app_id, tenant_id=current_user.id, user_role=current_user.role)
    if not app_obj:
        raise HTTPException(status_code=404, detail="Application not found")
    stats = db.get_application_stats(app_id, tenant_id=current_user.id, user_role=current_user.role)
    return serialize_application(app_obj, stats)


@app.patch("/api/applications/{app_id}")
def update_application(app_id: int, body: UpdateApplicationRequest, current_user: User = Depends(get_current_user)):
    if body.environment is not None and body.environment not in ("production", "staging", "development"):
        raise HTTPException(status_code=400, detail="invalid environment")
    if body.status is not None and body.status not in ("active", "paused", "archived"):
        raise HTTPException(status_code=400, detail="invalid status")

    app_obj = db.update_application(
        app_id,
        tenant_id=current_user.id,
        user_role=current_user.role,
        name=body.name,
        description=body.description,
        environment=body.environment,
        status=body.status,
    )
    if not app_obj:
        raise HTTPException(status_code=404, detail="Application not found")
    return serialize_application(app_obj, {})


@app.delete("/api/applications/{app_id}")
def delete_application(app_id: int, current_user: User = Depends(get_current_user)):
    app_obj = db.delete_application(app_id, tenant_id=current_user.id, user_role=current_user.role)
    if not app_obj:
        raise HTTPException(status_code=404, detail="Application not found")
    return {"success": True, "id": app_id, "status": "archived"}


@app.get("/api/applications/{app_id}/stats")
def application_stats(app_id: int, current_user: User = Depends(get_current_user)):
    app_obj = db.get_application(app_id, tenant_id=current_user.id, user_role=current_user.role)
    if not app_obj:
        raise HTTPException(status_code=404, detail="Application not found")
    return db.get_application_stats(app_id, tenant_id=current_user.id, user_role=current_user.role)


@app.get("/api/applications/{app_id}/keys")
def list_application_keys(app_id: int, current_user: User = Depends(get_current_user)):
    app_obj = db.get_application(app_id, tenant_id=current_user.id, user_role=current_user.role)
    if not app_obj:
        raise HTTPException(status_code=404, detail="Application not found")
    session = db.Session()
    try:
        keys = session.query(ApiKey).filter(
            ApiKey.application_id == app_id,
        ).order_by(ApiKey.created_at.desc()).all()
        return {
            "data": [
                {
                    "id": k.id,
                    "name": k.name,
                    "prefix": k.prefix,
                    "application_id": k.application_id,
                    "created_at": k.created_at.isoformat() if k.created_at else None,
                    "last_used_at": k.last_used_at.isoformat() if k.last_used_at else None,
                    "is_active": k.is_active,
                }
                for k in keys
            ]
        }
    finally:
        session.close()


# ─── API Key Routes ──────────────────────────────────────────────────────────

@app.post("/api/keys")
def create_api_key_endpoint(body: CreateApiKeyRequest, current_user: User = Depends(get_current_user)):
    # Resolve application_id: explicit or fall back to default app
    if body.application_id is not None:
        app_obj = db.get_application(body.application_id, tenant_id=current_user.id, user_role=current_user.role)
        if not app_obj or app_obj.tenant_id != current_user.id:
            raise HTTPException(status_code=404, detail="Application not found")
        application_id = app_obj.id
    else:
        default_app = _ensure_default_application(current_user)
        application_id = default_app.id

    full_key, prefix, key_hash = generate_api_key()
    session = db.Session()
    try:
        ak = ApiKey(
            user_id=current_user.id,
            application_id=application_id,
            name=body.name,
            prefix=prefix,
            key_hash=key_hash,
        )
        session.add(ak)
        session.commit()
        session.refresh(ak)
        return {
            "key": full_key,
            "prefix": prefix,
            "name": ak.name,
            "id": ak.id,
            "application_id": application_id,
            "created_at": ak.created_at.isoformat() if ak.created_at else None,
        }
    finally:
        session.close()

@app.get("/api/keys")
def list_api_keys(current_user: User = Depends(get_current_user)):
    session = db.Session()
    try:
        # Build a lookup of application names for this tenant
        apps = session.query(Application).filter(Application.tenant_id == current_user.id).all()
        app_names = {a.id: a.name for a in apps}

        keys = session.query(ApiKey).filter(
            ApiKey.user_id == current_user.id
        ).order_by(ApiKey.created_at.desc()).all()
        return {
            "data": [
                {
                    "id": k.id,
                    "name": k.name,
                    "prefix": k.prefix,
                    "application_id": k.application_id,
                    "application_name": app_names.get(k.application_id, "—"),
                    "created_at": k.created_at.isoformat() if k.created_at else None,
                    "last_used_at": k.last_used_at.isoformat() if k.last_used_at else None,
                    "is_active": k.is_active,
                }
                for k in keys
            ]
        }
    finally:
        session.close()

@app.delete("/api/keys/{key_id}")
def revoke_api_key(key_id: int, current_user: User = Depends(get_current_user)):
    session = db.Session()
    try:
        ak = session.query(ApiKey).filter(
            ApiKey.id == key_id,
            ApiKey.user_id == current_user.id,
        ).first()
        if not ak:
            raise HTTPException(status_code=404, detail="API key not found")
        ak.is_active = False
        session.commit()
        return {"success": True}
    finally:
        session.close()

# ─── SDK Ingest Endpoint ─────────────────────────────────────────────────────

@app.post("/api/v1/ingest")
async def sdk_ingest(batch: IngestBatch, response: Response,
                     api_user: User = Depends(get_api_key_user)):
    """SDK ingestion endpoint. Auth via X-API-Key header.

    Async path (Redis up): events are queued to a Redis Stream and processed
    by the background worker — returns 202 {queued: true, stored: false}.
    Sync fallback (Redis down): events run through the full pipeline inline
    and are broadcast to the tenant's WebSocket subscribers — returns 200.
    """
    if not batch.events or len(batch.events) == 0:
        raise HTTPException(status_code=400, detail="Empty event batch")
    if len(batch.events) > 1000:
        raise HTTPException(status_code=400, detail="Max 1000 events per batch")

    # ── Async path: enqueue to Redis Stream, worker does the heavy lifting ──
    try:
        from src.ingest_queue import enqueue_batch
        if enqueue_batch(
            [ev.model_dump() for ev in batch.events],
            tenant_id=api_user.id,
            application_id=getattr(api_user, "_tf_application_id", None),
        ):
            response.status_code = 202
            return {
                "accepted": len(batch.events),
                "total": len(batch.events),
                "queued": True,
                "stored": False,
            }
    except Exception:
        pass

    # ── Sync fallback: process inline (Redis unavailable) ──
    inserted = 0
    incidents_created = 0
    for ev in batch.events:
        event_id, incident_id, live_payload = process_sdk_event(
            ev.model_dump(), tenant_id=api_user.id,
            application_id=getattr(api_user, "_tf_application_id", None), db=db,
        )
        if event_id:
            inserted += 1
            # Push to the tenant's live feed *immediately*. Without this,
            # the dashboard would only see events on the next 2s poll tick
            # and would silently drop bursts of >10 events/2s.
            try:
                global _last_broadcast_event_id
                if event_id > _last_broadcast_event_id:
                    _last_broadcast_event_id = event_id
                if live_payload:
                    await manager.broadcast_to_tenant(live_payload, api_user.id)
            except Exception:
                pass
        if incident_id:
            incidents_created += 1

    return {
        "accepted": inserted,
        "total": len(batch.events),
        "incidents_created": incidents_created,
        "stored": True,
    }

@app.post("/api/edr/telemetry")
async def edr_telemetry_ingest(batch: EdrBatch, api_user: User = Depends(get_api_key_user)):
    """
    EDR Ingestion route for endpoint agents.
    Authenticates via API key.
    Processes endpoint events through rules, UEBA, risk scoring, and inserts into DB.
    """
    if not batch.events:
        raise HTTPException(status_code=400, detail="Empty event batch")

    inserted = 0
    incidents_created = 0
    
    for ev in batch.events:
        ip_addr = "127.0.0.1"
        if ev.network_connections:
            ip_addr = ev.network_connections[0].get("local_ip") or "127.0.0.1"
            
        try:
            db.insert_asset(
                hostname=ev.hostname,
                ip_address=ip_addr,
                owner=ev.username,
                environment="Production",
                criticality="Medium",
                asset_type="endpoint",
                tags="EDR Agent",
                tenant_id=api_user.id
            )
        except Exception as e:
            print(f"[-] EDR auto-asset registration failed: {e}")

        event_dict = {
            "timestamp": ev.timestamp,
            "user": ev.username,
            "ip": ip_addr,
            "action": ev.event_type or "process_creation",
            "status": "success",
            "resource": f"{ev.process_name} (PID: {ev.pid})",
            "hostname": ev.hostname,
            "process_name": ev.process_name,
            "parent_process": ev.parent_process,
            "command_line": ev.command_line,
            "pid": ev.pid,
            "sha256": ev.sha256,
            "event_type": ev.event_type or "process_creation"
        }

        event_id, incident_id, live_payload = process_sdk_event(
            event_dict, tenant_id=api_user.id,
            application_id=getattr(api_user, "_tf_application_id", None), db=db
        )

        if event_id:
            inserted += 1
            try:
                global _last_broadcast_event_id
                if event_id > _last_broadcast_event_id:
                    _last_broadcast_event_id = event_id
                if live_payload:
                    await manager.broadcast_to_tenant(live_payload, api_user.id)
            except Exception:
                pass
        if incident_id:
            incidents_created += 1

    return {
        "status": "success",
        "processed": inserted,
        "incidents_created": incidents_created,
        "total": len(batch.events)
    }

@app.get("/api/ingest/queue-status")
def ingest_queue_status(current_user: User = Depends(get_current_user)):
    """Health of the async ingest path: queue depth + current mode."""
    from src.ingest_queue import queue_depth
    depth = queue_depth()
    return {
        "queued": depth["queued"],
        "pending": depth["pending"],
        "mode": "async" if depth["available"] else "sync-fallback",
    }

# ─── Public Routes ───────────────────────────────────────────────────────────

@app.get("/")
def root():
    return {"status": "online", "service": "TrustFlow API v3.0"}

@app.get("/health")
def health():
    return {"status": "healthy", "timestamp": datetime.utcnow().isoformat()}

# ─── Protected Data Routes ───────────────────────────────────────────────────

# Events
@app.get("/api/events")
def get_events(
    page: int = Query(1, ge=1),
    limit: int = Query(50, ge=1, le=200),
    min_risk: float = Query(0, ge=0, le=100),
    user: str = Query(None),
    ip: str = Query(None),
    action: str = Query(None),
    status: str = Query(None),
    resource: str = Query(None),
    attack_type: str = Query(None),
    country: str = Query(None),
    start_time: str = Query(None),
    end_time: str = Query(None),
    current_user: User = Depends(get_current_user),
):
    ta = _tenant_args(current_user)
    events, total = db.fetch_events_paginated(
        page=page,
        limit=limit,
        min_risk=min_risk,
        user=user,
        ip=ip,
        action=action,
        status=status,
        resource=resource,
        attack_type=attack_type,
        country=country,
        start_time=start_time,
        end_time=end_time,
        **ta
    )
    return {
        "data": [serialize_event(e) for e in events],
        "total": total,
        "page": page,
        "limit": limit,
        "pages": (total + limit - 1) // limit
    }

# Real-world Data Ingestion
@app.post("/api/ingest/csv")
async def ingest_csv(file: UploadFile = File(...), current_user: User = Depends(get_current_user)):
    if not file.filename.endswith('.csv'):
        raise HTTPException(status_code=400, detail="Only CSV files are supported.")

    content = await file.read()
    try:
        df = pd.read_csv(io.StringIO(content.decode('utf-8')))
        required_cols = {'timestamp', 'user', 'ip', 'action', 'status', 'resource'}
        if not required_cols.issubset(set(df.columns)):
            raise HTTPException(status_code=400, detail=f"CSV must contain columns: {required_cols}")

        df['_tenant_id'] = current_user.id
        save_dir = os.path.join(os.path.dirname(__file__), '..', 'logs_ingest')
        os.makedirs(save_dir, exist_ok=True)
        filename = f"real_data_{int(time.time())}.csv"
        filepath = os.path.join(save_dir, filename)
        df.to_csv(filepath, index=False)

        return {"message": "CSV uploaded and queued for ingestion.", "events_count": len(df), "file": filename}
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to process CSV: {str(e)}")

@app.post("/api/ingest/json")
def ingest_json(batch: LogBatchSchema, current_user: User = Depends(get_current_user)):
    if not batch.events:
        raise HTTPException(status_code=400, detail="Empty event batch.")

    df = pd.DataFrame([e.dict() for e in batch.events])
    df['_tenant_id'] = current_user.id

    save_dir = os.path.join(os.path.dirname(__file__), '..', 'logs_ingest')
    os.makedirs(save_dir, exist_ok=True)
    filename = f"real_data_{int(time.time())}.csv"
    filepath = os.path.join(save_dir, filename)
    df.to_csv(filepath, index=False)

    return {"message": "Logs uploaded and queued for ingestion.", "events_count": len(df), "file": filename}

# Stats / KPIs
@app.get("/api/stats")
def get_stats(current_user: User = Depends(get_current_user)):
    ta = _tenant_args(current_user)
    return db.get_stats(**ta)

@app.get("/api/metrics/mttd-mttr")
def get_mttd_mttr(current_user: User = Depends(get_current_user)):
    ta = _tenant_args(current_user)
    return db.get_mttd_mttr_stats(**ta)

# Incidents
@app.get("/api/incidents")
def get_incidents(status: Optional[str] = None, current_user: User = Depends(get_current_user)):
    ta = _tenant_args(current_user)
    incidents = db.fetch_incidents(status=status, **ta)
    return {"data": [serialize_incident(i) for i in incidents]}

@app.get("/api/incidents/{incident_id}")
def get_incident(incident_id: int, current_user: User = Depends(get_current_user)):
    ta = _tenant_args(current_user)
    incident, log_event = db.get_incident_details(incident_id, **ta)
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    result = serialize_incident(incident)
    if log_event:
        result["log_event"] = serialize_event(log_event)
    return result

@app.post("/api/incidents/{incident_id}/status")
def update_incident_status(incident_id: int, body: StatusUpdate, current_user: User = Depends(get_current_user)):
    valid_statuses = ["OPEN", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE"]
    if body.status not in valid_statuses:
        raise HTTPException(status_code=400, detail=f"Invalid status. Must be one of: {valid_statuses}")
    ta = _tenant_args(current_user)
    db.update_incident_status(incident_id, body.status, body.owner, **ta)
    return {"success": True, "incident_id": incident_id, "new_status": body.status}

# Serializers for new models
def serialize_asset(a):
    return {
        "id": a.id,
        "hostname": a.hostname,
        "ip_address": a.ip_address,
        "os": a.os or "Unknown",
        "environment": a.environment,
        "owner": a.owner,
        "criticality": a.criticality,
        "tags": a.tags,
        "created_at": a.created_at.isoformat() if a.created_at else None,
        "updated_at": a.updated_at.isoformat() if a.updated_at else None,
        "tenant_id": a.tenant_id
    }

def serialize_vulnerability(v):
    return {
        "id": v.id,
        "asset_id": v.asset_id,
        "cve": v.cve,
        "cvss_score": v.cvss_score,
        "severity": v.severity,
        "description": v.description,
        "remediation": v.remediation,
        "published_date": v.published_date.isoformat() if v.published_date else None,
        "created_at": v.created_at.isoformat() if v.created_at else None
    }

def serialize_case(c):
    return {
        "id": c.id,
        "title": c.title,
        "description": c.description,
        "severity": c.severity,
        "status": c.status,
        "assigned_to": c.assigned_to,
        "evidence": c.evidence,
        "resolution_notes": c.resolution_notes,
        "attachments": c.attachments,
        "created_at": c.created_at.isoformat() if c.created_at else None,
        "updated_at": c.updated_at.isoformat() if c.updated_at else None,
        "tenant_id": c.tenant_id
    }

def serialize_case_comment(cc):
    return {
        "id": cc.id,
        "case_id": cc.case_id,
        "user": cc.user,
        "comment": cc.comment,
        "created_at": cc.created_at.isoformat() if cc.created_at else None
    }

def serialize_audit_log(al):
    return {
        "id": al.id,
        "timestamp": al.timestamp.isoformat() if al.timestamp else None,
        "user": al.user,
        "action": al.action,
        "ip_address": al.ip_address,
        "detail": al.detail,
        "tenant_id": al.tenant_id
    }

# Asset Management Endpoints
@app.get("/api/assets")
def get_assets(current_user: User = Depends(get_current_user)):
    ta = _tenant_args(current_user)
    assets = db.fetch_assets(**ta)
    return {"data": [serialize_asset(a) for a in assets]}

@app.post("/api/assets")
def create_asset(body: AssetCreateRequest, current_user: User = Depends(get_current_user)):
    db.log_audit(current_user.email, "create_asset", detail=f"Registered asset: {body.hostname} ({body.ip_address})", tenant_id=current_user.id)
    asset = db.insert_asset(
        hostname=body.hostname,
        ip_address=body.ip_address,
        owner=body.owner,
        environment=body.environment,
        criticality=body.criticality,
        asset_type=body.asset_type,
        tags=body.tags,
        tenant_id=current_user.id
    )
    return serialize_asset(asset)

# Vulnerability Management Endpoints
@app.get("/api/vulnerabilities")
def get_vulnerabilities(current_user: User = Depends(get_current_user)):
    ta = _tenant_args(current_user)
    vulns = db.fetch_vulnerabilities(**ta)
    return {"data": [serialize_vulnerability(v) for v in vulns]}

@app.post("/api/vulnerabilities/import")
async def import_vulnerabilities(
    file: UploadFile = File(...),
    scanner_type: str = Form(...),
    current_user: User = Depends(get_current_user)
):
    content = await file.read()
    xml_str = content.decode("utf-8")
    
    db.log_audit(current_user.email, "import_vulnerabilities", detail=f"Imported {scanner_type} scan file: {file.filename}", tenant_id=current_user.id)

    from src.vulnerability_parser import parse_nmap_xml, parse_nessus_xml, parse_openvas_xml
    
    if scanner_type == "nmap":
        assets_parsed = parse_nmap_xml(xml_str)
        for a in assets_parsed:
            db.insert_asset(
                hostname=a["hostname"],
                ip_address=a["ip_address"],
                owner="Nmap Scan",
                environment="Production",
                criticality="Medium",
                asset_type="server",
                tags="Nmap Scan",
                tenant_id=current_user.id
            )
        return {"success": True, "message": f"Successfully parsed and registered {len(assets_parsed)} assets from Nmap scan"}
        
    elif scanner_type in ("nessus", "openvas"):
        if scanner_type == "nessus":
            vulns_parsed = parse_nessus_xml(xml_str)
        else:
            vulns_parsed = parse_openvas_xml(xml_str)
            
        imported_count = 0
        for v in vulns_parsed:
            asset = db.get_asset_by_ip(v["ip_address"], tenant_id=current_user.id)
            if not asset:
                asset = db.insert_asset(
                    hostname=f"scan-host-{v['ip_address'].replace('.', '-')}",
                    ip_address=v["ip_address"],
                    owner="Scan Import",
                    environment="Production",
                    criticality="Medium",
                    asset_type="server",
                    tags="Scan Ingest",
                    tenant_id=current_user.id
                )
            
            db.insert_vulnerability(
                asset_id=asset.id,
                cve=v["cve"],
                cvss_score=v["cvss_score"],
                severity=v["severity"],
                description=v["description"],
                remediation=v["remediation"],
                tenant_id=current_user.id
            )
            imported_count += 1
        return {"success": True, "message": f"Successfully imported {imported_count} vulnerabilities from {scanner_type} scan"}
    else:
        raise HTTPException(status_code=400, detail="Invalid scanner_type. Must be nmap, nessus, or openvas.")

# Case Management Endpoints
@app.get("/api/cases")
def get_cases(current_user: User = Depends(get_current_user)):
    ta = _tenant_args(current_user)
    cases = db.fetch_cases(**ta)
    return {"data": [serialize_case(c) for c in cases]}

@app.get("/api/cases/{case_id}")
def get_case(case_id: int, current_user: User = Depends(get_current_user)):
    details = db.get_case_details(case_id, tenant_id=current_user.id if current_user.role != "admin" else None)
    if not details:
        raise HTTPException(status_code=404, detail="Case not found")
    return {
        "case": serialize_case(details["case"]),
        "comments": [serialize_case_comment(cc) for cc in details["comments"]]
    }

@app.post("/api/cases")
def create_case_route(body: CaseCreateRequest, current_user: User = Depends(get_current_user)):
    db.log_audit(current_user.email, "create_case", detail=f"Created case: {body.title}", tenant_id=current_user.id)
    c = db.create_case(
        title=body.title,
        description=body.description,
        severity=body.severity,
        assigned_to=body.assigned_to,
        tenant_id=current_user.id
    )
    return serialize_case(c)

@app.put("/api/cases/{case_id}")
def update_case_route(case_id: int, body: CaseUpdateRequest, current_user: User = Depends(get_current_user)):
    db.log_audit(current_user.email, "update_case", detail=f"Updated case: {case_id} (Status: {body.status})", tenant_id=current_user.id)
    success = db.update_case(
        case_id=case_id,
        status=body.status,
        assigned_to=body.assigned_to,
        resolution_notes=body.resolution_notes,
        attachments=body.attachments,
        tenant_id=current_user.id if current_user.role != "admin" else None
    )
    if not success:
        raise HTTPException(status_code=404, detail="Case not found or permission denied")
    return {"success": True}

@app.post("/api/cases/{case_id}/comments")
def add_comment_route(case_id: int, body: CommentCreateRequest, current_user: User = Depends(get_current_user)):
    t_id = current_user.id if current_user.role != "admin" else None
    details = db.get_case_details(case_id, tenant_id=t_id)
    if not details:
        raise HTTPException(status_code=404, detail="Case not found")
    
    cc = db.add_case_comment(case_id, current_user.display_name or current_user.email, body.comment, tenant_id=t_id)
    return serialize_case_comment(cc)

# Security Copilot Endpoints
@app.post("/api/copilot/chat")
def copilot_chat(body: CopilotChatRequest, current_user: User = Depends(get_current_user)):
    from src.security_copilot import SecurityCopilot
    copilot = SecurityCopilot(db)
    response_text = copilot.ask(body.message, tenant_id=current_user.id, user_role=current_user.role)
    return {"response": response_text}

# Audit Logging Endpoints
@app.get("/api/audit-logs")
def get_audit_logs(current_user: User = Depends(get_current_user)):
    logs = db.fetch_audit_logs(tenant_id=current_user.id if current_user.role != "admin" else None)
    return {"data": [serialize_audit_log(al) for al in logs]}

# Detection Lab Endpoints
@app.post("/api/detection-lab/run")
def run_detection_lab(current_user: User = Depends(get_current_user)):
    db.log_audit(current_user.email, "run_detection_lab", detail="Triggered detection validation suite", tenant_id=current_user.id)
    from src.detection_lab import DetectionValidationLab
    lab = DetectionValidationLab(tenant_id=current_user.id)
    metrics = lab.run_eval()
    return metrics

# SOAR Response
def _soar_scope(current_user: User) -> Optional[int]:
    """Returns tenant_id to filter SOAR data by, or None for admins (global view)."""
    return None if current_user.role == "admin" else current_user.id


@app.post("/api/response/{incident_id}")
def trigger_response(incident_id: int, body: ResponseTrigger = Body(default=None), current_user: User = Depends(get_current_user)):
    ta = _tenant_args(current_user)
    incident, log_event = db.get_incident_details(incident_id, **ta)
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")

    if body and not body.force and incident.response_actions:
        return {"message": "Response already executed", "actions": json.loads(incident.response_actions or "[]")}

    # Tenant context: admins fall back to the incident's owning tenant so the
    # action gets logged against the right bucket.
    tenant_id = current_user.id
    if current_user.role == "admin":
        owning = getattr(incident, "tenant_id", None)
        if owning is not None:
            tenant_id = owning

    event_dict = {
        "user": incident.user,
        "action": incident.action,
        "ip": log_event.ip if log_event else "unknown",
        "risk_score": incident.risk_score,
        "explanation": log_event.explanation if log_event else "",
        "attack_type": incident.attack_type or "unknown",
        "tenant_id": tenant_id,
    }
    response = execute_response(event_dict, incident_id, tenant_id=tenant_id)
    db.update_incident_response(incident_id, json.dumps(response.get("actions_taken", [])),
                                tenant_id=tenant_id)
    return response

@app.get("/api/response/log")
def get_response_log_endpoint(limit: int = Query(50, ge=1, le=200), current_user: User = Depends(get_current_user)):
    raw = get_response_log(limit=limit, tenant_id=_soar_scope(current_user))
    # Flatten: each action becomes its own entry with context
    flat = []
    for entry in raw:
        for action_item in entry.get("actions_taken", []):
            flat.append({
                "timestamp": entry.get("timestamp"),
                "incident_id": entry.get("incident_id"),
                "tenant_id": entry.get("tenant_id"),
                "user": entry.get("user"),
                "ip": entry.get("ip"),
                "risk_score": entry.get("risk_score"),
                "action": action_item.get("action", "unknown"),
                "target": action_item.get("ip") or action_item.get("user") or action_item.get("target", ""),
                "status": action_item.get("status", "unknown"),
                "message": action_item.get("message", ""),
            })
    return {"data": flat[:limit], "scope": "all" if current_user.role == "admin" else "tenant"}

@app.get("/api/response/blocked-ips")
def get_blocked_ips_endpoint(current_user: User = Depends(get_current_user)):
    return {
        "data": get_blocked_ips(tenant_id=_soar_scope(current_user)),
        "scope": "all" if current_user.role == "admin" else "tenant",
    }

@app.get("/api/response/disabled-accounts")
def get_disabled_accounts_endpoint(current_user: User = Depends(get_current_user)):
    return {
        "data": get_disabled_accounts(tenant_id=_soar_scope(current_user)),
        "scope": "all" if current_user.role == "admin" else "tenant",
    }

# Attack Graph
@app.get("/api/attack-graph")
def get_attack_graph(current_user: User = Depends(get_current_user)):
    ta = _tenant_args(current_user)
    events = db.get_recent_events_for_graph(limit=200, **ta)
    if not events:
        return {"nodes": [], "links": [], "node_count": 0, "link_count": 0}
    G = build_graph(events)
    return graph_to_json(G)

@app.get("/api/attack-chains")
def get_attack_chains_endpoint(current_user: User = Depends(get_current_user)):
    ta = _tenant_args(current_user)
    events = db.get_recent_events_for_graph(limit=300, **ta)
    chains = get_attack_chains(events, window_minutes=15)
    return {"data": chains, "count": len(chains)}

# ML Metrics (admin-only)
@app.get("/api/ml-metrics")
def get_ml_metrics_endpoint(current_user: User = Depends(require_admin)):
    metrics = get_ml_metrics()
    if not metrics:
        return {"message": "No ML metrics found. Run utils/train_ml_engine.py first."}

    # Build live confusion matrix from actual database events
    ta = _tenant_args(current_user)
    session = db.Session()
    try:
        from sqlalchemy import func as sa_func
        q = session.query(
            LogEvent.attack_type,
            sa_func.count(LogEvent.id)
        ).group_by(LogEvent.attack_type)
        q = db._apply_tenant_filter(q, LogEvent, ta.get("tenant_id"), ta.get("user_role"))
        rows = q.all()
        live_counts = {atype: count for atype, count in rows if atype}
        total_live = sum(live_counts.values())

        # Build per-class distribution for live data
        live_classes = sorted(live_counts.keys())
        live_matrix_data = []
        for cls in live_classes:
            live_matrix_data.append({
                "class": cls.replace("_", " "),
                "count": live_counts[cls],
                "pct": round(live_counts[cls] / total_live * 100, 1) if total_live else 0,
            })

        # Compute live accuracy proxies from severity tiers
        normal_count = live_counts.get("normal", 0)
        attack_count = total_live - normal_count

        # Analyst-verified counts (from incidents marked as resolved or false_positive)
        from src.database import Incident
        iq = session.query(Incident)
        iq = db._apply_tenant_filter(iq, Incident, ta.get("tenant_id"), ta.get("user_role"))
        confirmed = iq.filter(Incident.status == "RESOLVED").count()
        false_pos = iq.filter(Incident.status == "FALSE_POSITIVE").count()
        total_reviewed = confirmed + false_pos

        metrics["live_matrix"] = {
            "total_events": total_live,
            "classes": live_matrix_data,
            "normal_count": normal_count,
            "attack_count": attack_count,
            "analyst_confirmed": confirmed,
            "analyst_false_positive": false_pos,
            "analyst_reviewed": total_reviewed,
            "live_fp_rate": round(false_pos / total_reviewed * 100, 1) if total_reviewed else 0,
            "live_precision": round(confirmed / (confirmed + false_pos) * 100, 1) if (confirmed + false_pos) else 0,
        }
    except Exception:
        metrics["live_matrix"] = None
    finally:
        session.close()

    return metrics

# Threat Intelligence
@app.get("/api/threat-intel/known-bad")
def get_known_bad(current_user: User = Depends(require_admin)):
    return {"data": get_known_bad_ips()}

@app.get("/api/threat-intel/{ip}")
def get_threat_intel(ip: str, current_user: User = Depends(get_current_user)):
    return check_ip(ip)

# Hourly Risk Timeline
@app.get("/api/risk-timeline")
def get_risk_timeline(hours: int = Query(24, ge=1, le=168), current_user: User = Depends(get_current_user)):
    ta = _tenant_args(current_user)
    events, _ = db.fetch_events_paginated(page=1, limit=2000, min_risk=0, **ta)
    from collections import defaultdict
    hourly = defaultdict(lambda: {"count": 0, "total_risk": 0.0, "max_risk": 0.0, "attacks": 0})
    now = datetime.utcnow()
    cutoff = now - timedelta(hours=hours)
    for e in events:
        if e.timestamp and e.timestamp >= cutoff:
            hour_key = e.timestamp.strftime("%Y-%m-%d %H:00")
            hourly[hour_key]["count"] += 1
            hourly[hour_key]["total_risk"] += (e.risk_score or 0)
            hourly[hour_key]["max_risk"] = max(hourly[hour_key]["max_risk"], e.risk_score or 0)
            if (e.attack_type or "normal") != "normal":
                hourly[hour_key]["attacks"] += 1
    result = []
    for hour_key in sorted(hourly.keys()):
        d = hourly[hour_key]
        result.append({
            "hour": hour_key,
            "events": d["count"],
            "avg_risk": round(d["total_risk"] / d["count"], 1) if d["count"] else 0,
            "max_risk": round(d["max_risk"], 1),
            "attacks": d["attacks"],
        })
    return {"data": result, "hours": hours}

# Country Distribution
@app.get("/api/geo-distribution")
def get_geo_distribution(current_user: User = Depends(get_current_user)):
    ta = _tenant_args(current_user)
    events, _ = db.fetch_events_paginated(page=1, limit=500, min_risk=0, **ta)
    country_counts = {}
    for e in events:
        country = e.country or _ip_to_country(e.ip or "")
        if country and country not in ("UNKNOWN",):
            country_counts[country] = country_counts.get(country, 0) + 1
    return {
        "data": [
            {"country": k, "count": v}
            for k, v in sorted(country_counts.items(), key=lambda x: -x[1])
        ]
    }

# MITRE ATT&CK
@app.get("/api/mitre/mapping")
def get_mitre_for_event(
    attack_type: str = Query(""),
    action: str = Query(""),
    current_user: User = Depends(get_current_user),
):
    # If no attack_type specified, return all mappings
    if not attack_type or attack_type == "all":
        from src.mitre_mapping import MITRE_ATTACK_MAP
        result = []
        for at, mapping in MITRE_ATTACK_MAP.items():
            if mapping.get("technique_id"):
                result.append({"attack_type": at, **mapping})
        return {"data": result, "count": len(result)}
    return get_mitre_mapping(attack_type, action)

@app.get("/api/mitre/techniques")
def list_mitre_techniques(current_user: User = Depends(get_current_user)):
    return {"data": get_all_techniques()}

@app.get("/api/mitre/all-mappings")
def get_all_mitre_mappings(current_user: User = Depends(get_current_user)):
    """Return all attack_type -> MITRE ATT&CK mappings."""
    from src.mitre_mapping import MITRE_ATTACK_MAP
    result = []
    for attack_type, mapping in MITRE_ATTACK_MAP.items():
        if mapping.get("technique_id"):  # skip 'normal'
            result.append({
                "attack_type": attack_type,
                **mapping,
            })
    return {"data": result, "count": len(result)}

@app.get("/api/mitre/event/{event_id}")
def get_event_mitre(event_id: int, current_user: User = Depends(get_current_user)):
    ta = _tenant_args(current_user)
    events, _ = db.fetch_events_paginated(page=1, limit=1000, **ta)
    event = next((e for e in events if e.id == event_id), None)
    if not event:
        raise HTTPException(status_code=404, detail="Event not found")
    mapping = get_mitre_mapping(event.attack_type or "", event.action or "")
    return {
        "event_id": event_id,
        "attack_type": event.attack_type,
        "action": event.action,
        "mitre": mapping
    }

# SHAP / Explainability
@app.get("/api/explainability")
def get_explainability(current_user: User = Depends(get_current_user)):
    cached = load_cached_shap()
    if cached.get("features"):
        return cached
    return get_static_feature_importance()

@app.get("/api/shap")
def get_shap_values(current_user: User = Depends(get_current_user)):
    """Alias for /api/explainability — SHAP feature importance."""
    cached = load_cached_shap()
    if cached.get("features"):
        return cached
    return get_static_feature_importance()

# Threat Prediction
@app.get("/api/prediction")
def get_threat_prediction(current_user: User = Depends(get_current_user)):
    ta = _tenant_args(current_user)
    events = db.get_recent_events_for_graph(limit=100, **ta)
    return get_prediction_from_db_events(events)

# Attack Timeline
@app.get("/api/timeline/{incident_id}")
def get_incident_timeline(incident_id: int, current_user: User = Depends(get_current_user)):
    ta = _tenant_args(current_user)
    incident, log_event = db.get_incident_details(incident_id, **ta)
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")

    all_events, _ = db.fetch_events_paginated(page=1, limit=500, **ta)
    if not log_event:
        return {"timeline": [], "incident_id": incident_id}

    ts = log_event.timestamp
    user = log_event.user or ""
    ip = log_event.ip or ""

    timeline = []
    for e in all_events:
        if not e.timestamp:
            continue
        diff = abs((e.timestamp - ts).total_seconds())
        if diff <= 1800 and (e.user == user or e.ip == ip):
            mitre = get_mitre_mapping(e.attack_type or "", e.action or "")
            timeline.append({
                "id": e.id,
                "timestamp": e.timestamp.isoformat(),
                "user": e.user,
                "ip": e.ip,
                "action": e.action,
                "resource": e.resource,
                "risk_score": round(e.risk_score or 0, 1),
                "attack_type": e.attack_type or "normal",
                "mitre_id": mitre.get("technique_id"),
                "mitre_tactic": mitre.get("tactic"),
                "mitre_name": mitre.get("technique_name"),
                "is_focal": e.id == log_event.id,
            })

    timeline.sort(key=lambda x: x["timestamp"])
    return {
        "incident_id": incident_id,
        "user": user,
        "ip": ip,
        "focal_timestamp": ts.isoformat(),
        "timeline": timeline
    }

# Events with MITRE enrichment
@app.get("/api/events/mitre")
def get_events_with_mitre(
    limit: int = Query(50, ge=1, le=200),
    min_risk: float = Query(50, ge=0, le=100),
    current_user: User = Depends(get_current_user),
):
    ta = _tenant_args(current_user)
    events, total = db.fetch_events_paginated(page=1, limit=limit, min_risk=min_risk, **ta)
    result = []
    for e in events:
        mitre = get_mitre_mapping(e.attack_type or "", e.action or "")
        result.append({
            **serialize_event(e),
            "mitre_id": mitre.get("technique_id"),
            "mitre_tactic": mitre.get("tactic"),
            "mitre_name": mitre.get("technique_name"),
            "mitre_url": mitre.get("url"),
        })
    return {"data": result, "total": total}

# ─── Phase 4: Neo4j Attack-Graph Backend ─────────────────────────────────────

@app.get("/api/attack-graph/neo4j")
def attack_graph_neo4j(current_user: User = Depends(get_current_user)):
    """Neo4j-backed graph (falls back gracefully if NEO4J_URI is not set)."""
    from src.attack_graph_neo4j import get_graph, is_configured
    if not is_configured():
        # Graceful degradation — fall through to NetworkX
        ta = _tenant_args(current_user)
        events = db.get_recent_events_for_graph(limit=200, **ta)
        if not events:
            return {"backend": "networkx", "configured": False, "nodes": [], "links": [], "node_count": 0, "link_count": 0}
        from src.attack_graph import build_graph, graph_to_json
        G = build_graph(events)
        out = graph_to_json(G)
        out["backend"] = "networkx"
        out["configured"] = False
        return out
    tenant_id = current_user.id if current_user.role != "admin" else None
    out = get_graph(tenant_id=tenant_id, limit=200)
    out["backend"] = "neo4j"
    return out


@app.get("/api/attack-graph/neo4j/stats")
def attack_graph_neo4j_stats(current_user: User = Depends(require_admin)):
    from src.attack_graph_neo4j import stats
    return stats()


# ─── Phase 4: STIX/TAXII Threat-Intel Feed ───────────────────────────────────

@app.get("/api/stix/indicators")
def stix_indicators(current_user: User = Depends(get_current_user)):
    """Return the cached STIX indicator bundle (read-only, all users)."""
    from src.stix_taxii import get_cached_indicators, is_configured
    out = get_cached_indicators()
    out["server_configured"] = is_configured()
    return out


@app.post("/api/stix/pull")
def stix_pull(max_indicators: int = Query(1000, ge=1, le=10000),
              current_user: User = Depends(require_admin)):
    """Trigger a fresh pull from the configured TAXII server."""
    from src.stix_taxii import pull_feeds
    return pull_feeds(max_indicators=max_indicators)


# ─── Phase 3: Compliance Reports ─────────────────────────────────────────────

@app.get("/api/compliance/report")
def compliance_report_endpoint(
    framework: str = Query("soc2", pattern="^(soc2|iso27001)$"),
    days: int = Query(90, ge=1, le=730),
    current_user: User = Depends(require_admin),
):
    """SOC 2 / ISO 27001 evidence report covering the trailing N days."""
    from src.compliance_report import generate_report
    end = datetime.utcnow()
    start = end - timedelta(days=days)
    return generate_report(db, framework=framework, period_start=start, period_end=end)


# ─── Phase 3: Custom Playbook Builder ────────────────────────────────────────

_VALID_STEP_TYPES = {
    "block_ip", "disable_account", "dispatch_alert", "run_webhook",
    "set_incident_status", "siem_export", "delay",
}


def serialize_playbook(pb: Playbook) -> dict:
    try:
        steps = json.loads(pb.steps or "[]")
    except Exception:
        steps = []
    return {
        "id": pb.id,
        "tenant_id": pb.tenant_id,
        "name": pb.name,
        "description": pb.description or "",
        "enabled": bool(pb.enabled),
        "trigger_attack_types": pb.trigger_attack_types or "",
        "trigger_min_risk": pb.trigger_min_risk or 0,
        "trigger_application_id": pb.trigger_application_id,
        "steps": steps,
        "step_count": len(steps),
        "created_at": pb.created_at.isoformat() if pb.created_at else None,
        "updated_at": pb.updated_at.isoformat() if pb.updated_at else None,
    }


def _validate_steps(steps: list) -> list:
    """Normalise step list and reject unknown types."""
    out = []
    for s in steps:
        if hasattr(s, "dict"):
            s = s.dict()
        stype = (s.get("type") or "").lower()
        if stype not in _VALID_STEP_TYPES:
            raise HTTPException(status_code=400, detail=f"unknown step type: {s.get('type')}")
        out.append({"type": stype, "params": s.get("params") or {}})
    return out


@app.get("/api/playbooks/custom")
def list_custom_playbooks(current_user: User = Depends(get_current_user)):
    pbs = db.list_playbooks(tenant_id=current_user.id)
    return {"data": [serialize_playbook(p) for p in pbs]}


@app.post("/api/playbooks/custom")
def create_custom_playbook(body: CustomPlaybookRequest, current_user: User = Depends(get_current_user)):
    if not body.name.strip():
        raise HTTPException(status_code=400, detail="name required")
    steps_json = json.dumps(_validate_steps(body.steps))
    pb = db.create_playbook(
        tenant_id=current_user.id,
        name=body.name.strip(),
        description=body.description or "",
        enabled=bool(body.enabled),
        trigger_attack_types=body.trigger_attack_types or "",
        trigger_min_risk=float(body.trigger_min_risk or 70.0),
        trigger_application_id=body.trigger_application_id,
        steps=steps_json,
    )
    return serialize_playbook(pb)


@app.get("/api/playbooks/custom/{pb_id}")
def get_custom_playbook(pb_id: int, current_user: User = Depends(get_current_user)):
    pb = db.get_playbook(pb_id, current_user.id)
    if not pb:
        raise HTTPException(status_code=404, detail="playbook not found")
    return serialize_playbook(pb)


@app.patch("/api/playbooks/custom/{pb_id}")
def update_custom_playbook(pb_id: int, body: CustomPlaybookUpdate, current_user: User = Depends(get_current_user)):
    fields = body.model_dump(exclude_unset=True)
    if "steps" in fields and fields["steps"] is not None:
        fields["steps"] = json.dumps(_validate_steps(fields["steps"]))
    pb = db.update_playbook(pb_id, current_user.id, **fields)
    if not pb:
        raise HTTPException(status_code=404, detail="playbook not found")
    return serialize_playbook(pb)


@app.delete("/api/playbooks/custom/{pb_id}")
def delete_custom_playbook(pb_id: int, current_user: User = Depends(get_current_user)):
    ok = db.delete_playbook(pb_id, current_user.id)
    if not ok:
        raise HTTPException(status_code=404, detail="playbook not found")
    return {"success": True, "id": pb_id}


@app.post("/api/playbooks/custom/{pb_id}/dry-run")
def dry_run_custom_playbook(pb_id: int, body: PlaybookDryRunRequest, current_user: User = Depends(get_current_user)):
    pb = db.get_playbook(pb_id, current_user.id)
    if not pb:
        raise HTTPException(status_code=404, detail="playbook not found")
    from src.playbook_runner import dry_run
    return dry_run(serialize_playbook(pb), body.sample_event)


# ─── Phase 2: Advanced ML ────────────────────────────────────────────────────

@app.get("/api/ml/ensemble")
def ml_ensemble_metrics(current_user: User = Depends(require_admin)):
    """Return saved LGBM vs XGB vs combined-ensemble comparison."""
    from src.ensemble_engine import get_ensemble_metrics, compute_and_save_ensemble_metrics
    cached = get_ensemble_metrics()
    if cached.get("per_model"):
        return cached
    try:
        return compute_and_save_ensemble_metrics()
    except Exception as e:
        return {"error": str(e)}

@app.post("/api/ml/ensemble/train")
def ml_ensemble_train(current_user: User = Depends(require_admin)):
    """Train XGBoost and recompute ensemble metrics."""
    from src.ensemble_engine import train_xgboost, compute_and_save_ensemble_metrics
    xgb_metrics = train_xgboost()
    ensemble = compute_and_save_ensemble_metrics()
    return {"xgb": xgb_metrics, "ensemble": ensemble}


@app.get("/api/ml/zero-day")
def ml_zero_day(current_user: User = Depends(get_current_user)):
    """Cluster recent normal-but-suspicious events to surface candidate zero-days."""
    from src.zero_day_detector import cluster_zero_day_events
    ta = _tenant_args(current_user)
    events = db.get_recent_events_for_graph(limit=1000, **ta)
    # We want all events (including risk < 50) for zero-day analysis,
    # so refetch via fetch_events_paginated which doesn't pre-filter.
    events, _ = db.fetch_events_paginated(page=1, limit=2000, min_risk=0, **ta)
    return cluster_zero_day_events(events)


@app.get("/api/ml/sequence-anomaly")
def ml_sequence_anomaly(top_k: int = Query(10, ge=1, le=50), current_user: User = Depends(get_current_user)):
    """Score user sessions for transformer-based sequence anomaly."""
    from src.sequence_anomaly import score_sessions
    ta = _tenant_args(current_user)
    events, _ = db.fetch_events_paginated(page=1, limit=2000, min_risk=0, **ta)
    return score_sessions(events, top_k=top_k)


@app.post("/api/ml/sequence-anomaly/train")
def ml_sequence_anomaly_train(epochs: int = Query(5, ge=1, le=50), current_user: User = Depends(require_admin)):
    """Train the transformer on the platform's full event history (admin)."""
    from src.sequence_anomaly import train_sequence_transformer
    events, _ = db.fetch_events_paginated(page=1, limit=10000, min_risk=0, tenant_id=None, user_role="admin")
    return train_sequence_transformer(events, epochs=epochs)


# ─── WebSocket ────────────────────────────────────────────────────────────────

@app.websocket("/ws/live-feed")
async def websocket_live_feed(websocket: WebSocket, token: str = Query(default="")):
    """Live event feed.

    Browsers can't set Authorization headers on WebSockets, so the JWT is
    passed as ?token=... in the URL. The connection is rejected if the
    token is missing/invalid; otherwise it's tagged with the user's
    tenant_id so the broadcaster only forwards that tenant's events.
    """
    # Authenticate before accepting — close with 1008 (policy violation) on failure.
    from src.auth import decode_token
    if not token:
        await websocket.close(code=1008, reason="Missing token")
        return
    if token in _revoked_access_tokens:
        await websocket.close(code=1008, reason="Token revoked")
        return
    try:
        payload = decode_token(token)
        if payload.get("type") != "access":
            await websocket.close(code=1008, reason="Wrong token type")
            return
        user_id = int(payload["sub"])
    except HTTPException:
        await websocket.close(code=1008, reason="Invalid token")
        return

    session = db.Session()
    try:
        user = session.query(User).filter(User.id == user_id, User.is_active == True).first()  # noqa: E712
        if not user:
            await websocket.close(code=1008, reason="User not found")
            return
        tenant_id, user_role = user.id, user.role
    finally:
        session.close()

    await manager.connect(websocket, tenant_id=tenant_id, user_role=user_role)
    try:
        # Tenant-scoped history: same DB filter as GET /api/events.
        ta = {"tenant_id": None, "user_role": "admin"} if user_role == "admin" \
             else {"tenant_id": tenant_id, "user_role": user_role}
        events, _ = db.fetch_events_paginated(page=1, limit=10, **ta)
        for e in reversed(events):
            await websocket.send_json({
                "type": "history_event",
                "data": serialize_event(e)
            })

        while True:
            try:
                # Wait for client message OR timeout → send ping
                await asyncio.wait_for(websocket.receive_text(), timeout=30)
            except asyncio.TimeoutError:
                await websocket.send_json({"type": "ping"})
    except WebSocketDisconnect:
        manager.disconnect(websocket)
    except Exception:
        manager.disconnect(websocket)


# ── UEBA Endpoints ────────────────────────────────────────────────────────────

@app.get("/api/ueba/profiles")
def get_ueba_profiles(current_user: User = Depends(get_current_user)):
    all_profiles = get_all_profiles()
    if current_user.role != "admin":
        # Scope to only this tenant's users by cross-referencing event data
        tenant_events = db.fetch_all_events(limit=5000, tenant_id=current_user.id,
                                            user_role=current_user.role)
        tenant_users = {e.user for e in tenant_events}
        all_profiles = [p for p in all_profiles if p["user"] in tenant_users]
    return {"data": all_profiles}

@app.get("/api/ueba/user/{user}")
def get_ueba_user_profile(user: str, current_user: User = Depends(get_current_user)):
    if current_user.role != "admin":
        # Verify this user belongs to the tenant
        tenant_events = db.fetch_all_events(limit=100, tenant_id=current_user.id,
                                            user_role=current_user.role)
        tenant_users = {e.user for e in tenant_events}
        if user not in tenant_users:
            raise HTTPException(status_code=404, detail="User not found in your tenant")
    return get_user_profile(user)


# ── Extended Threat Intel ─────────────────────────────────────────────────────

@app.get("/api/threat-intel/extended/{ip}")
def get_extended_threat_intel(ip: str, current_user: User = Depends(get_current_user)):
    return extended_check_ip(ip)

@app.get("/api/threat-intel/domain/{domain}")
def check_domain(domain: str, current_user: User = Depends(get_current_user)):
    return check_domain_virustotal(domain)


# ── Feedback Loop / Online Learning ─────────────────────────────────────────

@app.get("/api/feedback/stats")
def get_feedback_statistics(current_user: User = Depends(require_admin)):
    return get_feedback_stats()

@app.get("/api/model/drift")
def get_model_drift(current_user: User = Depends(require_admin)):
    return get_drift_metrics()

@app.post("/api/feedback/{incident_id}")
def submit_feedback(incident_id: int, body: dict, current_user: User = Depends(get_current_user)):
    ta = _tenant_args(current_user)
    incident, log_event = db.get_incident_details(incident_id, **ta)
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")

    label = body.get("label", "")
    if label not in ("false_positive", "confirmed_threat", "escalated", "benign"):
        raise HTTPException(status_code=400, detail="Invalid label. Use: false_positive, confirmed_threat, escalated, benign")

    event_data = serialize_event(log_event) if log_event else {"attack_type": incident.attack_type}
    entry = record_feedback(
        incident_id=incident_id,
        event_data=event_data,
        analyst_label=label,
        original_prediction=incident.attack_type or "unknown",
        analyst=body.get("analyst", current_user.display_name or current_user.email),
    )

    if label == "false_positive":
        db.update_incident_status(incident_id, "FALSE_POSITIVE", current_user.display_name or current_user.email, **ta)

    # Closed-loop retraining: nudge the worker to evaluate retrain thresholds.
    try:
        from src.ingest_queue import enqueue_job
        enqueue_job("retrain_check")
    except Exception:
        pass

    return {"success": True, "feedback": entry}


# ── Closed-Loop Retraining ──────────────────────────────────────────────────

@app.post("/api/ml/retrain")
def trigger_retrain(background_tasks: BackgroundTasks,
                    current_user: User = Depends(require_admin)):
    """Admin: force a model retrain. Queued to the worker when Redis is up,
    otherwise runs in-process as a FastAPI background task."""
    try:
        from src.ingest_queue import enqueue_job
        if enqueue_job("retrain_force"):
            return {"queued": True, "mode": "worker"}
    except Exception:
        pass
    from src.retraining import run_retraining
    background_tasks.add_task(run_retraining, True)
    return {"queued": True, "mode": "inline"}


@app.get("/api/ml/retrain/status")
def retrain_status(current_user: User = Depends(require_admin)):
    from src.retraining import get_retrain_status, should_retrain, RETRAIN_MIN_FEEDBACK
    status = get_retrain_status()
    stats = get_feedback_stats()
    new_feedback = stats["total_feedback"] - status.get("feedback_count_at_last_retrain", 0)
    return {
        **status,
        "feedback_total": stats["total_feedback"],
        "feedback_since_last_retrain": max(0, new_feedback),
        "retrain_threshold": RETRAIN_MIN_FEEDBACK,
        "would_retrain_now": should_retrain(),
    }


# ── Adversarial Robustness ──────────────────────────────────────────────────

@app.get("/api/adversarial/results")
def get_adversarial_results(current_user: User = Depends(require_admin)):
    cached = get_cached_results()
    if cached.get("tests") and len(cached["tests"]) > 0:
        return cached
    # Auto-run if no cached results exist
    try:
        from src.ml_engine import load_ml_engine
        model, encoders = load_ml_engine()
        if model is not None:
            return run_adversarial_tests(model, encoders)
    except Exception:
        pass
    return cached

@app.post("/api/adversarial/run")
def run_adversarial(current_user: User = Depends(require_admin)):
    from src.ml_engine import load_ml_engine
    model, encoders = load_ml_engine()
    if model is None:
        raise HTTPException(status_code=400, detail="ML model not loaded. Train it first.")
    return run_adversarial_tests(model, encoders)


# ── Telegram Bot Endpoints ────────────────────────────────────────────────────

@app.get("/api/telegram/status")
def telegram_status(current_user: User = Depends(require_admin)):
    info = get_bot_info()
    configured = bool(os.getenv("TELEGRAM_BOT_TOKEN")) and bool(os.getenv("TELEGRAM_CHAT_ID"))
    if info:
        return {"status": "online", "configured": True, "bot_name": f"@{info.get('username', '')}", "name": info.get("first_name", "")}
    return {"status": "offline", "configured": configured, "bot_name": "N/A", "error": "Bot not reachable — check TELEGRAM_BOT_TOKEN"}

@app.post("/api/telegram/test")
def telegram_test_message(current_user: User = Depends(require_admin)):
    ok = send_system_status(
        "TrustFlow Telegram integration is working!\n\nThis is a test message from your SOC platform."
    )
    return {"sent": ok}


# ── Real Log File Upload ──────────────────────────────────────────────────────

@app.post("/api/upload/log-file")
async def upload_real_log_file(file: UploadFile = File(...), current_user: User = Depends(get_current_user)):
    content = await file.read()
    tmp_path = os.path.join(os.path.dirname(__file__), '..', 'logs_ingest', f"uploaded_{int(time.time())}_{file.filename}")
    os.makedirs(os.path.dirname(tmp_path), exist_ok=True)
    with open(tmp_path, 'wb') as f_out:
        f_out.write(content)

    try:
        # First: try to detect standard CSV with known columns
        if file.filename.endswith('.csv'):
            try:
                df = pd.read_csv(tmp_path)
                required_cols = {'timestamp', 'user', 'ip', 'action', 'status', 'resource'}
                if required_cols.issubset(set(df.columns)):
                    df['_tenant_id'] = current_user.id
                    csv_path = os.path.join(os.path.dirname(tmp_path), f"parsed_{int(time.time())}.csv")
                    df.to_csv(csv_path, index=False)
                    os.remove(tmp_path)
                    events = df.head(3).to_dict('records')
                    return {
                        "message": f"{file.filename} parsed successfully (standard CSV format)",
                        "events_count": len(df),
                        "sample_events": events,
                        "log_format": "standard_csv",
                    }
            except Exception:
                pass

        # Fallback: use log format parsers
        events = parse_log_file(tmp_path)
        if not events:
            return {"message": "File parsed but no events matched known log formats.", "events_count": 0}

        df = pd.DataFrame(events)
        df['_tenant_id'] = current_user.id
        csv_path = os.path.join(os.path.dirname(tmp_path), f"parsed_{int(time.time())}.csv")
        df.to_csv(csv_path, index=False)
        os.remove(tmp_path)
        return {
            "message": f"{file.filename} parsed successfully",
            "events_count": len(events),
            "sample_events": events[:3],
            "log_format": events[0].get('_source', 'unknown') if events else 'unknown',
        }
    except Exception as e:
        return {"error": f"Parse failed: {str(e)}"}


# ── SOAR Playbooks ──────────────────────────────────────────────────────────

@app.get("/api/playbooks")
def list_playbooks(current_user: User = Depends(get_current_user)):
    playbooks = get_all_playbooks()
    # Enrich with actions count so frontend shows step counts
    for pb in playbooks:
        pb["actions"] = pb.get("steps", [])
        pb["actions_count"] = len(pb.get("steps", []))
    return {"data": playbooks}

@app.get("/api/playbooks/{attack_type}")
def get_playbook_for_type(attack_type: str, risk_score: float = Query(80), current_user: User = Depends(get_current_user)):
    return evaluate_playbook(attack_type, risk_score)

@app.post("/api/playbooks/execute/{incident_id}")
def execute_playbook_endpoint(incident_id: int, current_user: User = Depends(get_current_user)):
    ta = _tenant_args(current_user)
    incident, log_event = db.get_incident_details(incident_id, **ta)
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")

    event_dict = {
        "user": incident.user,
        "action": incident.action,
        "ip": log_event.ip if log_event else "unknown",
        "risk_score": incident.risk_score,
        "attack_type": incident.attack_type or "unknown",
    }
    result = execute_playbook(event_dict, incident_id)
    db.update_incident_response(incident_id,
                                json.dumps([a.get("action", "") for a in result.get("actions_taken", [])]),
                                tenant_id=current_user.id)
    return result


# ── OSINT Threat Feeds ──────────────────────────────────────────────────────

@app.get("/api/osint/feeds")
def get_osint_feeds(current_user: User = Depends(require_admin)):
    from src.osint_feeds import fetch_tor_exit_nodes, fetch_emerging_threats_ips, fetch_urlhaus_recent as fetch_urlhaus
    # Trigger fetches if cache is empty
    try:
        fetch_tor_exit_nodes()
        fetch_emerging_threats_ips()
        fetch_urlhaus()
    except Exception:
        pass
    return get_feed_summary()

@app.get("/api/osint/check/{ip}")
def check_ip_osint_endpoint(ip: str, current_user: User = Depends(get_current_user)):
    return check_ip_osint(ip)

@app.get("/api/osint/urlhaus")
def get_urlhaus(current_user: User = Depends(get_current_user)):
    return {"data": fetch_urlhaus_recent()}


# ─── Attack Surface Management (ASM) Schemas & Serializers ───────────────────

class AsmScanRequest(BaseModel):
    target_domain: str

class AsmScheduleRequest(BaseModel):
    target_domain: str
    frequency: str

def serialize_asm_scan(s) -> dict:
    if s is None:
        return None
    return {
        "id": s.id,
        "target_domain": s.target_domain,
        "status": s.status,
        "progress": s.progress,
        "score": s.score,
        "grade": s.grade,
        "findings_count": s.findings_count,
        "started_at": s.started_at.isoformat() if s.started_at else None,
        "completed_at": s.completed_at.isoformat() if s.completed_at else None,
        "created_at": s.created_at.isoformat() if s.created_at else None,
        "tenant_id": s.tenant_id
    }

def serialize_asm_asset(a) -> dict:
    if a is None:
        return None
    tech = []
    if a.technology:
        try:
            tech = json.loads(a.technology) if isinstance(a.technology, str) else (a.technology or [])
        except Exception:
            tech = []
    return {
        "id": a.id,
        "scan_id": a.scan_id,
        "domain": a.domain,
        "parent_domain": a.parent_domain,
        "ip": a.ip,
        "technology": tech,
        "provider": a.provider,
        "created_at": a.created_at.isoformat() if a.created_at else None,
        "first_seen": a.first_seen.isoformat() if a.first_seen else None,
        "last_seen": a.last_seen.isoformat() if a.last_seen else None,
        "tenant_id": a.tenant_id
    }

def serialize_asm_finding(f) -> dict:
    if f is None:
        return None
    return {
        "id": f.id,
        "scan_id": f.scan_id,
        "asset_id": f.asset_id,
        "title": f.title,
        "severity": f.severity,
        "impact": f.impact,
        "remediation": f.remediation,
        "cvss_score": f.cvss_score,
        "cve_id": f.cve_id,
        "cwe_id": f.cwe_id,
        "owasp_category": f.owasp_category,
        "tool_name": f.tool_name,
        "request_raw": f.request_raw,
        "response_raw": f.response_raw,
        "headers_raw": f.headers_raw,
        "tool_output": f.tool_output,
        "ai_explanation": f.ai_explanation,
        "created_at": f.created_at.isoformat() if f.created_at else None,
        "tenant_id": f.tenant_id
    }

def serialize_asm_schedule(s) -> dict:
    if s is None:
        return None
    return {
        "id": s.id,
        "target_domain": s.target_domain,
        "frequency": s.frequency,
        "active": s.active,
        "last_run": s.last_run.isoformat() if s.last_run else None,
        "created_at": s.created_at.isoformat() if s.created_at else None,
        "tenant_id": s.tenant_id
    }


# ─── Attack Surface Management (ASM) API Endpoints ────────────────────────────

@app.post("/api/attack-surface/scan")
@app.post("/api/v1/attack-surface/scan")
def trigger_asm_scan_endpoint(body: AsmScanRequest, current_user: User = Depends(get_current_user)):
    target_domain = body.target_domain.strip() if body.target_domain else ""
    if not target_domain:
        raise HTTPException(status_code=400, detail="Target domain must be a non-empty string")
    
    from src.attack_surface.orchestrator import trigger_scan
    try:
        scan_id = trigger_scan(target_domain, tenant_id=current_user.id)
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
        
    db.log_audit(
        current_user.email,
        "asm_trigger_scan",
        detail=f"Triggered ASM scan for domain: {target_domain}",
        tenant_id=current_user.id
    )
    return {"success": True, "scan_id": scan_id, "message": "Scan enqueued"}

@app.get("/api/attack-surface/scans")
@app.get("/api/v1/attack-surface/scans")
def get_asm_scans_endpoint(current_user: User = Depends(get_current_user)):
    ta = _tenant_args(current_user)
    scans = db.fetch_asm_scans(**ta)
    return {"data": [serialize_asm_scan(s) for s in scans]}

@app.get("/api/attack-surface/scans/{scan_id}")
@app.get("/api/v1/attack-surface/scans/{scan_id}")
def get_asm_scan_by_id_endpoint(scan_id: int, current_user: User = Depends(get_current_user)):
    ta = _tenant_args(current_user)
    scan = db.fetch_asm_scan_by_id(scan_id, **ta)
    if not scan:
        raise HTTPException(status_code=404, detail="ASM Scan not found")
        
    assets = db.fetch_asm_assets(**ta)
    findings = db.fetch_asm_findings(**ta)
    
    scan_assets = [a for a in assets if a.scan_id == scan_id]
    scan_findings = [f for f in findings if f.scan_id == scan_id]
    
    return {
        "data": serialize_asm_scan(scan),
        "assets": [serialize_asm_asset(a) for a in scan_assets],
        "findings": [serialize_asm_finding(f) for f in scan_findings]
    }

@app.get("/api/attack-surface/assets")
@app.get("/api/v1/attack-surface/assets")
def get_asm_assets_endpoint(current_user: User = Depends(get_current_user)):
    ta = _tenant_args(current_user)
    assets = db.fetch_asm_assets(**ta)
    return {"data": [serialize_asm_asset(a) for a in assets]}

@app.get("/api/attack-surface/findings")
@app.get("/api/v1/attack-surface/findings")
def get_asm_findings_endpoint(current_user: User = Depends(get_current_user)):
    ta = _tenant_args(current_user)
    findings = db.fetch_asm_findings(**ta)
    return {"data": [serialize_asm_finding(f) for f in findings]}

@app.post("/api/attack-surface/schedule")
@app.post("/api/v1/attack-surface/schedule")
def insert_asm_schedule_endpoint(body: AsmScheduleRequest, current_user: User = Depends(get_current_user)):
    target_domain = body.target_domain.strip() if body.target_domain else ""
    if not target_domain:
        raise HTTPException(status_code=400, detail="Target domain must be a non-empty string")
    
    frequency = body.frequency.strip().lower() if body.frequency else "weekly"
    if frequency not in ("daily", "weekly", "monthly"):
        raise HTTPException(status_code=400, detail="Frequency must be one of: daily, weekly, monthly")
        
    try:
        sched = db.insert_asm_schedule(target_domain, frequency, tenant_id=current_user.id)
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
        
    db.log_audit(
        current_user.email,
        "asm_insert_schedule",
        detail=f"Created ASM schedule for domain: {target_domain} (Frequency: {frequency})",
        tenant_id=current_user.id
    )
    return {"success": True, "data": serialize_asm_schedule(sched)}

@app.get("/api/attack-surface/schedules")
@app.get("/api/v1/attack-surface/schedules")
def get_asm_schedules_endpoint(current_user: User = Depends(get_current_user)):
    ta = _tenant_args(current_user)
    schedules = db.fetch_asm_schedules(**ta)
    return {"data": [serialize_asm_schedule(s) for s in schedules]}

@app.delete("/api/attack-surface/schedules/{schedule_id}")
@app.delete("/api/v1/attack-surface/schedules/{schedule_id}")
def delete_asm_schedule_endpoint(schedule_id: int, current_user: User = Depends(get_current_user)):
    deleted = db.delete_asm_schedule(schedule_id, tenant_id=current_user.id)
    if not deleted:
        raise HTTPException(status_code=404, detail="ASM Schedule not found or unauthorized")
        
    db.log_audit(
        current_user.email,
        "asm_delete_schedule",
        detail=f"Deleted ASM schedule ID: {schedule_id}",
        tenant_id=current_user.id
    )
    return {"success": True, "message": "Schedule deleted"}

@app.get("/api/attack-surface/scans/{scan_id}/report")
@app.get("/api/v1/attack-surface/scans/{scan_id}/report")
def get_asm_scan_report_endpoint(
    scan_id: int,
    format: str = Query("pdf"),
    current_user: User = Depends(get_current_user)
):
    format = format.lower().strip()
    if format not in ("pdf", "html", "json"):
        raise HTTPException(status_code=400, detail="Invalid format. Must be one of: pdf, html, json")
        
    ta = _tenant_args(current_user)
    scan = db.fetch_asm_scan_by_id(scan_id, **ta)
    if not scan:
        raise HTTPException(status_code=404, detail="ASM Scan not found")
        
    assets = db.fetch_asm_assets(**ta)
    findings = db.fetch_asm_findings(**ta)
    
    scan_assets = [a for a in assets if a.scan_id == scan_id]
    scan_findings = [f for f in findings if f.scan_id == scan_id]
    
    from src.attack_surface.report_engine import AsmReportEngine
    engine = AsmReportEngine(scan, scan_assets, scan_findings)
    
    if format == "pdf":
        try:
            content = engine.generate_pdf()
        except Exception as e:
            raise HTTPException(status_code=500, detail=f"Failed to generate PDF report: {e}")
        return Response(
            content=content,
            media_type="application/pdf",
            headers={"Content-Disposition": f"attachment; filename=asm_report_{scan_id}.pdf"}
        )
    elif format == "html":
        try:
            content = engine.generate_html()
        except Exception as e:
            raise HTTPException(status_code=500, detail=f"Failed to generate HTML report: {e}")
        return Response(
            content=content,
            media_type="text/html",
            headers={"Content-Disposition": f"attachment; filename=asm_report_{scan_id}.html"}
        )
    else:  # json
        try:
            content_dict = engine.generate_json()
            content = json.dumps(content_dict)
        except Exception as e:
            raise HTTPException(status_code=500, detail=f"Failed to generate JSON report: {e}")
        return Response(
            content=content,
            media_type="application/json",
            headers={"Content-Disposition": f"attachment; filename=asm_report_{scan_id}.json"}
        )


@app.get("/api/security-timeline")
@app.get("/api/v1/security-timeline")
def get_security_timeline_endpoint(current_user: User = Depends(get_current_user)):
    ta = _tenant_args(current_user)
    
    # 1. Retrieve ASM findings
    asm_findings = db.fetch_asm_findings(**ta)
    
    # 2. Retrieve Incidents
    incidents = db.fetch_incidents(**ta)
    
    # 3. Retrieve Audit Logs
    session = db.Session()
    try:
        query = session.query(AuditLog)
        if current_user.role != "admin":
            query = query.filter(AuditLog.tenant_id == current_user.id)
        audit_logs = query.order_by(AuditLog.timestamp.desc()).limit(100).all()
        for log in audit_logs:
            session.expunge(log)
    finally:
        session.close()

    unified_timeline = []

    # Map ASM Findings
    for finding in asm_findings:
        cvss = finding.cvss_score or 0.0
        unified_timeline.append({
            "timestamp": finding.created_at,
            "phase": "before",
            "title": f"Exposure Discovered: {finding.title}",
            "description": f"Vulnerability detected via {finding.tool_name} on asset with CVSS {cvss}.",
            "severity": finding.severity,
            "risk_score": int(cvss * 10),
            "meta": {
                "tool": finding.tool_name,
                "cve": finding.cve_id,
                "cvss": cvss
            }
        })

    # Map Incidents
    for incident in incidents:
        ts = getattr(incident, "created_at", None) or incident.timestamp
        title_val = getattr(incident, "title", None) or incident.attack_type or incident.action or "Incident"
        severity_val = getattr(incident, "severity", None)
        if severity_val is None:
            r_score = incident.risk_score or 0.0
            if r_score >= 85:
                severity_val = "Critical"
            elif r_score >= 61:
                severity_val = "High"
            elif r_score >= 30:
                severity_val = "Medium"
            else:
                severity_val = "Low"

        unified_timeline.append({
            "timestamp": ts,
            "phase": "during",
            "title": f"Threat Detected: {title_val}",
            "description": f"SIEM alert triggered for user {incident.user} ({incident.attack_type}). Status: {incident.status}.",
            "severity": severity_val,
            "risk_score": incident.risk_score,
            "meta": {
                "user": incident.user,
                "attack_type": incident.attack_type,
                "status": incident.status
            }
        })

    # Map Audit Logs
    for audit_log in audit_logs:
        action_val = audit_log.action or ""
        is_soar = "soar" in action_val.lower()
        unified_timeline.append({
            "timestamp": audit_log.timestamp,
            "phase": "after",
            "title": f"Action Logged: {audit_log.action}",
            "description": audit_log.detail or f"Administrative action by {audit_log.user} from IP {audit_log.ip_address}.",
            "severity": "Medium" if is_soar else "Info",
            "risk_score": 30 if is_soar else 10,
            "meta": {
                "user": audit_log.user,
                "action": audit_log.action,
                "ip": audit_log.ip_address
            }
        })

    # Filter out items that have no timestamp
    valid_events = [e for e in unified_timeline if e["timestamp"] is not None]
    
    # Sort descending by timestamp (newest first)
    valid_events.sort(key=lambda x: x["timestamp"], reverse=True)

    # Convert timestamps to string ISO-format for serialization
    for event in valid_events:
        if isinstance(event["timestamp"], datetime):
            event["timestamp"] = event["timestamp"].isoformat()

    return {"data": valid_events[:150]}


# ─── API v1 Route Aliases ─────────────────────────────────────────────────────
# The frontend client calls /api/v1/* for every endpoint.  The versioned routers
# (auth, incidents, assets, cases, playbooks, admin, health, etc.) are already
# mounted at /api/v1/ explicitly.  The many inline @app.get("/api/...")  handlers
# defined in this file are only at /api/.
#
# This block iterates over all registered routes after all handlers are defined
# and re-registers any /api/<x> route that is NOT already at /api/v1/<x>,
# making the entire API consistently available at both prefixes.

def _register_v1_aliases():
    """Register /api/v1/<x> aliases for all @app.get('/api/<x>') routes."""
    from fastapi.routing import APIRoute
    _API_PREFIX = "/api/"
    _V1_PREFIX = "/api/v1/"

    # Collect already-registered v1 paths to avoid duplicates
    existing_v1 = {
        r.path
        for r in app.routes
        if isinstance(r, APIRoute) and r.path.startswith(_V1_PREFIX)
    }

    # Also collect the /api/ routes that need v1 aliases
    to_alias = [
        r for r in list(app.routes)
        if isinstance(r, APIRoute)
        and r.path.startswith(_API_PREFIX)
        and not r.path.startswith(_V1_PREFIX)
    ]

    added = 0
    for route in to_alias:
        # Build the v1 version of the path: /api/foo → /api/v1/foo
        v1_path = _V1_PREFIX + route.path[len(_API_PREFIX):]
        if v1_path in existing_v1:
            continue  # Already registered — skip

        app.add_api_route(
            v1_path,
            route.endpoint,
            methods=route.methods,
            response_model=route.response_model,
            status_code=route.status_code,
            tags=route.tags or [],
            dependencies=route.dependencies,
            summary=(route.summary or "") + " (v1 alias)",
            include_in_schema=False,  # Hide aliases from OpenAPI docs
            response_class=route.response_class,
        )
        existing_v1.add(v1_path)
        added += 1

    import logging
    logging.getLogger(__name__).info(f"Registered {added} /api/v1/ route aliases.")

_register_v1_aliases()


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("api.main:app", host="0.0.0.0", port=8000, reload=True)
