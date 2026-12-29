"""
TrustFlow API — SDK Log Ingestion, EDR & Log File Upload Router
"""
import csv
import io
import json
import os
import tempfile
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Header, Request, UploadFile, File, Response

import src.database as _db_mod
from src.database import User
from api.schemas import IngestBatch, EdrBatch
from api.helpers import serialize_event, _tenant_args
from src.auth import get_current_user
from src.api_keys import hash_api_key, _enforce_rate_limit
from src.event_pipeline import process_sdk_batch

router = APIRouter(tags=["Log & Telemetry Ingestion"])

MAX_LOG_UPLOAD_BYTES = 10 * 1024 * 1024  # 10 MB


def _get_db():
    import api.main as _main_mod
    return getattr(_main_mod, "db", _db_mod.db)


def _validate_api_key_and_limit(x_api_key: Optional[str], db):
    """Validate API key, verify owning user is active, and enforce rate limit."""
    if not x_api_key:
        raise HTTPException(status_code=401, detail="X-API-Key header missing")

    key_hash = hash_api_key(x_api_key)
    _enforce_rate_limit(key_hash)

    key_obj = db.get_api_key(x_api_key)
    if not key_obj or not getattr(key_obj, "is_active", True):
        raise HTTPException(status_code=401, detail="Invalid API key")

    owner = db.get_user_by_id(key_obj.user_id)
    if not owner or not owner.is_active:
        raise HTTPException(status_code=403, detail="API key owner account is inactive")

    return key_obj


@router.post("/ingest")
@router.post("/ingest/json")
@router.post("/v1/ingest")
@router.post("/v1/ingest/json")
async def sdk_ingest(
    batch: IngestBatch,
    x_api_key: Optional[str] = Header(None, alias="X-API-Key")
):
    db = _get_db()
    key_obj = _validate_api_key_and_limit(x_api_key, db)

    if len(batch.events) == 0:
        raise HTTPException(status_code=400, detail="Event batch cannot be empty")
    if len(batch.events) > 1000:
        raise HTTPException(status_code=400, detail="Batch limit exceeded (max 1000 events)")

    db.touch_api_key(key_obj.id)
    raw_events = [e.model_dump() for e in batch.events]
    tenant_id = key_obj.user_id

    from src.ingest_queue import try_enqueue_sdk_batch
    accepted_async = try_enqueue_sdk_batch(
        events=raw_events,
        tenant_id=tenant_id,
        application_id=key_obj.application_id,
    )

    if accepted_async:
        return Response(
            content=json.dumps({
                "status": "accepted",
                "mode": "async",
                "accepted": len(raw_events),
                "stored": False,
                "queued": True,
                "received": len(raw_events),
            }),
            status_code=202,
            media_type="application/json",
        )

    result = process_sdk_batch(
        raw_events,
        tenant_id=tenant_id,
        application_id=key_obj.application_id,
        db=db,
    )

    try:
        from api.main import manager
        for lp in result.get("live_payloads", []):
            await manager.broadcast_to_tenant(lp, tenant_id)
    except Exception:
        pass

    return {
        "status": "success",
        "accepted": result.get("ingested_count", len(raw_events)),
        "stored": True,
        "queued": False,
        "ingested_count": result.get("ingested_count", len(raw_events)),
        "incidents_created_count": result.get("incidents_created_count", 0),
        "processed_events": len(raw_events),
    }


@router.get("/ingest/queue-status")
@router.get("/ingest/status")
@router.get("/v1/ingest/queue-status")
@router.get("/v1/ingest/status")
def sdk_ingest_queue_status(current_user: User = Depends(get_current_user)):
    from src.ingest_queue import queue_depth, get_client
    c = get_client()
    if c is None:
        return {
            "mode": "sync-fallback",
            "available": False,
            "queued": 0,
            "pending": 0
        }
    depth = queue_depth()
    return {
        "mode": "async" if depth.get("available") else "sync-fallback",
        "available": depth.get("available", True),
        "queued": depth.get("queued", 0),
        "pending": depth.get("pending", 0)
    }


@router.post("/ingest/edr")
@router.post("/edr/telemetry")
@router.post("/v1/ingest/edr")
@router.post("/v1/edr/telemetry")
async def edr_telemetry_ingest(
    batch: EdrBatch,
    x_api_key: Optional[str] = Header(None, alias="X-API-Key")
):
    db = _get_db()
    key_obj = _validate_api_key_and_limit(x_api_key, db)

    if len(batch.events) == 0:
        raise HTTPException(status_code=400, detail="Event batch cannot be empty")
    if len(batch.events) > 500:
        raise HTTPException(status_code=400, detail="EDR batch limit exceeded (max 500 events)")

    db.touch_api_key(key_obj.id)
    tenant_id = key_obj.user_id

    # Normalize EDR telemetry into unified ingestion schema preserving process lineage
    normalized = []
    for e in batch.events:
        normalized.append({
            "timestamp": e.timestamp,
            "user": e.username,
            "ip": "127.0.0.1",
            "action": e.event_type or e.process_name,
            "status": "success",
            "resource": e.command_line or e.process_name,
            "hostname": e.hostname,
            "process_name": e.process_name,
            "parent_process": e.parent_process,
            "command_line": e.command_line,
            "pid": e.pid,
            "sha256": e.sha256,
            "event_type": e.event_type,
        })

    result = process_sdk_batch(
        normalized,
        tenant_id=tenant_id,
        application_id=key_obj.application_id,
        db=db,
    )
    return {
        "status": "success",
        "ingested_count": result.get("ingested_count", 0),
        "incidents_created_count": result.get("incidents_created_count", 0),
    }


def _parse_uploaded_logs(content_str: str, filename: str) -> list:
    """Parse CSV, JSON lines, auth.log, or nginx/apache access log via utils.log_parsers."""
    from utils.log_parsers import parse_auth_log, parse_nginx_access_log, parse_windows_csv

    lower = (filename or "").lower()
    if lower.endswith(".json") or lower.endswith(".jsonl"):
        events = []
        stripped = content_str.strip()
        if stripped.startswith("["):
            items = json.loads(stripped)
            for obj in items:
                if isinstance(obj, dict):
                    events.append(obj)
        else:
            for line in stripped.splitlines():
                line = line.strip()
                if not line:
                    continue
                obj = json.loads(line)
                if isinstance(obj, dict):
                    events.append(obj)
        return events

    if lower.endswith(".csv"):
        reader = csv.DictReader(io.StringIO(content_str))
        events = []
        for row in reader:
            events.append({
                "timestamp": row.get("timestamp") or row.get("time") or "",
                "user": row.get("user") or row.get("username") or "unknown",
                "ip": row.get("ip") or row.get("source_ip") or "unknown",
                "action": row.get("action") or row.get("method") or "log",
                "status": row.get("status") or "success",
                "resource": row.get("resource") or row.get("path") or "/",
            })
        if events:
            return events

    # Write to temp file for file-based parsers
    suffix = ".log"
    with tempfile.NamedTemporaryFile("w", suffix=suffix, delete=False, encoding="utf-8") as tmp:
        tmp.write(content_str)
        tmp_path = tmp.name
    try:
        if lower.endswith(".csv"):
            return parse_windows_csv(tmp_path)
        parsed = parse_auth_log(tmp_path)
        if parsed:
            return parsed
        return parse_nginx_access_log(tmp_path)
    finally:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass


@router.post("/upload-logs")
@router.post("/upload/log-file")
@router.post("/ingest/csv")
@router.post("/v1/upload-logs")
@router.post("/v1/upload/log-file")
@router.post("/v1/ingest/csv")
def upload_real_log_file(file: UploadFile = File(...), current_user: User = Depends(get_current_user)):
    db = _get_db()
    filename = file.filename or "upload.log"
    content = file.file.read(MAX_LOG_UPLOAD_BYTES + 1)
    if len(content) > MAX_LOG_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="Upload too large (max 10 MB)")
    content_str = content.decode("utf-8", errors="ignore")

    try:
        parsed_events = _parse_uploaded_logs(content_str, filename)
    except Exception:
        parsed_events = []

    if not parsed_events:
        raise HTTPException(
            status_code=400,
            detail="Could not parse log format. Supported: CSV, JSON/JSONL, Linux auth.log, Apache/Nginx access logs."
        )

    if len(parsed_events) > 2000:
        parsed_events = parsed_events[:2000]

    ta = _tenant_args(current_user)
    result = process_sdk_batch(
        parsed_events,
        tenant_id=ta["tenant_id"],
        application_id=None,
        db=db,
    )

    db.log_audit(
        current_user.email, "log_upload",
        detail=f"Uploaded and parsed {result.get('ingested_count', 0)} events from {filename}",
        tenant_id=current_user.id,
    )

    return {
        "filename": filename,
        "parsed_count": result.get("ingested_count", 0),
        "high_risk_incidents": result.get("incidents_created_count", 0),
        "sample_events": result.get("live_payloads", [])[:10],
    }
