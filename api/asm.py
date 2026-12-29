"""
TrustFlow API — Attack Surface Management (ASM) Router
"""
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query, Response

import src.database as _db_mod
from src.database import User
from src.auth import get_current_user
from api.schemas import AsmScanRequest, AsmScheduleRequest
from api.helpers import (
    serialize_asm_scan, serialize_asm_asset, serialize_asm_finding,
    serialize_asm_schedule, _tenant_args
)

router = APIRouter(tags=["Attack Surface Management"])


def _get_db():
    import api.main as _main_mod
    return getattr(_main_mod, "db", _db_mod.db)


@router.post("/asm/scans")
@router.post("/attack-surface/scan")
@router.post("/v1/asm/scans")
@router.post("/v1/attack-surface/scan")
def trigger_asm_scan_endpoint(
    body: AsmScanRequest,
    current_user: User = Depends(get_current_user)
):
    db = _get_db()

    target_domain = (body.target_domain or "").strip().lower().rstrip(".")
    if not target_domain:
        raise HTTPException(status_code=400, detail="target_domain must be a non-empty string")
    from src.net_safety import is_valid_domain, resolve_public_ips
    if not is_valid_domain(target_domain):
        raise HTTPException(status_code=400, detail="Invalid public domain name")
    ok, _, reason = resolve_public_ips(target_domain)
    if not ok:
        raise HTTPException(status_code=400, detail=f"Target domain blocked: {reason}")


    from src.attack_surface.orchestrator import run_asm_scan_async

    scan_id = run_asm_scan_async(target_domain, tenant_id=current_user.id)
    scan = db.get_asm_scan(scan_id, tenant_id=current_user.id)
    s_data = serialize_asm_scan(scan)
    return {
        "success": True,
        "message": "Scan enqueued",
        "scan_id": scan_id,
        "data": s_data,
        **s_data
    }


@router.get("/asm/scans")
@router.get("/attack-surface/scans")
@router.get("/v1/asm/scans")
@router.get("/v1/attack-surface/scans")
def get_asm_scans_endpoint(current_user: User = Depends(get_current_user)):
    db = _get_db()

    scans = db.list_asm_scans(tenant_id=current_user.id)
    return {"data": [serialize_asm_scan(s) for s in scans]}


@router.get("/asm/scans/{scan_id}")
@router.get("/attack-surface/scans/{scan_id}")
@router.get("/v1/asm/scans/{scan_id}")
@router.get("/v1/attack-surface/scans/{scan_id}")
def get_asm_scan_by_id_endpoint(
    scan_id: int,
    current_user: User = Depends(get_current_user)
):
    db = _get_db()

    scan = db.get_asm_scan(scan_id, tenant_id=current_user.id)
    if not scan:
        raise HTTPException(status_code=404, detail="ASM Scan not found")
    assets = db.get_asm_assets(scan_id=scan_id, tenant_id=current_user.id)
    findings = db.get_asm_findings(scan_id=scan_id, tenant_id=current_user.id)
    s_data = serialize_asm_scan(scan)
    return {
        "data": s_data,
        "scan": s_data,
        "assets": [serialize_asm_asset(a) for a in assets],
        "findings": [serialize_asm_finding(f) for f in findings],
        **s_data
    }


@router.get("/asm/assets")
@router.get("/attack-surface/assets")
@router.get("/v1/asm/assets")
@router.get("/v1/attack-surface/assets")
def get_asm_assets_endpoint(
    scan_id: Optional[int] = Query(None),
    current_user: User = Depends(get_current_user)
):
    db = _get_db()

    assets = db.get_asm_assets(scan_id=scan_id, tenant_id=current_user.id)
    return {"data": [serialize_asm_asset(a) for a in assets]}


@router.get("/asm/findings")
@router.get("/attack-surface/findings")
@router.get("/v1/asm/findings")
@router.get("/v1/attack-surface/findings")
def get_asm_findings_endpoint(
    scan_id: Optional[int] = Query(None),
    severity: Optional[str] = Query(None),
    current_user: User = Depends(get_current_user)
):
    db = _get_db()

    findings = db.get_asm_findings(scan_id=scan_id, severity=severity, tenant_id=current_user.id)
    return {"data": [serialize_asm_finding(f) for f in findings]}


@router.post("/asm/schedules")
@router.post("/attack-surface/schedules")
@router.post("/attack-surface/schedule")
@router.post("/v1/asm/schedules")
@router.post("/v1/attack-surface/schedules")
@router.post("/v1/attack-surface/schedule")
def create_asm_schedule_endpoint(
    body: AsmScheduleRequest,
    current_user: User = Depends(get_current_user)
):
    db = _get_db()

    target_domain = body.target_domain.strip().lower().rstrip(".")
    from src.net_safety import is_valid_domain
    if not is_valid_domain(target_domain):
        raise HTTPException(status_code=400, detail="Invalid public domain name")

    freq = (body.frequency or "weekly").lower()
    if freq not in ("daily", "weekly", "monthly"):
        raise HTTPException(status_code=400, detail="Invalid frequency. Must be daily, weekly, or monthly")

    sched = db.create_asm_schedule(
        tenant_id=current_user.id,
        target_domain=target_domain,
        frequency=freq
    )
    s_data = serialize_asm_schedule(sched)
    return {"data": s_data, **s_data}



@router.get("/asm/schedules")
@router.get("/attack-surface/schedules")
@router.get("/v1/asm/schedules")
@router.get("/v1/attack-surface/schedules")
def get_asm_schedules_endpoint(current_user: User = Depends(get_current_user)):
    db = _get_db()

    scheds = db.list_asm_schedules(tenant_id=current_user.id)
    serialized = [serialize_asm_schedule(s) for s in scheds]
    return {"data": serialized, "schedules": serialized}


@router.delete("/asm/schedules/{schedule_id}")
@router.delete("/attack-surface/schedules/{schedule_id}")
@router.delete("/v1/asm/schedules/{schedule_id}")
@router.delete("/v1/attack-surface/schedules/{schedule_id}")
def delete_asm_schedule_endpoint(
    schedule_id: int,
    current_user: User = Depends(get_current_user)
):
    db = _get_db()

    success = db.delete_asm_schedule(schedule_id, tenant_id=current_user.id)
    if not success:
        raise HTTPException(status_code=404, detail="ASM Schedule not found")
    return {"success": True, "message": "Schedule deleted"}



@router.get("/asm/scans/{scan_id}/report")
@router.get("/attack-surface/scans/{scan_id}/report")
@router.get("/v1/asm/scans/{scan_id}/report")
@router.get("/v1/attack-surface/scans/{scan_id}/report")
def get_asm_scan_report_endpoint(
    scan_id: int,
    format: str = Query("json"),
    current_user: User = Depends(get_current_user)
):
    if format.lower() not in ("json", "pdf", "html"):
        raise HTTPException(status_code=400, detail="Invalid report format")
    db = _get_db()


    scan = db.get_asm_scan(scan_id, tenant_id=current_user.id)
    if not scan:
        raise HTTPException(status_code=404, detail="ASM Scan not found")

    from src.report_engine import generate_scan_report
    report_data, content_type, filename = generate_scan_report(
        scan_id=scan_id,
        tenant_id=current_user.id,
        format_type=format
    )

    return Response(
        content=report_data,
        media_type=content_type,
        headers={"Content-Disposition": f"attachment; filename={filename}"}
    )

