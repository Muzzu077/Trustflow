"""
TrustFlow API — Incident Response Cases & Analyst Comments Router
"""
from fastapi import APIRouter, Depends, HTTPException, Query

import src.database as _db_mod
from src.database import User
from src.auth import get_current_user
from api.schemas import CaseCreateRequest, CaseUpdateRequest, CommentCreateRequest
from api.helpers import serialize_case, serialize_case_comment, _tenant_args

router = APIRouter(tags=["Incident Response Cases"])


def _get_db():
    import api.main as _main_mod
    return getattr(_main_mod, "db", _db_mod.db)


@router.get("/cases")
@router.get("/v1/cases")
def get_cases(
    status: str = Query("all"),
    severity: str = Query("all"),
    page: int = Query(1, ge=1),
    limit: int = Query(50, ge=1, le=200),
    current_user: User = Depends(get_current_user)
):
    db = _get_db()
    ta = _tenant_args(current_user)
    cases, total = db.fetch_cases_paginated(status=status, severity=severity, page=page, limit=limit, **ta)
    return {
        "data": [serialize_case(c) for c in cases],
        "total": total,
        "page": page,
        "limit": limit
    }


@router.get("/cases/{case_id}")
@router.get("/v1/cases/{case_id}")
def get_case(case_id: int, current_user: User = Depends(get_current_user)):
    db = _get_db()
    ta = _tenant_args(current_user)
    c = db.get_case_by_id(case_id, **ta)
    if not c:
        raise HTTPException(status_code=404, detail="Case not found")
    comments = db.fetch_case_comments(case_id, **ta)
    return {
        "case": serialize_case(c),
        "comments": [serialize_case_comment(cm) for cm in comments]
    }


@router.post("/cases")
@router.post("/v1/cases")
def create_case_route(body: CaseCreateRequest, current_user: User = Depends(get_current_user)):
    db = _get_db()
    ta = _tenant_args(current_user)
    c = db.create_case(
        title=body.title,
        description=body.description or "",
        severity=body.severity or "Medium",
        assigned_to=body.assigned_to or current_user.display_name or current_user.email,
        tenant_id=ta["tenant_id"]
    )
    db.log_audit(current_user.email, "case_create", detail=f"Created Case #{c.id}: {c.title}", tenant_id=current_user.id)
    return serialize_case(c)


@router.patch("/cases/{case_id}")
@router.put("/cases/{case_id}")
@router.patch("/v1/cases/{case_id}")
@router.put("/v1/cases/{case_id}")
def update_case_route(case_id: int, body: CaseUpdateRequest, current_user: User = Depends(get_current_user)):
    db = _get_db()
    ta = _tenant_args(current_user)
    ok = db.update_case(
        case_id,
        status=body.status,
        assigned_to=body.assigned_to,
        resolution_notes=body.resolution_notes,
        attachments=body.attachments,
        **ta
    )
    if not ok:
        raise HTTPException(status_code=404, detail="Case not found")
    updated = db.get_case_by_id(case_id, **ta)
    db.log_audit(current_user.email, "case_update", detail=f"Updated Case #{case_id}", tenant_id=current_user.id)
    return serialize_case(updated)


@router.post("/cases/{case_id}/comments")
@router.post("/v1/cases/{case_id}/comments")
def add_comment_route(case_id: int, body: CommentCreateRequest, current_user: User = Depends(get_current_user)):
    db = _get_db()
    ta = _tenant_args(current_user)
    author = current_user.display_name or current_user.email
    try:
        comment = db.add_case_comment(case_id, author, body.comment, **ta)
    except ValueError:
        raise HTTPException(status_code=404, detail="Case not found")
    return serialize_case_comment(comment)
