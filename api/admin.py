"""
TrustFlow API — User Admin, API Keys, Applications & Notifications Router
"""
import secrets
from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, Query, Body

import src.database as _db_mod
from src.database import User
from src.auth import get_current_user, require_admin
from api.schemas import (
    CreateApiKeyRequest, CreateApplicationRequest, UpdateApplicationRequest,
    NotificationPrefsRequest, NotificationTestRequest
)
from api.helpers import (
    serialize_user, serialize_application, serialize_notification_prefs,
    serialize_api_key, _slugify, _tenant_args
)

router = APIRouter(tags=["Admin & Settings"])


def _get_db():
    import api.main as _main_mod
    return getattr(_main_mod, "db", _db_mod.db)


# ─── User Management ──────────────────────────────────────────────────────────

@router.get("/admin/users")
@router.get("/v1/admin/users")
def list_users(current_user: User = Depends(require_admin)):
    db = _get_db()
    users = db.list_users()
    return {"users": [serialize_user(u) for u in users]}



@router.patch("/admin/users/{user_id}/role")
@router.post("/admin/users/{user_id}/role")
@router.patch("/v1/admin/users/{user_id}/role")
@router.post("/v1/admin/users/{user_id}/role")
def set_user_role(
    user_id: int,
    role: str = Body(..., embed=True),
    current_user: User = Depends(require_admin)
):
    db = _get_db()

    if role not in ("admin", "analyst", "user"):
        raise HTTPException(status_code=400, detail="Invalid role")
    updated = db.update_user_role(user_id, role)
    if not updated:
        raise HTTPException(status_code=404, detail="User not found")
    db.log_audit(current_user.email, "role_change", detail=f"Set user {updated.email} role to {role}", tenant_id=current_user.id)
    return {"user": serialize_user(updated)}


@router.get("/audit-logs")
@router.get("/v1/audit-logs")
def get_audit_logs(
    limit: int = Query(200, ge=1, le=500),
    current_user: User = Depends(get_current_user),
):
    db = _get_db()
    from api.helpers import serialize_audit_log
    tenant_id = None if current_user.role == "admin" else current_user.id
    logs = db.fetch_audit_logs(tenant_id=tenant_id, limit=limit)
    return {"data": [serialize_audit_log(l) for l in logs]}


@router.delete("/admin/users/{user_id}")
@router.delete("/v1/admin/users/{user_id}")
def delete_user(user_id: int, current_user: User = Depends(require_admin)):
    db = _get_db()

    if user_id == current_user.id:
        raise HTTPException(status_code=400, detail="Cannot delete your own account")
    user = db.get_user_by_id(user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    db.delete_user(user_id)
    db.log_audit(current_user.email, "user_delete", detail=f"Deleted user {user.email}", tenant_id=current_user.id)
    return {"success": True, "message": "User deleted"}



# ─── API Keys ─────────────────────────────────────────────────────────────────

@router.get("/keys")
@router.get("/v1/keys")
def list_api_keys(current_user: User = Depends(get_current_user)):
    db = _get_db()

    keys = db.list_api_keys(tenant_id=current_user.id)
    serialized = [serialize_api_key(k) for k in keys]
    return {"data": serialized, "keys": serialized}



@router.post("/keys")
@router.post("/v1/keys")
def create_api_key_endpoint(
    body: Optional[CreateApiKeyRequest] = Body(default=None),
    current_user: User = Depends(get_current_user)
):
    if body is None:
        body = CreateApiKeyRequest()
    db = _get_db()

    try:
        key_val, raw_key = db.create_api_key(
            tenant_id=current_user.id,
            name=body.name or "Default Key",
            application_id=body.application_id
        )
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    return {
        "id": key_val.id,
        "key": raw_key,
        "prefix": key_val.prefix,
        "name": key_val.name,
        "created_at": key_val.created_at.isoformat() if key_val.created_at else None,
        "application_id": key_val.application_id,
    }




@router.delete("/keys/{key_id}")
@router.delete("/v1/keys/{key_id}")
def revoke_api_key(key_id: int, current_user: User = Depends(get_current_user)):
    db = _get_db()
    success = db.revoke_api_key(key_id, tenant_id=current_user.id)
    if not success:
        raise HTTPException(status_code=404, detail="API key not found")
    return {"success": True, "message": "API key revoked"}


# ─── Applications (Monitored Systems) ────────────────────────────────────────

@router.get("/applications")
@router.get("/v1/applications")
def list_applications(current_user: User = Depends(get_current_user)):
    db = _get_db()

    apps = db.list_applications(tenant_id=current_user.id)
    out = []
    for a in apps:
        stats = db.get_application_stats(a.id, tenant_id=current_user.id)
        out.append(serialize_application(a, stats))
    return {"data": out}


@router.get("/applications/{app_id}")
@router.get("/v1/applications/{app_id}")
def get_application(app_id: int, current_user: User = Depends(get_current_user)):
    db = _get_db()

    app_obj = db.get_application(app_id, tenant_id=current_user.id)
    if not app_obj:
        raise HTTPException(status_code=404, detail="Application not found")
    stats = db.get_application_stats(app_obj.id, tenant_id=current_user.id)
    return serialize_application(app_obj, stats)


@router.post("/applications")
@router.post("/v1/applications")
def create_application(body: CreateApplicationRequest, current_user: User = Depends(get_current_user)):
    db = _get_db()

    if not body.name.strip():
        raise HTTPException(status_code=400, detail="name required")

    base_slug = _slugify(body.name)
    slug = base_slug
    suffix = 1
    while db.get_application_by_slug(slug, tenant_id=current_user.id):
        slug = _slugify(body.name, suffix)
        suffix += 1

    app_obj = db.create_application(
        tenant_id=current_user.id,
        name=body.name.strip(),
        slug=slug,
        description=body.description or "",
        environment=body.environment or "production",
    )
    key_obj, raw_key = db.create_api_key(
        tenant_id=current_user.id,
        name=f"Ingest key for {app_obj.name}",
        application_id=app_obj.id,
    )
    res = serialize_application(app_obj)
    res["api_key"] = raw_key
    return res




@router.patch("/applications/{app_id}")
@router.patch("/v1/applications/{app_id}")
def update_application(app_id: int, body: UpdateApplicationRequest, current_user: User = Depends(get_current_user)):
    db = _get_db()

    fields = body.model_dump(exclude_unset=True)
    app_obj = db.update_application(app_id, tenant_id=current_user.id, user_role=current_user.role, **fields)
    if not app_obj:
        raise HTTPException(status_code=404, detail="Application not found")
    stats = db.get_application_stats(app_obj.id, tenant_id=current_user.id, user_role=current_user.role)
    return serialize_application(app_obj, stats)


@router.delete("/applications/{app_id}")
@router.delete("/v1/applications/{app_id}")
def delete_application(app_id: int, current_user: User = Depends(get_current_user)):
    db = _get_db()

    ok = db.delete_application(app_id, tenant_id=current_user.id, user_role=current_user.role)
    if not ok:
        raise HTTPException(status_code=404, detail="Application not found")
    return {"success": True, "id": app_id}


@router.get("/applications/{app_id}/keys")
@router.get("/v1/applications/{app_id}/keys")
def list_application_keys(app_id: int, current_user: User = Depends(get_current_user)):
    db = _get_db()

    app_obj = db.get_application(app_id, tenant_id=current_user.id)
    if not app_obj:
        raise HTTPException(status_code=404, detail="Application not found")
    keys = db.list_api_keys(tenant_id=current_user.id, application_id=app_id)
    return {"keys": [serialize_api_key(k) for k in keys]}



@router.get("/applications/{app_id}/stats")
@router.get("/v1/applications/{app_id}/stats")
def get_application_stats(app_id: int, current_user: User = Depends(get_current_user)):
    db = _get_db()

    app_obj = db.get_application(app_id, tenant_id=current_user.id)
    if not app_obj:
        raise HTTPException(status_code=404, detail="Application not found")
    return db.get_application_stats(app_id, tenant_id=current_user.id)


# ─── Notifications & SIEM Integrations ────────────────────────────────────────

@router.get("/notifications/preferences")
@router.get("/v1/notifications/preferences")
def get_notification_prefs(current_user: User = Depends(get_current_user)):
    db = _get_db()

    pref = db.get_notification_preference(current_user.id)
    return serialize_notification_prefs(pref)


@router.post("/notifications/preferences")
@router.post("/v1/notifications/preferences")
@router.put("/notifications/preferences")
@router.put("/v1/notifications/preferences")
@router.patch("/notifications/preferences")
@router.patch("/v1/notifications/preferences")
def update_notification_prefs(body: NotificationPrefsRequest, current_user: User = Depends(get_current_user)):
    db = _get_db()

    fields = body.model_dump(exclude_unset=True)
    if "siem_provider" in fields and "siem_type" not in fields:
        fields["siem_type"] = fields.pop("siem_provider")
    else:
        fields.pop("siem_provider", None)
    if "siem_endpoint" in fields and "siem_url" not in fields:
        fields["siem_url"] = fields.pop("siem_endpoint")
    else:
        fields.pop("siem_endpoint", None)
    if "siem_token" in fields and fields["siem_token"] and fields["siem_token"].startswith("*****"):
        del fields["siem_token"]
    pref = db.save_notification_preference(current_user.id, **fields)
    db.log_audit(current_user.email, "notification_prefs_update", detail="Updated alert notification channels", tenant_id=current_user.id)
    return serialize_notification_prefs(pref)


@router.post("/notifications/siem/test")
@router.post("/siem/test")
@router.post("/v1/notifications/siem/test")
@router.post("/v1/siem/test")
def siem_test_connection(current_user: User = Depends(get_current_user)):
    db = _get_db()

    pref = db.get_notification_preference(current_user.id)
    if not pref or not pref.enable_siem or not pref.siem_url:
        raise HTTPException(status_code=400, detail="SIEM export is not enabled or URL is missing.")
    from src.siem_export import test_connection
    result = test_connection(pref)
    if result.get("ok"):
        return {"success": True, "message": f"Test payload delivered to {pref.siem_type or 'SIEM'}."}
    raise HTTPException(status_code=502, detail=f"Failed to deliver payload to SIEM: {result.get('error', 'unknown error')}")


@router.post("/notifications/test")
@router.post("/v1/notifications/test")
def send_test_notification(body: NotificationTestRequest, current_user: User = Depends(get_current_user)):
    db = _get_db()
    channel = body.channel.lower().strip()
    if channel not in ("telegram", "whatsapp", "email", "siem"):
        raise HTTPException(status_code=400, detail="Channel must be one of: telegram, whatsapp, email, siem")

    pref = db.get_notification_preference(current_user.id)
    test_event = {
        "user": current_user.email,
        "action": "test_notification",
        "ip": "0.0.0.0",
        "risk_score": 95.0,
        "attack_type": "test_alert",
        "explanation": "TrustFlow test alert — your notification channel is connected.",
        "resource": "/test",
        "country": "LOCAL",
    }

    if channel in ("telegram", "whatsapp", "email"):
        from utils.alert_dispatcher import dispatch_alert_for_user
        dest_map = {
            "telegram": ("telegram_chat_id", "Telegram chat ID"),
            "whatsapp": ("whatsapp_number", "WhatsApp number"),
            "email": ("email_address", "Email address"),
        }
        attr, label = dest_map[channel]
        if not pref or not getattr(pref, attr, None):
            raise HTTPException(status_code=400, detail=f"{label} not configured")
        results = dispatch_alert_for_user(test_event, 0, user=current_user, prefs=pref, only_channel=channel)
        if not results.get(channel):
            raise HTTPException(status_code=502, detail=f"{channel.title()} dispatch failed. Check provider credentials.")
        return {"success": True, "channel": channel, "message": f"Test alert sent via {channel}."}

    if not pref or not pref.siem_url:
        raise HTTPException(status_code=400, detail="SIEM URL not configured")
    from src.siem_export import test_connection
    result = test_connection(pref)
    if not result.get("ok"):
        raise HTTPException(status_code=502, detail=f"SIEM export failed: {result.get('error', 'unknown error')}")
    return {"success": True, "channel": "siem", "message": "Test event exported to SIEM."}


@router.get("/telegram/status")
@router.get("/v1/telegram/status")
def telegram_status(current_user: User = Depends(get_current_user)):
    from utils.telegram_alerter import get_bot_info
    info = get_bot_info()
    return {"configured": bool(info), "bot": info}


@router.post("/telegram/test")
@router.post("/v1/telegram/test")
def telegram_test(current_user: User = Depends(get_current_user)):
    return send_test_notification(NotificationTestRequest(channel="telegram"), current_user=current_user)

