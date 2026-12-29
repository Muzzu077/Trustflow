"""
TrustFlow API — Shared Helper Utilities & Serializers
"""
import os
import json
import logging
from datetime import datetime
from typing import Optional, List, Dict, Any
from fastapi import HTTPException, Request

import src.database as _db_mod
from src.database import User, Application, Playbook, NotificationPreference
from src.auth import AuthenticationError

_TRUSTED_PROXY_IPS = {
    x.strip() for x in os.getenv("TRUSTED_PROXY_IPS", "127.0.0.1,::1").split(",") if x.strip()
}

def _get_db():
    import api.main as _main_mod
    return getattr(_main_mod, "db", _db_mod.db)


def _tenant_args(user: User) -> dict:
    """Return tenant_id and user_role kwargs for DB queries."""
    if user is None:
        raise AuthenticationError("Authentication required")
    return {"tenant_id": user.id, "user_role": user.role}


def _get_client_ip(request: Request) -> str:
    """Extract client IP, trusting forwarding headers only from trusted proxies."""
    direct_host = request.client.host if request.client else ""
    trust_proxy = (
        os.getenv("TRUST_PROXY_HEADERS", "false").lower() in ("1", "true", "yes")
        or direct_host in _TRUSTED_PROXY_IPS
    )
    if trust_proxy:
        forwarded = request.headers.get("X-Forwarded-For", "")
        if forwarded:
            return forwarded.split(",")[0].strip()
        real_ip = request.headers.get("X-Real-IP", "")
        if real_ip:
            return real_ip.strip()
    return direct_host or "unknown"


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
    """Record a TrustFlow platform auth event as a LogEvent without stalling asyncio."""
    import asyncio
    from src.event_pipeline import _analyze_sdk_event, _ip_to_country, process_sdk_event
    from src.ueba import analyze_event_ueba

    def _do_log():
        db = _get_db()
        ts = datetime.utcnow()
        status_norm = "failure" if status == "failure" else "success"
        analysis = _analyze_sdk_event(action, status_norm, resource, ip)
        country = _ip_to_country(ip)
        risk = analysis["risk_score"]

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
            "timestamp": ts.isoformat(),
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
        }
        res = process_sdk_event(event_dict, tenant_id=tenant_id, application_id=None, db=db)

        db.log_audit(
            email or "system", action,
            ip_address=ip,
            detail=detail or f"{action} {status_norm} for {email} from {ip}",
            tenant_id=tenant_id
        )
        return res

    await asyncio.to_thread(_do_log)


def _slugify(name: str, suffix: int = 0) -> str:
    import re as _re_local
    s = _re_local.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-") or "app"
    return f"{s}-{suffix}" if suffix else s


def _validate_password(password: str) -> None:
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
    "forgot":   (int(os.getenv("AUTH_RATE_LIMIT_FORGOT", "5")), 900),
    "reset":    (int(os.getenv("AUTH_RATE_LIMIT_RESET",  "10")), 900),
    "mfa":      (int(os.getenv("AUTH_RATE_LIMIT_MFA", "8")), 300),
}


def _enforce_auth_rate_limit(ip: str, route: str) -> None:
    from src import redis_cache
    limit, window = _AUTH_RATE_LIMITS[route]
    count = redis_cache.incr_with_window(f"trustflow:rl:auth:{route}:{ip}", window)
    if count > limit:
        raise HTTPException(
            status_code=429,
            detail="Too many attempts. Please try again later.",
            headers={"Retry-After": str(window)},
        )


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
        "mfa_enabled": bool(getattr(user, "mfa_enabled", False)),
        "created_at": user.created_at.isoformat() if user.created_at else None,
    }


def serialize_api_key(k) -> dict:
    if k is None:
        return None
    prefix = getattr(k, "prefix", None) or getattr(k, "key_prefix", None) or ""
    return {
        "id": k.id,
        "name": k.name,
        "prefix": prefix,
        "key_prefix": prefix,
        "created_at": k.created_at.isoformat() if k.created_at else None,
        "last_used_at": k.last_used_at.isoformat() if getattr(k, "last_used_at", None) else None,
        "is_active": getattr(k, "is_active", True),
        "application_id": k.application_id,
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


def serialize_notification_prefs(pref: NotificationPreference) -> dict:
    if pref is None:
        data = {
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
        return {"data": data, **data}
    data = {
        "telegram_chat_id": pref.telegram_chat_id or "",
        "whatsapp_number": pref.whatsapp_number or "",
        "email_address": pref.email_address or "",
        "enable_telegram": pref.enable_telegram or False,
        "enable_whatsapp": pref.enable_whatsapp or False,
        "enable_email": pref.enable_email or False,
        "min_severity": pref.min_severity or "HIGH",
        "siem_type": pref.siem_type or "",
        "siem_url": pref.siem_url or "",
        "siem_token": ("********" if pref.siem_token else ""),
        "siem_index": pref.siem_index or "trustflow",
        "enable_siem": pref.enable_siem or False,
        "configured": bool(
            (pref.telegram_chat_id and pref.enable_telegram) or
            (pref.whatsapp_number and pref.enable_whatsapp) or
            (pref.email_address and pref.enable_email) or
            (pref.siem_url and pref.enable_siem)
        ),
    }
    return {"data": data, **data}



def serialize_asset(a):
    return {
        "id": a.id,
        "hostname": a.hostname,
        "ip_address": a.ip_address,
        "os": getattr(a, "os", getattr(a, "asset_type", "Linux")),
        "asset_type": getattr(a, "asset_type", "server"),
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


def serialize_playbook(pb: Playbook) -> dict:
    if pb is None:
        return None
    steps = []
    if pb.steps:
        try:
            steps = json.loads(pb.steps)
        except Exception:
            steps = []
    return {
        "id": pb.id,
        "tenant_id": pb.tenant_id,
        "name": pb.name,
        "description": pb.description or "",
        "enabled": pb.enabled,
        "trigger_attack_types": pb.trigger_attack_types or "",
        "trigger_min_risk": pb.trigger_min_risk,
        "trigger_application_id": pb.trigger_application_id,
        "steps": steps,
        "created_at": pb.created_at.isoformat() if pb.created_at else None,
        "updated_at": pb.updated_at.isoformat() if pb.updated_at else None,
    }


def serialize_asm_scan(s) -> dict:
    if s is None:
        return None
    return {
        "id": s.id,
        "scan_id": s.id,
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
    is_active = getattr(s, "active", None)
    if is_active is None:
        is_active = getattr(s, "is_active", True)
    last_run = getattr(s, "last_run", None) or getattr(s, "last_run_at", None)
    next_run = getattr(s, "next_run", None) or getattr(s, "next_run_at", None)
    return {
        "id": s.id,
        "target_domain": s.target_domain,
        "frequency": s.frequency,
        "is_active": is_active,
        "last_run_at": last_run.isoformat() if hasattr(last_run, "isoformat") else None,
        "next_run_at": next_run.isoformat() if hasattr(next_run, "isoformat") else None,
        "created_at": s.created_at.isoformat() if getattr(s, "created_at", None) else None,
        "tenant_id": s.tenant_id
    }

