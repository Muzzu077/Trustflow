"""
TrustFlow API — Threat Hunting, Threat Intel, OSINT & STIX/TAXII Router
"""
from datetime import datetime, timedelta
from collections import defaultdict
from fastapi import APIRouter, Depends, HTTPException, Query

import src.database as _db_mod
from src.database import User
from src.auth import get_current_user, require_admin
from api.helpers import _tenant_args, serialize_event
from src.threat_intel import check_ip, get_known_bad_ips
from src.osint_feeds import get_feed_summary, check_ip_osint, fetch_urlhaus_recent
from src.threat_intel_extended import extended_check_ip, check_domain_virustotal
from src.mitre_mapping import get_mitre_mapping, get_all_techniques, MITRE_ATTACK_MAP

router = APIRouter(tags=["Threat Hunting & Intel"])


def _get_db():
    import api.main as _main_mod
    return getattr(_main_mod, "db", _db_mod.db)


# ─── Threat Hunting ──────────────────────────────────────────────────────────

@router.get("/hunting/search")
@router.get("/v1/hunting/search")
def hunting_search(
    query: str = Query(""),
    time_range: str = Query("24h"),
    min_risk: float = Query(0.0),
    attack_type: str = Query(""),
    user: str = Query(""),
    ip: str = Query(""),
    country: str = Query(""),
    limit: int = Query(100, ge=1, le=500),
    page: int = Query(1, ge=1),
    current_user: User = Depends(get_current_user)
):
    db = _get_db()
    ta = _tenant_args(current_user)
    events, total = db.fetch_events_paginated(
        page=page,
        limit=limit,
        min_risk=min_risk,
        user=user or None,
        ip=ip or None,
        attack_type=attack_type or None,
        country=country or None,
        **ta
    )
    return {
        "data": [serialize_event(e) for e in events],
        "total": total,
        "page": page,
        "limit": limit
    }


# ─── Threat Intelligence & OSINT ─────────────────────────────────────────────

@router.get("/threat-intel/check-ip")
@router.get("/v1/threat-intel/check-ip")
def threat_intel_check_ip(ip: str = Query(...), current_user: User = Depends(get_current_user)):
    info = check_ip(ip)
    ext = extended_check_ip(ip)
    return {"ip": ip, **info, "extended": ext}


@router.get("/threat-intel/bad-ips")
@router.get("/threat-intel/known-bad")
@router.get("/v1/threat-intel/bad-ips")
@router.get("/v1/threat-intel/known-bad")
def threat_intel_bad_ips(current_user: User = Depends(get_current_user)):
    return {"data": get_known_bad_ips()}


@router.get("/threat-intel/check-domain")
@router.get("/v1/threat-intel/check-domain")
def threat_intel_check_domain(domain: str = Query(...), current_user: User = Depends(get_current_user)):
    return check_domain_virustotal(domain)


@router.get("/threat-intel/domain/{domain}")
@router.get("/v1/threat-intel/domain/{domain}")
def threat_intel_domain_path(domain: str, current_user: User = Depends(get_current_user)):
    return check_domain_virustotal(domain)


@router.get("/threat-intel/extended/{ip}")
@router.get("/v1/threat-intel/extended/{ip}")
def threat_intel_extended_path(ip: str, current_user: User = Depends(get_current_user)):
    return extended_check_ip(ip)


@router.get("/threat-intel/{ip}")
@router.get("/v1/threat-intel/{ip}")
def threat_intel_ip_path(ip: str, current_user: User = Depends(get_current_user)):
    info = check_ip(ip)
    return {"ip": ip, **info}


@router.get("/osint/summary")
@router.get("/osint/feeds")
@router.get("/v1/osint/summary")
@router.get("/v1/osint/feeds")
def osint_summary(current_user: User = Depends(get_current_user)):
    return get_feed_summary()


@router.get("/osint/check/{ip}")
@router.get("/v1/osint/check/{ip}")
def osint_check_ip(ip: str, current_user: User = Depends(get_current_user)):
    return check_ip_osint(ip)


@router.get("/osint/urlhaus")
@router.get("/v1/osint/urlhaus")
def osint_urlhaus(limit: int = Query(20, ge=1, le=100), current_user: User = Depends(get_current_user)):
    res = fetch_urlhaus_recent()
    if isinstance(res, list):
        return {"data": res[:limit]}
    return {"data": res}


@router.get("/stix/indicators")
@router.get("/v1/stix/indicators")
def stix_indicators(current_user: User = Depends(get_current_user)):
    from src.stix_taxii import get_cached_indicators
    return get_cached_indicators()


@router.post("/stix/pull")
@router.post("/v1/stix/pull")
def stix_pull(current_user: User = Depends(require_admin)):
    from src.stix_taxii import pull_feeds
    return pull_feeds()


@router.get("/stix-taxii/export")
@router.get("/v1/stix-taxii/export")
def stix_taxii_export(current_user: User = Depends(get_current_user)):
    db = _get_db()
    ta = _tenant_args(current_user)
    events = db.fetch_all_events(limit=200, **ta)
    objects = []
    for e in events:
        if (e.risk_score or 0) >= 60 and e.ip:
            objects.append({
                "type": "indicator",
                "spec_version": "2.1",
                "id": f"indicator--trustflow-event-{e.id}",
                "pattern": f"[ipv4-addr:value = '{e.ip}']",
                "pattern_type": "stix",
                "name": f"{e.attack_type or 'suspicious'} ({e.ip})",
                "description": e.explanation or "",
                "created": (e.timestamp or datetime.utcnow()).isoformat() + "Z",
            })
    return {
        "type": "bundle",
        "id": f"bundle--trustflow-{int(datetime.utcnow().timestamp())}",
        "objects": objects,
    }


# ─── Analytics, MITRE ATT&CK & Geo ─────────────────────────────────────────

@router.get("/risk-timeline")
@router.get("/v1/risk-timeline")
def get_risk_timeline(hours: int = Query(24, ge=1, le=168), current_user: User = Depends(get_current_user)):
    db = _get_db()
    ta = _tenant_args(current_user)
    events, _ = db.fetch_events_paginated(page=1, limit=2000, min_risk=0, **ta)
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


@router.get("/geo-distribution")
@router.get("/v1/geo-distribution")
def get_geo_distribution(current_user: User = Depends(get_current_user)):
    db = _get_db()
    from src.event_pipeline import _ip_to_country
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


@router.get("/mitre/mapping")
@router.get("/v1/mitre/mapping")
def get_mitre_for_event(
    attack_type: str = Query(""),
    action: str = Query(""),
    current_user: User = Depends(get_current_user),
):
    if not attack_type or attack_type == "all":
        result = []
        for at, mapping in MITRE_ATTACK_MAP.items():
            if mapping.get("technique_id"):
                result.append({"attack_type": at, **mapping})
        return {"data": result, "count": len(result)}
    return get_mitre_mapping(attack_type, action)


@router.get("/mitre/techniques")
@router.get("/v1/mitre/techniques")
def list_mitre_techniques(current_user: User = Depends(get_current_user)):
    return {"data": get_all_techniques()}


@router.get("/mitre/all-mappings")
@router.get("/v1/mitre/all-mappings")
def get_all_mitre_mappings(current_user: User = Depends(get_current_user)):
    result = []
    for attack_type, mapping in MITRE_ATTACK_MAP.items():
        if mapping.get("technique_id"):
            result.append({
                "attack_type": attack_type,
                **mapping,
            })
    return {"data": result, "count": len(result)}


@router.get("/mitre/event/{event_id}")
@router.get("/v1/mitre/event/{event_id}")
def get_event_mitre(event_id: int, current_user: User = Depends(get_current_user)):
    db = _get_db()
    ta = _tenant_args(current_user)
    event = db.get_event_by_id(event_id, **ta)
    if not event:
        raise HTTPException(status_code=404, detail="Event not found")
    mapping = get_mitre_mapping(event.attack_type or "", event.action or "")
    return {
        "event_id": event_id,
        "attack_type": event.attack_type,
        "action": event.action,
        "mitre": mapping
    }


@router.get("/events/mitre")
@router.get("/v1/events/mitre")
def get_events_with_mitre(
    limit: int = Query(50, ge=1, le=200),
    min_risk: float = Query(50, ge=0, le=100),
    current_user: User = Depends(get_current_user),
):
    db = _get_db()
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
