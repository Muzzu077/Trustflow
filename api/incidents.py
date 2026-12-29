"""
TrustFlow API — Security Incidents, Response, Analytics & ML Router
"""
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query, Body

import src.database as _db_mod
from src.database import User
from src.auth import get_current_user, require_admin
from api.schemas import StatusUpdate, ResponseTrigger
from api.helpers import (
    serialize_event, serialize_incident, _tenant_args
)
from src.mttd_mttr import calculate_mttd_mttr
from src.response_engine import (
    execute_soar_response, get_blocked_ips, get_disabled_accounts, get_response_log
)
from src.retraining import start_retrain_background, get_retrain_status
from src.explainability import explain_risk_score, get_shap_feature_importance
from src.predictive_threat import predict_future_threats, generate_security_timeline

router = APIRouter(tags=["Incidents & Detection"])


def _get_db():
    import api.main as _main_mod
    return getattr(_main_mod, "db", _db_mod.db)


# ─── Events & Statistics ──────────────────────────────────────────────────────

@router.get("/events")
@router.get("/v1/events")
def get_events(
    page: int = Query(1, ge=1),
    limit: int = Query(50, ge=1, le=200),
    min_risk: float = Query(0, ge=0, le=100),
    user: str = Query(""),
    ip: str = Query(""),
    attack_type: str = Query(""),
    country: str = Query(""),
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


@router.get("/stats")
@router.get("/v1/stats")
def get_stats(current_user: User = Depends(get_current_user)):
    db = _get_db()
    ta = _tenant_args(current_user)
    return db.get_stats(**ta)


@router.get("/metrics/mttd-mttr")
@router.get("/v1/metrics/mttd-mttr")
def get_mttd_mttr(current_user: User = Depends(get_current_user)):
    db = _get_db()
    ta = _tenant_args(current_user)
    return calculate_mttd_mttr(db, **ta)


# ─── Incidents & SOAR ─────────────────────────────────────────────────────────

@router.get("/incidents")
@router.get("/v1/incidents")
def get_incidents(
    status: str = Query("all"),
    page: int = Query(1, ge=1),
    limit: int = Query(50, ge=1, le=200),
    current_user: User = Depends(get_current_user)
):
    db = _get_db()
    ta = _tenant_args(current_user)
    incidents, total = db.fetch_incidents_paginated(status=status, page=page, limit=limit, **ta)
    return {
        "data": [serialize_incident(inc) for inc in incidents],
        "total": total,
        "page": page,
        "limit": limit
    }


@router.get("/incidents/{incident_id}")
@router.get("/v1/incidents/{incident_id}")
def get_incident(incident_id: int, current_user: User = Depends(get_current_user)):
    db = _get_db()
    ta = _tenant_args(current_user)
    inc, evt = db.get_incident_details(incident_id, **ta)
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found")
    return {
        "incident": serialize_incident(inc),
        "log_event": serialize_event(evt) if evt else None
    }


@router.patch("/incidents/{incident_id}")
@router.post("/incidents/{incident_id}/status")
@router.patch("/v1/incidents/{incident_id}")
@router.post("/v1/incidents/{incident_id}/status")
def update_incident_status(
    incident_id: int,
    body: StatusUpdate,
    current_user: User = Depends(get_current_user)
):
    db = _get_db()
    ta = _tenant_args(current_user)
    existing = db.get_incident_by_id(incident_id, **ta)
    if not existing:
        raise HTTPException(status_code=404, detail="Incident not found")
    db.update_incident_status(
        incident_id=incident_id,
        new_status=body.status,
        owner=body.owner,
        **ta
    )
    updated = db.get_incident_by_id(incident_id, **ta)
    return serialize_incident(updated)


@router.post("/incidents/{incident_id}/trigger-response")
@router.post("/response/{incident_id}")
@router.post("/v1/incidents/{incident_id}/trigger-response")
@router.post("/v1/response/{incident_id}")
def trigger_response(
    incident_id: int,
    body: ResponseTrigger = Body(default_factory=ResponseTrigger),
    current_user: User = Depends(get_current_user)
):
    db = _get_db()
    ta = _tenant_args(current_user)
    inc = db.get_incident_by_id(incident_id, **ta)
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found")

    event_dict = {}
    if inc.log_event_id:
        evt = db.get_event_by_id(inc.log_event_id, **ta)
        if evt:
            event_dict = serialize_event(evt)
    if not event_dict:
        event_dict = {
            "user": inc.user, "action": inc.action, "ip": "unknown",
            "risk_score": inc.risk_score or 0, "tenant_id": inc.tenant_id or current_user.id
        }

    actions = execute_soar_response(event_dict, incident_id=incident_id, tenant_id=inc.tenant_id or current_user.id)
    updated_inc = db.get_incident_by_id(incident_id, **ta)
    return {
        "actions_taken": actions.get("actions_taken", []),
        "simulated": True,
        "incident": serialize_incident(updated_inc or inc)
    }


@router.post("/feedback/{incident_id}")
@router.post("/v1/feedback/{incident_id}")
def submit_incident_feedback(
    incident_id: int,
    body: dict = Body(...),
    current_user: User = Depends(get_current_user)
):
    db = _get_db()
    ta = _tenant_args(current_user)
    inc, evt = db.get_incident_details(incident_id, **ta)
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found")
    label = str(body.get("label") or body.get("analyst_label") or "").strip().lower()
    if label not in ("false_positive", "confirmed_threat", "escalated", "benign"):
        raise HTTPException(status_code=400, detail="label must be one of: false_positive, confirmed_threat, escalated, benign")
    from src.feedback_loop import record_feedback
    event_data = serialize_event(evt) if evt else {
        "user": inc.user, "action": inc.action, "attack_type": inc.attack_type
    }
    event_data["tenant_id"] = inc.tenant_id or current_user.id
    entry = record_feedback(
        incident_id=incident_id,
        event_data=event_data,
        analyst_label=label,
        original_prediction=inc.attack_type or "unknown",
        analyst=current_user.email,
    )
    if label == "false_positive":
        db.update_incident_status(incident_id, "FALSE_POSITIVE", owner=current_user.email, **ta)
    return {"success": True, "entry": entry}


@router.get("/response/log")
@router.get("/v1/response/log")
@router.get("/soar/log")
@router.get("/v1/soar/log")
def get_response_log_endpoint(current_user: User = Depends(get_current_user)):
    db = _get_db()
    ta = _tenant_args(current_user)
    scope = "all" if current_user.role == "admin" else "tenant"
    return {"data": get_response_log(db=db, **ta), "scope": scope, "simulated": True}


@router.get("/response/blocked-ips")
@router.get("/v1/response/blocked-ips")
@router.get("/soar/blocked-ips")
@router.get("/v1/soar/blocked-ips")
def get_blocked_ips_endpoint(current_user: User = Depends(get_current_user)):
    db = _get_db()
    ta = _tenant_args(current_user)
    scope = "all" if current_user.role == "admin" else "tenant"
    return {"data": get_blocked_ips(db=db, **ta), "scope": scope, "simulated": True}


@router.get("/response/disabled-accounts")
@router.get("/v1/response/disabled-accounts")
@router.get("/soar/disabled-accounts")
@router.get("/v1/soar/disabled-accounts")
def get_disabled_accounts_endpoint(current_user: User = Depends(get_current_user)):
    db = _get_db()
    ta = _tenant_args(current_user)
    scope = "all" if current_user.role == "admin" else "tenant"
    return {"data": get_disabled_accounts(db=db, **ta), "scope": scope, "simulated": True}


# ─── Machine Learning & Retraining (Admin-gated global ops) ──────────────────

@router.get("/ml-metrics")
@router.get("/v1/ml-metrics")
def get_ml_metrics_endpoint(current_user: User = Depends(get_current_user)):
    db = _get_db()
    ta = _tenant_args(current_user)
    return db.get_saved_ml_metrics(**ta)


@router.get("/ml/ensemble")
@router.get("/v1/ml/ensemble")
def ml_ensemble_metrics(current_user: User = Depends(require_admin)):
    from src.ensemble_engine import get_ensemble_metrics
    return get_ensemble_metrics()


@router.post("/ml/ensemble/train")
@router.post("/v1/ml/ensemble/train")
def ml_ensemble_train(current_user: User = Depends(require_admin)):
    raise HTTPException(
        status_code=501,
        detail="Legacy synthetic supervised ensemble training is disabled. TrustFlow uses the 3-tier hybrid detection engine."
    )


@router.get("/ml/zero-day")
@router.get("/v1/ml/zero-day")
def ml_zero_day(current_user: User = Depends(get_current_user)):
    db = _get_db()
    from src.zero_day_detector import cluster_zero_day_events
    ta = _tenant_args(current_user)
    events, _ = db.fetch_events_paginated(page=1, limit=2000, min_risk=0, **ta)
    return cluster_zero_day_events(events)


@router.get("/ml/sequence-anomaly")
@router.get("/v1/ml/sequence-anomaly")
def ml_sequence_anomaly(top_k: int = Query(10, ge=1, le=50), current_user: User = Depends(get_current_user)):
    db = _get_db()
    from src.sequence_anomaly import score_sessions
    ta = _tenant_args(current_user)
    events, _ = db.fetch_events_paginated(page=1, limit=2000, min_risk=0, **ta)
    return score_sessions(events, top_k=top_k)


@router.post("/ml/sequence-anomaly/train")
@router.post("/v1/ml/sequence-anomaly/train")
def ml_sequence_anomaly_train(epochs: int = Query(5, ge=1, le=50), current_user: User = Depends(require_admin)):
    raise HTTPException(
        status_code=501,
        detail="TensorFlow sequence model training is disabled in the current runtime."
    )


@router.post("/retrain")
@router.post("/ml/retrain")
@router.post("/v1/retrain")
@router.post("/v1/ml/retrain")
def trigger_retrain(current_user: User = Depends(require_admin)):
    return start_retrain_background()


@router.get("/retrain/status")
@router.get("/ml/retrain/status")
@router.get("/v1/retrain/status")
@router.get("/v1/ml/retrain/status")
def retrain_status(current_user: User = Depends(require_admin)):
    return get_retrain_status()


# ─── Explainability, Predictive Threat & Timelines ──────────────────────────

@router.get("/explainability")
@router.get("/v1/explainability")
def get_explainability(
    risk_score: float = Query(75.0, ge=0, le=100),
    attack_type: str = Query("brute_force"),
    role: str = Query("user"),
    action: str = Query("login"),
    country: str = Query("UNKNOWN"),
    threat_intel_score: int = Query(0),
    current_user: User = Depends(get_current_user)
):
    event = {
        "risk_score": risk_score,
        "attack_type": attack_type,
        "role": role,
        "action": action,
        "country": country,
        "threat_intel_score": threat_intel_score,
        "anomaly_score": risk_score,
        "time_risk": 20.0 if risk_score > 50 else 0.0,
        "role_risk": 25.0 if role in ("user", "contractor") else 0.0,
        "resource_risk": 30.0 if "admin" in action or "delete" in action else 10.0,
    }
    return explain_risk_score(event)


@router.get("/explainability/shap")
@router.get("/shap")
@router.get("/v1/explainability/shap")
@router.get("/v1/shap")
def get_shap_values(current_user: User = Depends(require_admin)):
    return {"data": get_shap_feature_importance()}


@router.get("/prediction")
@router.get("/v1/prediction")
def get_threat_prediction(current_user: User = Depends(get_current_user)):
    db = _get_db()
    ta = _tenant_args(current_user)
    events, _ = db.fetch_events_paginated(page=1, limit=500, min_risk=0, **ta)
    event_dicts = [serialize_event(e) for e in events]
    return predict_future_threats(event_dicts)


@router.get("/timeline")
@router.get("/security-timeline")
@router.get("/v1/timeline")
@router.get("/v1/security-timeline")
def get_timeline(current_user: User = Depends(get_current_user)):
    db = _get_db()
    ta = _tenant_args(current_user)
    events, _ = db.fetch_events_paginated(page=1, limit=100, min_risk=0, **ta)
    event_dicts = [serialize_event(e) for e in events]
    return {"data": generate_security_timeline(event_dicts)}


@router.get("/timeline/{incident_id}")
@router.get("/v1/timeline/{incident_id}")
def get_incident_timeline(incident_id: int, current_user: User = Depends(get_current_user)):
    db = _get_db()
    ta = _tenant_args(current_user)
    inc, evt = db.get_incident_details(incident_id, **ta)
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found")
    events = [serialize_event(evt)] if evt else []
    return {"incident_id": incident_id, "data": generate_security_timeline(events)}


@router.get("/ueba/profiles")
@router.get("/v1/ueba/profiles")
def get_ueba_profiles(current_user: User = Depends(get_current_user)):
    from src.ueba import get_all_profiles
    tenant_id = None if current_user.role == "admin" else current_user.id
    return {"data": get_all_profiles(tenant_id=tenant_id)}


@router.get("/ueba/user/{user}")
@router.get("/v1/ueba/user/{user}")
def get_ueba_user(user: str, current_user: User = Depends(get_current_user)):
    from src.ueba import get_user_profile
    tenant_id = None if current_user.role == "admin" else current_user.id
    return get_user_profile(user, tenant_id=tenant_id)


@router.get("/feedback/stats")
@router.get("/v1/feedback/stats")
def get_feedback_stats_endpoint(current_user: User = Depends(require_admin)):
    from src.feedback_loop import get_feedback_stats
    return get_feedback_stats()


@router.get("/model/drift")
@router.get("/v1/model/drift")
def get_model_drift(current_user: User = Depends(require_admin)):
    from src.feedback_loop import get_drift_metrics
    return get_drift_metrics()


@router.get("/adversarial/results")
@router.get("/v1/adversarial/results")
def get_adversarial_results(current_user: User = Depends(require_admin)):
    from src.adversarial_test import get_cached_results
    return get_cached_results()


@router.post("/adversarial/run")
@router.post("/v1/adversarial/run")
def run_adversarial_endpoint(current_user: User = Depends(require_admin)):
    raise HTTPException(
        status_code=501,
        detail="Synthetic adversarial test harness is disabled pending real-telemetry evaluation."
    )


@router.post("/detection-lab/run")
@router.post("/v1/detection-lab/run")
def run_detection_lab(current_user: User = Depends(require_admin)):
    from src.detection_lab.replay_engine import run_detection_lab_suite
    return run_detection_lab_suite()
