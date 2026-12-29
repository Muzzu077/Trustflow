"""
TrustFlow API — SOAR Playbooks & Playbook Builder Router
"""
import json
from fastapi import APIRouter, Depends, HTTPException

import src.database as _db_mod
from src.database import User
from src.auth import get_current_user
from api.schemas import CustomPlaybookRequest, CustomPlaybookUpdate, PlaybookDryRunRequest
from api.helpers import serialize_playbook, serialize_event, _tenant_args
from src.soar_playbooks import get_all_playbooks, evaluate_playbook, execute_playbook

router = APIRouter(tags=["SOAR Playbooks"])

_VALID_STEP_TYPES = {
    "block_ip", "disable_account", "dispatch_alert", "run_webhook",
    "set_incident_status", "siem_export", "delay",
}


def _get_db():
    import api.main as _main_mod
    return getattr(_main_mod, "db", _db_mod.db)


def _validate_steps(steps: list) -> list:
    out = []
    for s in steps:
        if hasattr(s, "model_dump"):
            s = s.model_dump()
        elif hasattr(s, "dict"):
            s = s.dict()
        stype = (s.get("type") or "").lower()
        if stype not in _VALID_STEP_TYPES:
            raise HTTPException(status_code=400, detail=f"unknown step type: {s.get('type')}")
        out.append({"type": stype, "params": s.get("params") or {}})
    return out


@router.get("/playbooks")
@router.get("/v1/playbooks")
def get_playbooks(current_user: User = Depends(get_current_user)):
    db = _get_db()
    pbs = get_all_playbooks()
    custom_pbs = db.list_playbooks(tenant_id=current_user.id)
    return {"builtin": pbs, "custom": [serialize_playbook(p) for p in custom_pbs]}


@router.get("/playbooks/custom")
@router.get("/v1/playbooks/custom")
def list_custom_playbooks(current_user: User = Depends(get_current_user)):
    db = _get_db()
    pbs = db.list_playbooks(tenant_id=current_user.id)
    return {"data": [serialize_playbook(p) for p in pbs]}


@router.post("/playbooks/custom")
@router.post("/v1/playbooks/custom")
def create_custom_playbook(body: CustomPlaybookRequest, current_user: User = Depends(get_current_user)):
    db = _get_db()
    if not body.name.strip():
        raise HTTPException(status_code=400, detail="name required")
    steps_json = json.dumps(_validate_steps(body.steps))
    try:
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
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    return serialize_playbook(pb)


@router.get("/playbooks/custom/{pb_id}")
@router.get("/v1/playbooks/custom/{pb_id}")
def get_custom_playbook(pb_id: int, current_user: User = Depends(get_current_user)):
    db = _get_db()
    pb = db.get_playbook(pb_id, current_user.id)
    if not pb:
        raise HTTPException(status_code=404, detail="playbook not found")
    return serialize_playbook(pb)


@router.patch("/playbooks/custom/{pb_id}")
@router.patch("/v1/playbooks/custom/{pb_id}")
def update_custom_playbook(pb_id: int, body: CustomPlaybookUpdate, current_user: User = Depends(get_current_user)):
    db = _get_db()
    fields = body.model_dump(exclude_unset=True)
    if "steps" in fields and fields["steps"] is not None:
        fields["steps"] = json.dumps(_validate_steps(fields["steps"]))
    try:
        pb = db.update_playbook(pb_id, current_user.id, **fields)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    if not pb:
        raise HTTPException(status_code=404, detail="playbook not found")
    return serialize_playbook(pb)


@router.delete("/playbooks/custom/{pb_id}")
@router.delete("/v1/playbooks/custom/{pb_id}")
def delete_custom_playbook(pb_id: int, current_user: User = Depends(get_current_user)):
    db = _get_db()
    ok = db.delete_playbook(pb_id, current_user.id)
    if not ok:
        raise HTTPException(status_code=404, detail="playbook not found")
    return {"success": True, "id": pb_id}


@router.post("/playbooks/custom/{pb_id}/dry-run")
@router.post("/v1/playbooks/custom/{pb_id}/dry-run")
def dry_run_custom_playbook(pb_id: int, body: PlaybookDryRunRequest, current_user: User = Depends(get_current_user)):
    db = _get_db()
    pb = db.get_playbook(pb_id, current_user.id)
    if not pb:
        raise HTTPException(status_code=404, detail="playbook not found")
    from src.playbook_runner import dry_run
    return dry_run(serialize_playbook(pb), body.sample_event)


@router.post("/playbooks/execute/{incident_id}")
@router.post("/v1/playbooks/execute/{incident_id}")
def execute_playbook_for_incident(incident_id: int, current_user: User = Depends(get_current_user)):
    db = _get_db()
    ta = _tenant_args(current_user)
    inc, evt = db.get_incident_details(incident_id, **ta)
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found")
    event_dict = serialize_event(evt) if evt else {
        "user": inc.user, "action": inc.action, "ip": "unknown",
        "risk_score": inc.risk_score or 0, "attack_type": inc.attack_type or "unknown",
        "tenant_id": inc.tenant_id or current_user.id,
    }
    event_dict["tenant_id"] = inc.tenant_id or current_user.id
    return execute_playbook(event_dict, incident_id)


@router.get("/playbooks/{attack_type}")
@router.get("/v1/playbooks/{attack_type}")
def preview_playbook_for_type(
    attack_type: str,
    risk_score: float = 80.0,
    current_user: User = Depends(get_current_user)
):
    return evaluate_playbook(attack_type, risk_score)
