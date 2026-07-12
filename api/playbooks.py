from fastapi import APIRouter, Depends
from api.schemas import CustomPlaybookRequest, CustomPlaybookUpdate, PlaybookDryRunRequest
from src.database import User
from src.auth import get_current_user

router = APIRouter(tags=["SOAR Playbooks"])

@router.get("/playbooks")
def list_playbooks_endpoint(current_user: User = Depends(get_current_user)):
    from api.main import list_playbooks_endpoint as list_pb_func
    return list_pb_func(current_user)

@router.get("/playbooks/{attack_type}")
def get_playbook_endpoint(attack_type: str, current_user: User = Depends(get_current_user)):
    from api.main import get_playbook_endpoint as get_pb_func
    return get_pb_func(attack_type, current_user)

@router.post("/playbooks/execute/{incident_id}")
def execute_playbook_endpoint(incident_id: int, current_user: User = Depends(get_current_user)):
    from api.main import execute_playbook_endpoint as exec_pb_func
    return exec_pb_func(incident_id, current_user)

@router.get("/playbooks/custom")
def list_custom_playbooks(current_user: User = Depends(get_current_user)):
    from api.main import list_custom_playbooks as list_custom_func
    return list_custom_func(current_user)

@router.post("/playbooks/custom")
def create_custom_playbook(body: CustomPlaybookRequest, current_user: User = Depends(get_current_user)):
    from api.main import create_custom_playbook as create_custom_func
    return create_custom_func(body, current_user)

@router.get("/playbooks/custom/{pb_id}")
def get_custom_playbook(pb_id: int, current_user: User = Depends(get_current_user)):
    from api.main import get_custom_playbook as get_custom_func
    return get_custom_func(pb_id, current_user)

@router.patch("/playbooks/custom/{pb_id}")
def update_custom_playbook(pb_id: int, body: CustomPlaybookUpdate, current_user: User = Depends(get_current_user)):
    from api.main import update_custom_playbook as update_custom_func
    return update_custom_func(pb_id, body, current_user)

@router.delete("/playbooks/custom/{pb_id}")
def delete_custom_playbook(pb_id: int, current_user: User = Depends(get_current_user)):
    from api.main import delete_custom_playbook as delete_custom_func
    return delete_custom_func(pb_id, current_user)

@router.post("/playbooks/custom/{pb_id}/dry-run")
def dry_run_custom_playbook(pb_id: int, body: PlaybookDryRunRequest, current_user: User = Depends(get_current_user)):
    from api.main import dry_run_custom_playbook as dry_run_func
    return dry_run_func(pb_id, body, current_user)
