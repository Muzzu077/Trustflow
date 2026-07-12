from fastapi import APIRouter, Depends, Query, Request
from typing import Optional
from api.schemas import CopilotChatRequest
from src.database import User
from src.auth import get_current_user

router = APIRouter(tags=["Threat Hunting & Intel"])

@router.get("/stats")
def get_platform_stats(current_user: User = Depends(get_current_user)):
    from api.main import get_stats as stats_func
    return stats_func(current_user)

@router.get("/events")
def search_events(
    page: int = Query(1, ge=1),
    limit: int = Query(50, ge=1, le=100),
    user: Optional[str] = None,
    ip: Optional[str] = None,
    action: Optional[str] = None,
    status: Optional[str] = None,
    resource: Optional[str] = None,
    min_risk: Optional[float] = None,
    attack_type: Optional[str] = None,
    current_user: User = Depends(get_current_user),
):
    from api.main import get_events as search_func
    return search_func(page, limit, min_risk or 0.0, user, ip, action, status, resource, attack_type, None, None, None, current_user)

@router.get("/graph")
def get_attack_graph_endpoint(current_user: User = Depends(get_current_user)):
    from api.main import get_attack_graph as graph_func
    return graph_func(current_user)

@router.get("/graph/mitre")
def get_mitre_graph_endpoint(current_user: User = Depends(get_current_user)):
    from api.main import get_mitre_mapping as mitre_func
    return mitre_func(current_user)

@router.get("/threat-intel")
def get_threat_intel_profiles(ip: str = Query(""), current_user: User = Depends(get_current_user)):
    from api.main import get_threat_intel as intel_func
    return intel_func(ip, current_user)

@router.post("/copilot/chat")
async def copilot_chat_endpoint(body: CopilotChatRequest, request: Request, current_user: User = Depends(get_current_user)):
    from api.main import copilot_chat as copilot_func
    return await copilot_func(body, request, current_user)

@router.post("/detection-lab/run")
def run_detection_validation_lab(current_user: User = Depends(get_current_user)):
    from api.main import run_detection_validation_lab as run_lab_func
    return run_lab_func(current_user)
