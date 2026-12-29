"""
TrustFlow API — Security Copilot AI Assistant Router
"""
from fastapi import APIRouter, Depends, HTTPException

import src.database as _db_mod
from src.database import User
from src.auth import get_current_user
from api.schemas import CopilotChatRequest
from api.helpers import _tenant_args
from src.security_copilot import ask_security_copilot


router = APIRouter(tags=["Security Copilot AI"])


def _get_db():
    import api.main as _main_mod
    return getattr(_main_mod, "db", _db_mod.db)


@router.post("/copilot/chat")
@router.post("/v1/copilot/chat")
def copilot_chat(body: CopilotChatRequest, current_user: User = Depends(get_current_user)):
    db = _get_db()
    if not body.message.strip():
        raise HTTPException(status_code=400, detail="Message cannot be empty")
    ta = _tenant_args(current_user)
    reply = ask_security_copilot(body.message, db, **ta)
    return {"reply": reply}
