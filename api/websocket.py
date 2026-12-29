import asyncio
from fastapi import APIRouter, WebSocket
from starlette.websockets import WebSocketDisconnect
from src.auth import decode_access_token
from api.helpers import _get_db, serialize_event

router = APIRouter(tags=["WebSockets"])

_WS_IDLE_TIMEOUT = 300.0
_WS_MAX_MSG_BYTES = 4096


@router.websocket("/ws/live-feed")
@router.websocket("/live-feed")
async def websocket_live_feed(websocket: WebSocket):
    from api.main import manager
    token = websocket.query_params.get("token")
    if not token:
        await websocket.close(code=1008)
        return

    payload = decode_access_token(token)
    if not payload or payload.get("type") != "access":
        await websocket.close(code=1008)
        return

    try:
        user_id = int(payload.get("sub"))
    except (ValueError, TypeError):
        await websocket.close(code=1008)
        return

    db = _get_db()
    user = db.get_user_by_id(user_id)
    if not user or not user.is_active:
        await websocket.close(code=1008)
        return

    await manager.connect(websocket, tenant_id=user.id, user_role=user.role)

    try:
        events, _ = db.fetch_events_paginated(
            page=1,
            limit=20,
            min_risk=0,
            tenant_id=(None if user.role == "admin" else user.id),
            user_role=user.role,
        )
        for e in reversed(events):
            await websocket.send_json({
                "type": "history_event",
                "data": serialize_event(e),
            })

        await websocket.send_json({"type": "ready"})

        while True:
            try:
                data = await asyncio.wait_for(websocket.receive_text(), timeout=_WS_IDLE_TIMEOUT)
            except asyncio.TimeoutError:
                await websocket.send_json({"type": "heartbeat"})
                continue
            if len(data) > _WS_MAX_MSG_BYTES:
                await websocket.close(code=1009)
                break

    except WebSocketDisconnect:
        manager.disconnect(websocket)
    except Exception:
        manager.disconnect(websocket)


websocket_endpoint = websocket_live_feed
