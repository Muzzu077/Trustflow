from fastapi import APIRouter, WebSocket

router = APIRouter(tags=["WebSockets"])

@router.websocket("/ws/live-feed")
async def websocket_endpoint(websocket: WebSocket):
    from api.main import websocket_endpoint as ws_func
    await ws_func(websocket)
