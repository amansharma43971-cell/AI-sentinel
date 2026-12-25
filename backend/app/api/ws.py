"""WebSocket endpoint authenticated via short-lived single-use tickets."""

from __future__ import annotations

from fastapi import APIRouter, Query, WebSocket, WebSocketDisconnect, status

from app.core.ws_manager import ws_manager
from app.core.ws_tickets import consume_ws_ticket
from app.database.session import SessionLocal
from app.models.models import User
from app.monitoring.monitor import monitor_service

router = APIRouter(tags=["WebSocket"])


@router.websocket("/api/ws/events")
async def websocket_events(websocket: WebSocket, ticket: str = Query(default="")) -> None:
    user_id = consume_ws_ticket(ticket)
    if user_id is None:
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
        return

    db = SessionLocal()
    try:
        user = db.query(User).filter(User.id == user_id, User.is_active.is_(True)).first()
    finally:
        db.close()

    if user is None:
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
        return

    await ws_manager.connect(websocket)
    try:
        await websocket.send_json(
            {
                "type": "connected",
                "data": {
                    "user": user.username,
                    "monitoring_status": monitor_service.get_status_dict(),
                },
            }
        )
        while True:
            msg = await websocket.receive_text()
            if msg == "ping":
                await websocket.send_json({"type": "pong", "data": {}})
    except WebSocketDisconnect:
        ws_manager.disconnect(websocket)
    except Exception:
        ws_manager.disconnect(websocket)
