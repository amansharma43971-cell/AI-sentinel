"""WebSocket endpoint authenticated via short-lived single-use tickets."""

from __future__ import annotations

import logging

from fastapi import APIRouter, Query, WebSocket, WebSocketDisconnect, status

from app.core.ws_manager import ws_manager
from app.core.ws_tickets import consume_ws_ticket
from app.database.session import SessionLocal
from app.models.models import User
from app.monitoring.monitor import monitor_service

logger = logging.getLogger(__name__)
router = APIRouter(tags=["WebSocket"])


@router.websocket("/api/ws/events")
async def websocket_events(websocket: WebSocket, ticket: str = Query(default="")) -> None:
    client_host = websocket.client.host if websocket.client else "unknown"
    user_id = consume_ws_ticket(ticket)
    if user_id is None:
        logger.warning("WebSocket rejected from %s: invalid or expired ticket.", client_host)
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
        return

    db = SessionLocal()
    try:
        user = db.query(User).filter(User.id == user_id, User.is_active.is_(True)).first()
    finally:
        db.close()

    if user is None:
        logger.warning("WebSocket rejected from %s: user_id=%s not found or inactive.", client_host, user_id)
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
        return

    await ws_manager.connect(websocket)
    logger.info("WebSocket connected: user=%s host=%s (active=%d)", user.username, client_host, ws_manager.client_count)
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
    except WebSocketDisconnect as exc:
        ws_manager.disconnect(websocket)
        logger.info("WebSocket disconnected: user=%s code=%s (active=%d)", user.username, exc.code, ws_manager.client_count)
    except Exception as exc:
        ws_manager.disconnect(websocket)
        logger.warning("WebSocket error/closed: user=%s err=%s (active=%d)", user.username, type(exc).__name__, ws_manager.client_count)
