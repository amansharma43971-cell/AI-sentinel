"""Thread-safe WebSocket manager broadcasting ONLY real backend events."""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Any, Dict, Set

from fastapi import WebSocket

logger = logging.getLogger(__name__)


class WebSocketManager:
    """Delivers real-time monitoring, flow, threat, notification, and model events."""

    def __init__(self) -> None:
        self._connections: Set[WebSocket] = set()
        self._loop: asyncio.AbstractEventLoop | None = None

    def bind_loop(self, loop: asyncio.AbstractEventLoop) -> None:
        self._loop = loop

    async def connect(self, ws: WebSocket) -> None:
        await ws.accept()
        self._connections.add(ws)
        logger.debug("WebSocket client connected (active=%d)", len(self._connections))

    def disconnect(self, ws: WebSocket) -> None:
        self._connections.discard(ws)
        logger.debug("WebSocket client disconnected (active=%d)", len(self._connections))

    @property
    def client_count(self) -> int:
        return len(self._connections)

    async def broadcast(self, event_type: str, payload: Dict[str, Any]) -> None:
        if not self._connections:
            return
        message = json.dumps({"type": event_type, "data": payload}, default=str)
        dead: list[WebSocket] = []
        for ws in list(self._connections):
            try:
                await ws.send_text(message)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self._connections.discard(ws)

    def broadcast_sync(self, event_type: str, payload: Dict[str, Any]) -> None:
        """Safely broadcast from synchronous endpoints or background worker threads."""
        if not self._connections or self._loop is None or self._loop.is_closed():
            return
        try:
            asyncio.run_coroutine_threadsafe(
                self.broadcast(event_type, payload), self._loop
            )
        except Exception as exc:
            logger.debug("WebSocket broadcast_sync skipped: %s", exc)


ws_manager = WebSocketManager()
