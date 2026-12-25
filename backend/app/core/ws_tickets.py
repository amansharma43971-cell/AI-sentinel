"""Short-lived single-use WebSocket ticket store (avoids exposing JWTs in URL query logs)."""

from __future__ import annotations

import secrets
import threading
import time
from typing import Dict, Optional, Tuple

_TICKET_TTL_SECONDS = 30.0
_lock = threading.Lock()
# ticket -> (user_id, expires_at_monotonic)
_tickets: Dict[str, Tuple[int, float]] = {}


def issue_ws_ticket(user_id: int) -> Tuple[str, int]:
    """Issue a single-use random ticket valid for 30 seconds."""
    now = time.monotonic()
    ticket = secrets.token_urlsafe(32)
    with _lock:
        # Opportunistically prune expired tickets
        expired = [k for k, (_uid, exp) in _tickets.items() if exp <= now]
        for k in expired:
            _tickets.pop(k, None)
        _tickets[ticket] = (user_id, now + _TICKET_TTL_SECONDS)
    return ticket, int(_TICKET_TTL_SECONDS)


def consume_ws_ticket(ticket: str) -> Optional[int]:
    """Validate and consume a ticket once. Returns user_id or None."""
    if not ticket:
        return None
    now = time.monotonic()
    with _lock:
        entry = _tickets.pop(ticket, None)
    if not entry:
        return None
    user_id, exp = entry
    if exp <= now:
        return None
    return user_id
