"""Lightweight security middleware: HTTP security headers & IP-based auth rate limiting."""

from __future__ import annotations

import threading
import time
from collections import defaultdict, deque
from typing import Deque, Dict

from fastapi import Request
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Apply baseline defensive HTTP headers to all API responses."""

    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        if request.url.path.startswith("/api/auth"):
            response.headers["Cache-Control"] = "no-store"
            response.headers["Pragma"] = "no-cache"
        return response


class InMemoryRateLimiter:
    """Sliding-window IP rate limiter for sensitive auth endpoints (no external Redis required)."""

    def __init__(self, max_requests: int = 20, window_seconds: int = 60) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._lock = threading.Lock()
        self._hits: Dict[str, Deque[float]] = defaultdict(deque)

    def is_allowed(self, key: str) -> tuple[bool, int]:
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            dq = self._hits[key]
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if len(dq) >= self.max_requests:
                retry_after = max(1, int(self.window_seconds - (now - dq[0])))
                return False, retry_after
            dq.append(now)
            return True, 0


auth_rate_limiter = InMemoryRateLimiter(max_requests=25, window_seconds=60)


class AuthRateLimitMiddleware(BaseHTTPMiddleware):
    """Rate-limit unauthenticated login/register attempts per client IP."""

    PROTECTED_PATHS = {"/api/auth/login", "/api/auth/register"}

    async def dispatch(self, request: Request, call_next):
        if request.method == "POST" and request.url.path in self.PROTECTED_PATHS:
            client_ip = request.client.host if request.client else "unknown"
            key = f"{client_ip}:{request.url.path}"
            allowed, retry_after = auth_rate_limiter.is_allowed(key)
            if not allowed:
                return JSONResponse(
                    status_code=429,
                    content={"detail": f"Too many authentication attempts. Retry in {retry_after}s."},
                    headers={"Retry-After": str(retry_after)},
                )
        return await call_next(request)
