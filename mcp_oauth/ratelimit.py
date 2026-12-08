"""A small in-memory sliding-window rate limit for /register and /token.

Per process (each uvicorn worker counts on its own), keyed by client IP. Behind nginx, run
uvicorn with --proxy-headers --forwarded-allow-ips=<nginx> so the key is the real client
address; otherwise every request shares nginx's address and the limit becomes global, which
still caps abuse.
"""

from __future__ import annotations

import json
import time
from collections import deque

from starlette.types import ASGIApp, Receive, Scope, Send

MAX_KEYS = 10_000


class RateLimiter:
    def __init__(self, limit: int, window_seconds: int) -> None:
        self.limit = limit
        self.window = window_seconds
        self._hits: dict[str, deque[float]] = {}

    def hit(self, key: str) -> float | None:
        """Count a request. Returns None if allowed, else seconds until the next one is."""
        now = time.monotonic()
        if len(self._hits) > MAX_KEYS:
            self._prune(now)
        hits = self._hits.setdefault(key, deque())
        while hits and hits[0] <= now - self.window:
            hits.popleft()
        if len(hits) >= self.limit:
            return max(1.0, hits[0] + self.window - now)
        hits.append(now)
        return None

    def reset(self) -> None:
        self._hits.clear()

    def _prune(self, now: float) -> None:
        for key in [k for k, v in self._hits.items() if not v or v[-1] <= now - self.window]:
            del self._hits[key]


class RateLimitMiddleware:
    """ASGI wrapper answering 429 (JSON, with Retry-After) once the limiter says no.

    OPTIONS (CORS preflight) requests are not counted.
    """

    def __init__(self, app: ASGIApp, limiter: RateLimiter) -> None:
        self.app = app
        self.limiter = limiter

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope.get("method") == "OPTIONS":
            await self.app(scope, receive, send)
            return
        client = scope.get("client")
        retry = self.limiter.hit(client[0] if client else "unknown")
        if retry is None:
            await self.app(scope, receive, send)
            return
        body = json.dumps({"error": "too_many_requests", "error_description": "rate limit exceeded"}).encode()
        await send(
            {
                "type": "http.response.start",
                "status": 429,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode()),
                    (b"retry-after", str(int(retry + 0.999)).encode()),
                    (b"cache-control", b"no-store"),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body})
