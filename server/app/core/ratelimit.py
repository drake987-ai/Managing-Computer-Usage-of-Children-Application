"""In-memory sliding-window rate limiter keyed by client IP (F5-1).

Enough for a single-process lab server (ARCHITECTURE §security). The clock is injectable
so tests do not sleep. Use one limiter instance per protected action (e.g. login).
"""

from __future__ import annotations

import math
import threading
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass

from fastapi import HTTPException, Request, status

LOGIN_LIMIT = 10
LOGIN_WINDOW_SECONDS = 60.0
SENSITIVE_LIMIT = 10
SENSITIVE_WINDOW_SECONDS = 60.0


@dataclass(frozen=True)
class RateDecision:
    allowed: bool
    retry_after: int = 0  # whole seconds until the next hit would be allowed


class RateLimiter:
    def __init__(
        self,
        limit: int,
        window_seconds: float,
        clock: Callable[[], float] = time.monotonic,
        max_keys: int = 10_000,
    ) -> None:
        if limit < 1 or window_seconds <= 0:
            raise ValueError("limit >= 1 và window_seconds > 0")
        self.limit = limit
        self.window = window_seconds
        self._clock = clock
        self._max_keys = max_keys
        self._hits: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def hit(self, key: str) -> RateDecision:
        """Record one attempt for ``key``; refused attempts are not recorded."""
        now = self._clock()
        with self._lock:
            hits = self._hits.get(key)
            if hits is None:
                if len(self._hits) >= self._max_keys:
                    self._prune(now)
                hits = self._hits[key] = deque()
            while hits and hits[0] <= now - self.window:
                hits.popleft()
            if len(hits) >= self.limit:
                retry = math.ceil(hits[0] + self.window - now)
                return RateDecision(False, max(retry, 1))
            hits.append(now)
            return RateDecision(True)

    def reset(self, key: str | None = None) -> None:
        with self._lock:
            if key is None:
                self._hits.clear()
            else:
                self._hits.pop(key, None)

    def _prune(self, now: float) -> None:
        stale = [k for k, d in self._hits.items() if not d or d[-1] <= now - self.window]
        for k in stale:
            del self._hits[k]


def client_ip(request: Request) -> str:
    """Peer address. X-Forwarded-For is deliberately ignored (no trusted proxy in the lab)."""
    return request.client.host if request.client else "unknown"


login_limiter = RateLimiter(LOGIN_LIMIT, LOGIN_WINDOW_SECONDS)
sensitive_limiter = RateLimiter(SENSITIVE_LIMIT, SENSITIVE_WINDOW_SECONDS)


def rate_limit(limiter: RateLimiter) -> Callable[[Request], None]:
    """FastAPI dependency factory: 429 + Retry-After when ``limiter`` refuses the client IP."""

    def dependency(request: Request) -> None:
        decision = limiter.hit(client_ip(request))
        if not decision.allowed:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Thử quá nhiều lần. Vui lòng đợi một lát rồi thử lại.",
                headers={"Retry-After": str(decision.retry_after)},
            )

    return dependency
