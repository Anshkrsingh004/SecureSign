"""A small in-process fixed-window rate limiter, exposed as a dependency.

Keyed by ``scope:client_ip``, each key gets ``limit`` requests per
``window`` seconds; the ``limit + 1``-th within a window gets a ``429`` with a
``Retry-After`` header.

This is deliberately dependency-free and in-memory. On Cloud Run that means it
limits *per instance*, not globally — a useful basic guard against bursts and
brute-force, but not a distributed quota (that would need a shared store such as
Redis). It's documented as such rather than pretending otherwise.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable

from fastapi import HTTPException, Request, status

from app.config import Settings, get_settings


class FixedWindowRateLimiter:
    """Thread-safe fixed-window counter keyed by an arbitrary string."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        # key -> (count_in_window, window_start_monotonic)
        self._hits: dict[str, tuple[int, float]] = {}

    def hit(self, key: str, *, limit: int, window: float) -> tuple[bool, float]:
        """Register a hit for ``key``. Returns ``(allowed, retry_after_seconds)``."""
        now = time.monotonic()
        with self._lock:
            count, start = self._hits.get(key, (0, now))
            if now - start >= window:  # window elapsed → reset
                count, start = 0, now
            count += 1
            self._hits[key] = (count, start)
        if count <= limit:
            return True, 0.0
        return False, max(0.0, window - (now - start))

    def clear(self) -> None:
        """Forget all recorded hits (used to isolate tests)."""
        with self._lock:
            self._hits.clear()


#: Process-wide limiter instance shared by all rate-limited routes.
limiter = FixedWindowRateLimiter()


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def rate_limit(scope: str, limit_getter: Callable[[Settings], int]):
    """Build a dependency that enforces a per-IP limit for ``scope``.

    ``limit_getter`` reads the limit off :class:`Settings` *per request*, so a
    test can monkeypatch the setting and have it take effect immediately.
    """

    def dependency(request: Request) -> None:
        settings = get_settings()
        if not settings.rate_limit_enabled:
            return
        limit = limit_getter(settings)
        window = settings.rate_limit_window_seconds
        allowed, retry_after = limiter.hit(
            f"{scope}:{_client_ip(request)}", limit=limit, window=window
        )
        if not allowed:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Rate limit exceeded. Please slow down and try again shortly.",
                headers={"Retry-After": str(int(retry_after) + 1)},
            )

    return dependency
