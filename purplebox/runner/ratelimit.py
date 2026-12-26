"""A global rate cap for the runner's outgoing traffic (FR-RUN-2, NFR-SAFE-4).

Default 10 requests per second, hard maximum 50 -- configuration cannot raise it past the hard max.
One limiter is shared by the whole runner process, so the cap is global across concurrent tool calls.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Awaitable, Callable

DEFAULT_RPS = 10.0
HARD_MAX_RPS = 50.0


class AsyncRateLimiter:
    def __init__(
        self,
        rps: float = DEFAULT_RPS,
        *,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ) -> None:
        self.rps = max(0.001, min(float(rps), HARD_MAX_RPS))  # the hard max cannot be exceeded
        self._interval = 1.0 / self.rps
        self._next = 0.0
        self._lock = asyncio.Lock()
        self._clock = clock
        self._sleep = sleep

    async def acquire(self) -> None:
        """Wait until this process may send the next request, pacing sends to at most rps per second."""
        async with self._lock:  # reserve a slot atomically so concurrent callers are staggered
            now = self._clock()
            start = max(now, self._next)
            self._next = start + self._interval
            wait = start - now
        if wait > 0:
            await self._sleep(wait)
