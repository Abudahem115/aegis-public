"""Bounded, thread-safe replay guard for authenticated GitHub deliveries."""

from __future__ import annotations

import threading
import time
import uuid
from collections import OrderedDict
from collections.abc import Callable


class WebhookReplayGuard:
    """Accept each canonical delivery UUID once within a bounded time window."""

    def __init__(
        self,
        *,
        ttl_seconds: float = 24 * 60 * 60,
        max_entries: int = 100_000,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be positive")
        if max_entries <= 0:
            raise ValueError("max_entries must be positive")
        self._ttl_seconds = ttl_seconds
        self._max_entries = max_entries
        self._clock = clock
        self._seen: OrderedDict[str, float] = OrderedDict()
        self._lock = threading.Lock()

    def accept(self, delivery_id: str) -> bool:
        """Return True once for a canonical UUID, then False until it expires."""

        try:
            normalized = str(uuid.UUID(delivery_id))
        except (AttributeError, ValueError):
            return False
        if delivery_id != normalized:
            return False

        now = self._clock()
        cutoff = now - self._ttl_seconds
        with self._lock:
            while self._seen:
                oldest_id, oldest_time = next(iter(self._seen.items()))
                if oldest_time > cutoff:
                    break
                del self._seen[oldest_id]
            if normalized in self._seen:
                return False
            self._seen[normalized] = now
            while len(self._seen) > self._max_entries:
                self._seen.popitem(last=False)
        return True
