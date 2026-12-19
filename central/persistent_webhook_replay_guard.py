"""Durable replay guard for authenticated GitHub webhook delivery IDs."""

from __future__ import annotations

import sqlite3
import threading
import time
import uuid
from collections.abc import Callable
from pathlib import Path


class PersistentWebhookReplayGuard:
    """Atomically retain accepted delivery UUIDs across server restarts."""

    def __init__(
        self,
        database_path: Path,
        *,
        ttl_seconds: float = 24 * 60 * 60,
        max_entries: int = 100_000,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be positive")
        if max_entries <= 0:
            raise ValueError("max_entries must be positive")
        database_path.parent.mkdir(parents=True, exist_ok=True)
        self._database_path = database_path
        self._ttl_seconds = ttl_seconds
        self._max_entries = max_entries
        self._clock = clock
        self._lock = threading.Lock()
        connection = sqlite3.connect(self._database_path)
        try:
            connection.execute(
                "CREATE TABLE IF NOT EXISTS deliveries "
                "(delivery_id TEXT PRIMARY KEY, accepted_at REAL NOT NULL)"
            )
            connection.commit()
        finally:
            connection.close()

    def accept(self, delivery_id: str) -> bool:
        """Atomically accept a canonical UUID once inside the retention window."""

        try:
            normalized = str(uuid.UUID(delivery_id))
        except (AttributeError, ValueError):
            return False
        if delivery_id != normalized:
            return False
        now = self._clock()
        with self._lock:
            connection = sqlite3.connect(self._database_path)
            try:
                connection.execute("BEGIN IMMEDIATE")
                connection.execute(
                    "DELETE FROM deliveries WHERE accepted_at <= ?",
                    (now - self._ttl_seconds,),
                )
                connection.execute(
                    "INSERT INTO deliveries(delivery_id, accepted_at) VALUES (?, ?)",
                    (normalized, now),
                )
            except sqlite3.IntegrityError:
                connection.rollback()
                return False
            else:
                connection.execute(
                    "DELETE FROM deliveries WHERE delivery_id IN ("
                    "SELECT delivery_id FROM deliveries ORDER BY accepted_at ASC, delivery_id ASC "
                    "LIMIT MAX((SELECT COUNT(*) FROM deliveries) - ?, 0))",
                    (self._max_entries,),
                )
                connection.commit()
            finally:
                connection.close()
        return True
