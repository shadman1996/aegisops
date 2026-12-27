from __future__ import annotations

import asyncio
import threading
from datetime import datetime, timezone
from typing import Any


class RealtimeEventBus:
    """Thread-safe pub/sub event bus broadcasting live SIEM, IDS, and SOAR events over WebSockets."""

    def __init__(self, max_queue_size: int = 128) -> None:
        self._lock = threading.RLock()
        self._subscribers: set[asyncio.Queue[dict[str, Any]]] = set()
        self._loop: asyncio.AbstractEventLoop | None = None
        self._max_queue_size = max_queue_size

    def set_loop(self, loop: asyncio.AbstractEventLoop) -> None:
        with self._lock:
            self._loop = loop

    def subscribe(self) -> asyncio.Queue[dict[str, Any]]:
        q: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=self._max_queue_size)
        with self._lock:
            self._subscribers.add(q)
        return q

    def unsubscribe(self, q: asyncio.Queue[dict[str, Any]]) -> None:
        with self._lock:
            self._subscribers.discard(q)

    def _enqueue_nowait(self, q: asyncio.Queue[dict[str, Any]], message: dict[str, Any]) -> None:
        if q.full():
            try:
                q.get_nowait()
            except asyncio.QueueEmpty:
                pass
        try:
            q.put_nowait(message)
        except asyncio.QueueFull:
            pass

    def publish(self, channel: str, payload: dict[str, Any]) -> None:
        message = {
            "type": "event",
            "channel": channel,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "data": payload,
        }
        with self._lock:
            subs = list(self._subscribers)
            loop = self._loop

        if not subs:
            return

        if loop is not None and not loop.is_closed():
            for q in subs:
                try:
                    loop.call_soon_threadsafe(self._enqueue_nowait, q, message)
                except RuntimeError:
                    pass
        else:
            for q in subs:
                self._enqueue_nowait(q, message)


event_bus = RealtimeEventBus()
