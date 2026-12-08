"""
In-memory sliding-window rate limiter for authentication & sensitive API endpoints.

Fail-closed/deterministic behavior without requiring Redis; optional Redis upgrades
can swap behind the same interface in multi-worker deployments.
"""
from __future__ import annotations

import threading
import time
from collections import defaultdict, deque
from typing import Deque, Dict, Tuple


class SlidingWindowRateLimiter:
    """Thread-safe sliding window counter keyed by `(bucket, identity)`."""

    def __init__(self) -> None:
        self._events: Dict[Tuple[str, str], Deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def check_and_record(
        self,
        bucket: str,
        identity: str,
        *,
        limit: int,
        window_secs: int,
        record: bool = True,
    ) -> Tuple[bool, int]:
        """
        Evaluate whether `identity` in `bucket` is within `limit` per `window_secs`.
        Returns `(allowed, retry_after_secs)`.
        """
        now = time.monotonic()
        cutoff = now - max(1, window_secs)
        key = (bucket, identity or "unknown")

        with self._lock:
            q = self._events[key]
            while q and q[0] <= cutoff:
                q.popleft()

            if len(q) >= limit:
                oldest = q[0]
                retry_after = max(1, int(window_secs - (now - oldest)) + 1)
                return False, retry_after

            if record:
                q.append(now)
            return True, 0

    def is_limited(
        self,
        bucket: str,
        identity: str,
        *,
        limit: int,
        window_secs: int,
    ) -> Tuple[bool, int]:
        """Check whether limit is already reached without consuming a slot."""
        allowed, retry_after = self.check_and_record(
            bucket,
            identity,
            limit=limit,
            window_secs=window_secs,
            record=False,
        )
        return (not allowed), retry_after

    def record_event(self, bucket: str, identity: str, *, window_secs: int) -> None:
        """Record an event (e.g. failed login / invalid API key attempt)."""
        now = time.monotonic()
        cutoff = now - max(1, window_secs)
        key = (bucket, identity or "unknown")
        with self._lock:
            q = self._events[key]
            while q and q[0] <= cutoff:
                q.popleft()
            q.append(now)

    def reset(self, bucket: str | None = None, identity: str | None = None) -> None:
        """Clear recorded windows (all, by bucket, or by `(bucket, identity)`)."""
        with self._lock:
            if bucket is None:
                self._events.clear()
            elif identity is None:
                for k in list(self._events.keys()):
                    if k[0] == bucket:
                        del self._events[k]
            else:
                self._events.pop((bucket, identity), None)


auth_rate_limiter = SlidingWindowRateLimiter()
