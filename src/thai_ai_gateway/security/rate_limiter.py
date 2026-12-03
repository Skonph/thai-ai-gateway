"""
Sliding-window RPM rate limiter supporting Thailand CCA Section 11 (Spam & Flooding prevention).
Uses thread-safe in-memory deques in single-node mode; interface matches Redis sorted-set ops.
"""

import threading
import time
from collections import defaultdict, deque
from typing import Deque, Dict, Tuple


class SlidingWindowRateLimiter:
    def __init__(self, window_seconds: int = 60):
        self.window_seconds = window_seconds
        self._lock = threading.Lock()
        self._buckets: Dict[str, Deque[float]] = defaultdict(deque)

    def check_and_consume(self, key: str, limit: int) -> Tuple[bool, int]:
        """Returns (allowed, current_count_in_window)."""
        if limit <= 0:
            return False, 0
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            q = self._buckets[key]
            while q and q[0] <= cutoff:
                q.popleft()
            if len(q) >= limit:
                return False, len(q)
            q.append(now)
            return True, len(q)
