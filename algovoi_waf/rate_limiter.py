"""Token-bucket rate limiter per caller identity."""

from __future__ import annotations

import threading
import time


class RateLimiter:
    """Thread-safe token-bucket rate limiter keyed by caller identity.

    ``max_tokens`` burst capacity.  ``refill_rate`` tokens added per second.
    ``bucket_ttl`` seconds before an idle bucket is dropped.
    """

    def __init__(self,
                 max_tokens: int = 60,
                 refill_rate: float = 1.0,
                 bucket_ttl: int = 600) -> None:
        self._max = float(max_tokens)
        self._rate = refill_rate
        self._bucket_ttl = bucket_ttl
        self._lock = threading.Lock()
        self._buckets: dict[str, tuple[float, float]] = {}
        #                          (tokens, last_refill)
        self._ops = 0

    # Sweep idle buckets once per this many admitted requests, not every one —
    # keeps the hot path O(1) instead of O(n-callers).
    _EVICT_EVERY = 256

    def consume(self, caller: str, tokens: float = 1.0) -> bool:
        """Return True if *caller* is allowed to consume *tokens*.

        False means rate limit exceeded.  True decrements the bucket.
        """
        now = time.monotonic()
        with self._lock:
            bucket = self._buckets.get(caller)
            if bucket is None:
                # New caller — full bucket
                self._buckets[caller] = (self._max - tokens, now)
                self._maybe_evict(now)
                return True

            current, last = bucket
            # Refill
            elapsed = now - last
            current = min(self._max, current + elapsed * self._rate)

            if current < tokens:
                self._buckets[caller] = (current, now)
                return False

            self._buckets[caller] = (current - tokens, now)
            self._maybe_evict(now)
            return True

    def _maybe_evict(self, now: float) -> None:
        """Amortised idle-bucket sweep — must hold self._lock."""
        self._ops += 1
        if self._ops % self._EVICT_EVERY:
            return
        stale = [
            c for c, (_, last) in self._buckets.items()
            if now - last > self._bucket_ttl
        ]
        for c in stale:
            del self._buckets[c]

    def __len__(self) -> int:
        with self._lock:
            return len(self._buckets)
