"""Per-caller in-flight concurrency limiter.

Rate limiting bounds requests-per-second; this bounds *simultaneous* in-flight
requests per caller — the defence against a single caller opening many slow
concurrent tasks to exhaust the agent (OWASP API4:2023 Unrestricted Resource
Consumption).  Emits ``REJECT_OVER_CONCURRENT`` when a caller is at its cap.

Use as a context manager so the slot is always released, even on error::

    with limiter.slot(caller) as admitted:
        if not admitted:
            return reject("REJECT_OVER_CONCURRENT")
        ...  # forward to agent
"""

from __future__ import annotations

import threading
from contextlib import contextmanager
from typing import Iterator


class ConcurrencyLimiter:
    """Thread-safe cap on simultaneous in-flight requests per caller.

    ``max_in_flight`` is the per-caller ceiling.  Counters are dropped when they
    return to zero, so idle callers cost nothing.
    """

    def __init__(self, max_in_flight: int = 8) -> None:
        self._max = max_in_flight
        self._lock = threading.Lock()
        self._in_flight: dict[str, int] = {}

    def _try_acquire(self, caller: str) -> bool:
        with self._lock:
            current = self._in_flight.get(caller, 0)
            if current >= self._max:
                return False
            self._in_flight[caller] = current + 1
            return True

    def _release(self, caller: str) -> None:
        with self._lock:
            current = self._in_flight.get(caller, 0)
            if current <= 1:
                self._in_flight.pop(caller, None)
            else:
                self._in_flight[caller] = current - 1

    @contextmanager
    def slot(self, caller: str) -> Iterator[bool]:
        """Acquire a slot for *caller*.

        Yields True if admitted (and releases on exit), False if the caller is
        already at its cap (nothing to release).
        """
        admitted = self._try_acquire(caller)
        try:
            yield admitted
        finally:
            if admitted:
                self._release(caller)

    def in_flight(self, caller: str) -> int:
        with self._lock:
            return self._in_flight.get(caller, 0)
