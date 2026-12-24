"""Ephemeral task-ownership store for the A2A tenancy check.

Task→caller mappings are in-memory only, bounded by TTL.  Restarting the
firewall clears the store and the firewall fails closed (rejects until
tasks are re-registered via tasks/send).

Every reading and mutating method holds the same single ``threading.Lock``
across the whole check-and-act, closing the TOCTOU race (a2a-go #357): an
expiry check and the delete/read it guards are never split between callers.
"""

from __future__ import annotations

import threading
import time
from collections import OrderedDict
from typing import Optional


class TaskStore:
    """Thread-safe, TTL-bound mapping of task_id → caller_identity.

    ``max_entries`` caps the store; oldest entries are evicted first.
    ``default_ttl`` (seconds) is the lifetime of each entry after creation.
    """

    def __init__(self, max_entries: int = 10_000, default_ttl: int = 3600) -> None:
        self._max = max_entries
        self._ttl = default_ttl
        self._lock = threading.Lock()
        self._data: OrderedDict[str, tuple[str, float]] = OrderedDict()
        #               task_id → (caller, expires_at)

    def _evict_expired(self) -> None:
        """Must be called inside self._lock."""
        now = time.monotonic()
        expired = [tid for tid, (_, expires) in self._data.items() if expires < now]
        for tid in expired:
            del self._data[tid]

    def register(self, task_id: str, caller: str, ttl: float | None = None) -> None:
        """Record that *caller* owns *task_id*.

        If the task_id already exists its TTL is extended (re-registration).
        """
        with self._lock:
            self._evict_expired()
            expires = time.monotonic() + (ttl if ttl is not None else self._ttl)
            # Move to end (most-recent) if already present
            self._data.pop(task_id, None)
            self._data[task_id] = (caller, expires)
            # Evict oldest if over cap
            while len(self._data) > self._max:
                self._data.popitem(last=False)

    def check(self, task_id: str, caller: str) -> bool:
        """Return True if *caller* owns *task_id*.

        Masking: returns False for unknown tasks as well as mismatched callers
        (never leaks existence).
        """
        with self._lock:
            self._evict_expired()
            entry = self._data.get(task_id)
            if entry is None:
                return False
            owner, expires = entry
            if expires < time.monotonic():
                del self._data[task_id]
                return False
            return owner == caller

    def claim(self, task_id: str, caller: str, ttl: float | None = None) -> bool:
        """Register *task_id* to *caller* only if nobody owns it yet.

        Returns True when *caller* owns it afterwards — either because the
        claim succeeded, or because it already owned it.  Atomic under the same
        lock as :meth:`check`, so two callers claiming one id in the same
        instant cannot both win, and neither can steal an id already owned.
        """
        with self._lock:
            self._evict_expired()
            entry = self._data.get(task_id)
            if entry is not None:
                owner, expires = entry
                if expires >= time.monotonic():
                    if owner != caller:
                        return False
                    # The owner re-claiming refreshes the TTL and recency, which
                    # is what register() used to do — without ever transferring
                    # an object to a different principal.
                    self._data.pop(task_id, None)
                    self._data[task_id] = (
                        caller,
                        time.monotonic() + (ttl if ttl is not None else self._ttl),
                    )
                    return True
                del self._data[task_id]
            expires = time.monotonic() + (ttl if ttl is not None else self._ttl)
            self._data[task_id] = (caller, expires)
            while len(self._data) > self._max:
                self._data.popitem(last=False)
            return True

    def revoke(self, task_id: str) -> None:
        """Remove a task from the store (on task completion/cancellation)."""
        with self._lock:
            self._data.pop(task_id, None)

    def __len__(self) -> int:
        with self._lock:
            self._evict_expired()
            return len(self._data)
