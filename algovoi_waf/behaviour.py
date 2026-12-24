"""Per-actor behavioural detection: the stateful half of agentic-attack resistance.

Every published analysis of ARTEX says the same thing: on a per-request basis
its traffic is indistinguishable from a human's (F5 Labs, Microsoft Threat
Intelligence, CERT-EU, FBI FLASH 2026-11-13).  What identifies it is behaviour:
a burst of requests in a short window, enumeration of methods and routes, a high
refusal ratio while the agent probes the response oracle for what is allowed,
and an immediate change of tactic after each block.

The stateless screens in :mod:`algovoi_waf.attack` and :mod:`algovoi_waf.gate`
stop the first wave.  This tracker is what stops the adaptation: it keeps a
sliding window per caller, scores the window on three independent signals, and
escalates a repeat offender from a temporary scan block to a longer actor
block.  A single hostile request never trips it, so ordinary traffic that
occasionally triggers a rule is not locked out — the ratio and burst signals
require sustained behaviour.

Design notes:

* **Keyed on the authenticated principal**, not on the source address.  Address
  rotation is ARTEX's cheapest evasion (residential proxies, TOR), and the
  deployment model here already has an auth proxy naming the caller.  Pass the
  fingerprint instead of the principal when the WAF runs in front of an
  unauthenticated surface.
* **Every decision is an event**, including rate-limit refusals that never
  reach the gate, because a raw flood is itself the burst signal.
* **Inject the clock.**  ``now`` is a parameter throughout, so the timing
  behaviour is pinned deterministically by tests rather than by sleeping.
"""

from __future__ import annotations

import threading
import time
from collections import deque
from dataclasses import dataclass, field

SCAN_DETECTED = "REJECT_SCAN_DETECTED"
ACTOR_BLOCKED = "REJECT_ACTOR_BLOCKED"

BEHAVIOUR_CODES: tuple[str, ...] = (SCAN_DETECTED, ACTOR_BLOCKED)

# Reject codes that mean "the caller was probing the surface", used for the
# enumeration signal: an unknown method, a malformed envelope, or a task it
# does not own.
_PROBE_CODES: frozenset[str] = frozenset({
    "REJECT_UNKNOWN_METHOD",
    "REJECT_SCHEMA",
    "REJECT_TENANCY",
})


@dataclass(frozen=True)
class BehaviourPolicy:
    """Thresholds for :class:`ActorRiskTracker`.

    Defaults are sized for the WAF's own default budget (60-token bucket,
    1 token/s refill): a caller behaving inside that budget cannot reach the
    burst floor, so the tracker only binds a caller that is deliberately
    pushing past it.
    """

    window_seconds: float = 60.0
    burst_threshold: int = 120          # events in the window that count as a flood
    enumeration_threshold: int = 6      # distinct rejected methods in the window
    reject_ratio: float = 0.6           # refused / total, once min_events is met
    min_events: int = 12                # ratio signal needs a baseline
    block_seconds: float = 60.0         # first block
    max_block_seconds: float = 900.0    # ceiling on the doubling
    strike_reset_seconds: float = 600.0  # clean gap that forgives a strike


@dataclass
class _Event:
    ts: float
    method: str
    rejected: bool
    code: str | None


@dataclass
class _Actor:
    events: deque[_Event] = field(default_factory=deque)
    strikes: int = 0
    last_strike: float = 0.0
    blocked_until: float = 0.0
    block_code: str = ""
    last_seen: float = 0.0


class ActorRiskTracker:
    """Thread-safe sliding-window risk tracker, one window per actor."""

    # Amortised sweep of idle actors, mirroring RateLimiter._EVICT_EVERY.
    _EVICT_EVERY = 256
    # Doubling is capped so a long-running offender cannot overflow the shift.
    _MAX_STRIKE_SHIFT = 8

    def __init__(self, policy: BehaviourPolicy | None = None) -> None:
        self.policy = policy if policy is not None else BehaviourPolicy()
        self._lock = threading.Lock()
        self._actors: dict[str, _Actor] = {}
        self._ops = 0

    # ── Hot path ──────────────────────────────────────────────────────

    def check(self, actor: str, now: float | None = None) -> tuple[str, str] | None:
        """Return ``(reject_code, detail)`` when *actor* is currently blocked."""
        moment = time.monotonic() if now is None else now
        with self._lock:
            state = self._actors.get(actor)
            if state is None or state.blocked_until <= moment:
                return None
            remaining = state.blocked_until - moment
            return (state.block_code,
                    f"actor '{actor}' blocked, {remaining:.0f}s remaining")

    def observe(self, actor: str, method: str, *, rejected: bool,
                code: str | None = None,
                now: float | None = None) -> tuple[str, str] | None:
        """Record one decision and return the escalation it triggered, if any.

        The escalation applies to *subsequent* requests: the request that
        crossed the threshold is answered with its own reject code, which is
        the more useful signal for the caller and the log.
        """
        moment = time.monotonic() if now is None else now
        with self._lock:
            state = self._actors.setdefault(actor, _Actor())
            state.last_seen = moment
            self._prune(state, moment)
            # Bounded: the method is attacker-supplied text kept for the window.
            state.events.append(_Event(moment, str(method)[:128], bool(rejected), code))

            reason = self._score(state)
            if reason is None:
                self._maybe_evict(moment)
                return None

            strikes = 1
            # Keyed on the strike count, not on the timestamp: an injected
            # monotonic clock can legitimately be 0.0, and a falsy last_strike
            # would silently forgive every strike that started at zero.
            if state.strikes and (moment - state.last_strike) <= self.policy.strike_reset_seconds:
                strikes = min(state.strikes + 1, self._MAX_STRIKE_SHIFT)
            span = min(self.policy.block_seconds * (2 ** (strikes - 1)),
                       self.policy.max_block_seconds)
            state.strikes = strikes
            state.last_strike = moment
            state.blocked_until = moment + span
            state.block_code = SCAN_DETECTED if strikes == 1 else ACTOR_BLOCKED
            state.events.clear()
            self._maybe_evict(moment)
            return (state.block_code,
                    f"{reason}; blocked {span:.0f}s (strike {strikes})")

    def stats(self, actor: str, now: float | None = None) -> dict[str, object]:
        """Operator-facing view of one actor's window (no side effects)."""
        moment = time.monotonic() if now is None else now
        with self._lock:
            state = self._actors.get(actor)
            if state is None:
                return {"events": 0, "rejected": 0, "distinct_rejected_methods": 0,
                        "strikes": 0, "blocked_for": 0.0}
            self._prune(state, moment)
            events = list(state.events)
            rejected = [e for e in events if e.rejected]
            return {
                "events": len(events),
                "rejected": len(rejected),
                "distinct_rejected_methods": len({
                    e.method for e in rejected if (e.code or "") in _PROBE_CODES
                }),
                "strikes": state.strikes,
                "blocked_for": max(0.0, state.blocked_until - moment),
            }

    # ── Internals (call with the lock held) ──────────────────────────

    def _prune(self, state: _Actor, now: float) -> None:
        cutoff = now - self.policy.window_seconds
        events = state.events
        while events and events[0].ts < cutoff:
            events.popleft()

    def _score(self, state: _Actor) -> str | None:
        """Return the reason the window is hostile, or None."""
        policy = self.policy
        events = state.events
        total = len(events)
        if total >= policy.burst_threshold:
            return f"burst: {total} requests in {policy.window_seconds:.0f}s"

        rejected = [e for e in events if e.rejected]
        if total >= policy.min_events and rejected:
            ratio = len(rejected) / total
            if ratio >= policy.reject_ratio:
                return f"reject ratio: {len(rejected)}/{total} refused"

        distinct = {e.method for e in rejected if (e.code or "") in _PROBE_CODES}
        if len(distinct) >= policy.enumeration_threshold:
            return f"enumeration: {len(distinct)} distinct rejected methods"
        return None

    def _maybe_evict(self, now: float) -> None:
        self._ops += 1
        if self._ops % self._EVICT_EVERY:
            return
        horizon = max(self.policy.window_seconds,
                      self.policy.strike_reset_seconds,
                      self.policy.max_block_seconds)
        stale = [a for a, state in self._actors.items()
                 if now - state.last_seen > horizon and state.blocked_until <= now]
        for actor in stale:
            del self._actors[actor]

    def __len__(self) -> int:
        with self._lock:
            return len(self._actors)
