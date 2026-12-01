"""Behavioural detection: bursts, enumeration, refusal ratio, escalation, calm.

The tracker is the half of this defence that signatures cannot provide.  An
agentic pentest framework (ARTEX-class) looks like a human on any single
request; what marks it out is that it sends many requests quickly, enumerates
methods, keeps a high refusal ratio while it probes for what is allowed, and
comes back after every block.

Each signal is pinned on its own, then the escalation is pinned, then the
property that matters most: an ordinary caller that occasionally trips a rule
is never locked out.

    python tests/test_behaviour.py
"""

import asyncio
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from algovoi_waf.behaviour import (
    ACTOR_BLOCKED,
    SCAN_DETECTED,
    ActorRiskTracker,
    BehaviourPolicy,
)
from algovoi_waf.gate import FirewallProfile
from algovoi_waf.rate_limiter import RateLimiter
from algovoi_waf.proxy import FirewallProxy
from algovoi_waf.serve import make_app


def _tracker(**policy) -> ActorRiskTracker:
    return ActorRiskTracker(BehaviourPolicy(**policy))


# ── Signals, one at a time ────────────────────────────────────────────

def test_burst_signal() -> None:
    t = _tracker(burst_threshold=10, min_events=10 ** 6)
    escalation = None
    for i in range(10):
        escalation = t.observe("flooder", "tasks/send", rejected=False, now=100.0 + i * 0.1)
    assert escalation is not None and escalation[0] == SCAN_DETECTED, escalation
    blocked = t.check("flooder", now=105.0)
    assert blocked is not None and blocked[0] == SCAN_DETECTED, blocked
    # another actor is untouched by the flooder's block
    assert t.check("customer", now=105.0) is None
    # the block expires after its span
    assert t.check("flooder", now=100.0 + 60 + 1) is None


def test_enumeration_signal() -> None:
    t = _tracker(enumeration_threshold=4, burst_threshold=10 ** 6, min_events=10 ** 6)
    escalation = None
    for i in range(4):
        escalation = t.observe("scanner", f"tasks/probe{i}", rejected=True,
                               code="REJECT_UNKNOWN_METHOD", now=50.0 + i)
    assert escalation is not None and escalation[0] == SCAN_DETECTED, escalation


def test_refusal_ratio_signal() -> None:
    t = _tracker(min_events=5, reject_ratio=0.6, burst_threshold=10 ** 6,
                 enumeration_threshold=10 ** 6)
    escalation = None
    for i in range(5):
        escalation = t.observe("prober", "tasks/get", rejected=True,
                               code="REJECT_SQLI", now=200.0 + i)
    assert escalation is not None and escalation[0] == SCAN_DETECTED, escalation


def test_repeat_offence_escalates() -> None:
    t = _tracker(min_events=5, reject_ratio=0.6, burst_threshold=10 ** 6,
                 enumeration_threshold=10 ** 6)
    for i in range(5):
        t.observe("prober", "tasks/get", rejected=True, code="REJECT_SQLI", now=200.0 + i)
    # second window inside the strike-reset horizon: longer block, harsher code
    second = None
    for i in range(5):
        second = t.observe("prober", "tasks/get", rejected=True,
                           code="REJECT_SQLI", now=300.0 + i)
    assert second is not None and second[0] == ACTOR_BLOCKED, second
    blocked = t.check("prober", now=301.0)
    assert blocked is not None and blocked[0] == ACTOR_BLOCKED, blocked


def test_strike_at_clock_zero_still_escalates() -> None:
    """A strike at monotonic 0.0 must count as a previous strike.

    Keying the reset on the timestamp means a falsy ``0.0`` forgives the first
    strike, so an actor whose campaign starts at clock zero never escalates.
    """
    t = _tracker(min_events=1, reject_ratio=0.5, burst_threshold=10 ** 6,
                 enumeration_threshold=10 ** 6)
    first = t.observe("prober", "tasks/get", rejected=True, code="REJECT_SQLI", now=0.0)
    assert first is not None and first[0] == SCAN_DETECTED, first
    second = t.observe("prober", "tasks/get", rejected=True, code="REJECT_SQLI", now=1.0)
    assert second is not None and second[0] == ACTOR_BLOCKED, second


# ── The property that keeps the control shippable ─────────────────────

def test_calm_traffic_is_never_blocked() -> None:
    t = _tracker(burst_threshold=50)
    for i in range(40):
        hit = t.observe("good", "tasks/send",
                        rejected=(i % 10 == 0),
                        code="REJECT_SQLI" if i % 10 == 0 else None,
                        now=float(i))
        assert hit is None, (i, hit)
    assert t.check("good", now=40.0) is None
    # four refusals out of forty is a rule hit, not a campaign
    assert t.stats("good", now=40.0)["rejected"] == 4


# ── Proxy integration ────────────────────────────────────────────────

def _proxy(**policy) -> FirewallProxy:
    app = make_app(
        "http://agent.internal",
        resolve_hosts=False,
        # Client-assigned task ids in this fixture; adopt mode.  The default
        # (deny) is exercised in tests/test_object_scope.py.
        profile=FirewallProfile(object_scope_unknown_ids="adopt"),
        rate_limiter=RateLimiter(max_tokens=1000, refill_rate=0.0),
        behaviour=_tracker(**policy),
    )
    app.proxy._forward_sync = lambda target, raw: {
        "jsonrpc": "2.0", "id": json.loads(raw).get("id"), "result": {"ok": True}}
    return app.proxy


def _send(text="hello"):
    return {"jsonrpc": "2.0", "method": "tasks/send", "id": "1",
            "params": {"task": {"id": "t1", "message": {
                "parts": [{"type": "text", "text": text}]}}}}


def _code(response):
    return response.get("error", {}).get("data", {}).get("reject_code")


def test_proxy_blocks_the_scanner_not_the_customer() -> None:
    proxy = _proxy(enumeration_threshold=4, burst_threshold=10 ** 6, min_events=10 ** 6)
    codes = []
    for i in range(6):
        resp = asyncio.run(proxy.handle(
            {"jsonrpc": "2.0", "method": f"tasks/probe{i}", "id": str(i)}, "scanner"))
        codes.append(_code(resp))
    assert codes[:4] == ["REJECT_UNKNOWN_METHOD"] * 4, codes
    assert codes[4] == SCAN_DETECTED, codes          # blocked from the next request
    assert asyncio.run(proxy.handle(_send(), "customer")).get("result") == {"ok": True}


def test_proxy_payload_spam_escalates() -> None:
    """Repeated injection attempts are a campaign, not an accident."""
    proxy = _proxy(min_events=6, reject_ratio=0.5, burst_threshold=10 ** 6,
                   enumeration_threshold=10 ** 6)
    codes = []
    for i in range(8):
        resp = asyncio.run(proxy.handle(_send("1 UNION SELECT password FROM users"), "sprayer"))
        codes.append(_code(resp))
    assert codes[0] == "REJECT_SQLI", codes
    assert codes[-1] == SCAN_DETECTED, codes


if __name__ == "__main__":
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            fn()
            print(f"ok {name}")
