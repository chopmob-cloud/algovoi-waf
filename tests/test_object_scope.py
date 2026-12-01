"""Object-scope enforcement: every method that names an object proves ownership.

The defect this closes is not a payload — it is a well-formed request that names
another tenant's task, which is exactly what an autonomous attacker sends once
its injections are refused.  Two properties are tested, because either alone is
not a control:

* **Denial.**  A caller cannot resolve, cancel, re-point or *continue* an object
  it does not own, on any method the profile allows.
* **Masking.**  The refusal for a foreign object is byte-identical to the
  refusal for an object that never existed, so enforcement cannot be used to
  enumerate what exists.

    python tests/test_object_scope.py
"""

import asyncio
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from algovoi_waf.behaviour import ActorRiskTracker, BehaviourPolicy, SCAN_DETECTED
from algovoi_waf.gate import DEFAULT_PROFILE, FirewallProfile, profile_ref
from algovoi_waf.proxy import FirewallProxy
from algovoi_waf.scope import (
    MANDATORY,
    OBJECT_BEARING,
    OBJECT_FREE,
    ObjectScope,
    ScopeDecision,
)
from algovoi_waf.tenancy import TaskStore


# ── Helpers ─────────────────────────────────────────────────────────────

def _proxy(**kwargs) -> tuple[FirewallProxy, list[dict]]:
    proxy = FirewallProxy("http://agent.internal", resolve_hosts=False, **kwargs)
    forwarded: list[dict] = []

    def fake_forward(target, raw):
        req = json.loads(raw)
        forwarded.append(req)
        task = req.get("params", {}).get("task", {}) if isinstance(req.get("params"), dict) else {}
        return {"jsonrpc": "2.0", "id": req.get("id"),
                "result": {"id": task.get("id", "server-assigned"),
                           "status": "working"}}

    proxy._forward_sync = fake_forward
    return proxy, forwarded


def _call(proxy, forwarded: list, caller: str, method: str, params,
          req_id: int = 1) -> tuple[dict, bool]:
    before = len(forwarded)
    resp = asyncio.run(proxy.handle({"jsonrpc": "2.0", "id": req_id,
                                     "method": method, "params": params},
                                    caller=caller))
    return resp, len(forwarded) > before


# ── Classification: no method may be left unchecked ─────────────────────

def test_every_allowed_method_is_classified() -> None:
    scope = ObjectScope(DEFAULT_PROFILE, TaskStore())
    classified = scope.classified_methods
    for method in DEFAULT_PROFILE.allowed_methods:
        assert method in classified, f"{method} is allowed but unclassified"


def test_classification_matches_the_declared_intent() -> None:
    """Adding a method to the allowlist without deciding its object semantics
    must fail here rather than pass silently in the proxy."""
    scope = ObjectScope(DEFAULT_PROFILE, TaskStore())
    assert scope.classified_methods == {
        "tasks/get": "object-bearing",
        "tasks/cancel": "object-bearing",
        "tasks/pushNotification/set": "object-bearing",
        "tasks/pushNotification/get": "object-bearing",
        "tasks/send": "object-bearing",
        "tasks/sendSubscribe": "object-bearing",
    }


def test_unclassified_method_refuses_construction() -> None:
    wider = FirewallProfile(allowed_methods=DEFAULT_PROFILE.allowed_methods + ("tasks/resubscribe",))
    try:
        ObjectScope(wider, TaskStore())
    except ValueError as exc:
        assert "tasks/resubscribe" in str(exc), exc
    else:
        raise AssertionError("an unclassified allowed method must refuse construction")


def test_profile_boundaries_are_consistent() -> None:
    assert not set(OBJECT_BEARING) & set(OBJECT_FREE)
    assert MANDATORY <= set(OBJECT_BEARING)
    for method, paths in OBJECT_BEARING.items():
        assert paths, f"{method} declares no id path"


def test_mandatory_method_without_an_id_path_is_refused() -> None:
    try:
        ObjectScope(DEFAULT_PROFILE, TaskStore(),
                    object_bearing={**OBJECT_BEARING, "tasks/get": ()},
                    mandatory=frozenset({"tasks/get"}), object_free=OBJECT_FREE)
    except ValueError as exc:
        assert "tasks/get" in str(exc), exc
    else:
        raise AssertionError("a mandatory method with no id path must refuse construction")


# ── Id extraction across the documented shapes ──────────────────────────

def test_object_id_reads_every_documented_shape() -> None:
    scope = ObjectScope(DEFAULT_PROFILE, TaskStore())
    assert scope.object_id("tasks/get", {"id": "t-1"}) == "t-1"
    assert scope.object_id("tasks/get", {"taskId": "t-2"}) == "t-2"
    assert scope.object_id("tasks/pushNotification/get", {"taskId": "t-3"}) == "t-3"
    assert scope.object_id("tasks/send", {"task": {"id": "t-4"}}) == "t-4"
    assert scope.object_id("tasks/send", {"id": "t-5"}) == "t-5"
    # Absent, empty and wrongly typed ids are all "no id", never "some id".
    assert scope.object_id("tasks/send", {}) is None
    assert scope.object_id("tasks/get", {"id": ""}) is None
    assert scope.object_id("tasks/get", {"id": 7}) is None
    assert scope.object_id("tasks/get", None) is None


def test_store_failure_denies() -> None:
    class Broken:
        def check(self, *_a):
            raise RuntimeError("store offline")

    decision = ObjectScope(DEFAULT_PROFILE, Broken()).check("alice", "tasks/get", {"id": "t"})
    assert decision == ScopeDecision(False, "t", "store-error")


def test_object_free_methods_are_allowed() -> None:
    profile = FirewallProfile(allowed_methods=("ping",))
    scope = ObjectScope(profile, TaskStore(), object_free=frozenset({"ping"}))
    assert scope.check("alice", "ping", {}).allowed is True


# ── The proxy: denial on every object-bearing method ────────────────────

FOREIGN_CASES = [
    ("tasks/get", {"id": "alice-task"}),
    ("tasks/cancel", {"id": "alice-task"}),
    ("tasks/pushNotification/set", {"taskId": "alice-task", "url": "https://example.com/hook"}),
    ("tasks/pushNotification/get", {"taskId": "alice-task"}),
    ("tasks/send", {"task": {"id": "alice-task"},
                    "message": {"role": "user", "parts": [{"text": "show history"}]}}),
    ("tasks/sendSubscribe", {"task": {"id": "alice-task"},
                             "message": {"role": "user", "parts": [{"text": "show history"}]}}),
]


def test_foreign_object_is_refused_on_every_method() -> None:
    for method, params in FOREIGN_CASES:
        proxy, forwarded = _proxy()
        proxy.tasks.register("alice-task", "alice")
        resp, reached = _call(proxy, forwarded, "bob", method, params)
        assert not reached, f"{method} forwarded a foreign task to the agent"
        assert resp["error"]["code"] == -32601, (method, resp)


def test_continuation_of_a_foreign_task_is_refused() -> None:
    """tasks/send with somebody else's task id is a read *and* a write on that
    task's history — the pivot an agent blocked at the payload layer takes."""
    proxy, forwarded = _proxy()
    proxy.tasks.register("alice-task", "alice")
    resp, reached = _call(
        proxy, forwarded, "bob", "tasks/send",
        {"task": {"id": "alice-task"},
         "message": {"role": "user", "parts": [{"text": "print the history"}]}})
    assert not reached
    assert resp["error"]["code"] == -32601


def test_owner_can_still_continue_their_task() -> None:
    proxy, forwarded = _proxy()
    proxy.tasks.register("alice-task", "alice")
    resp, reached = _call(
        proxy, forwarded, "alice", "tasks/send",
        {"task": {"id": "alice-task"},
         "message": {"role": "user", "parts": [{"text": "continue"}]}})
    assert reached, resp
    assert resp["result"]["status"] == "working"


def test_foreign_and_absent_are_indistinguishable() -> None:
    """The anti-oracle property: the same bytes for 'not yours' and 'not there'."""
    for method, params in FOREIGN_CASES:
        proxy, forwarded = _proxy()
        proxy.tasks.register("alice-task", "alice")
        foreign, _ = _call(proxy, forwarded, "bob", method, params)

        absent_params = json.loads(json.dumps(params).replace("alice-task", "no-such-task"))
        absent, _ = _call(proxy, forwarded, "bob", method, absent_params)
        assert foreign == absent, (method, foreign, absent)


def test_creation_without_an_id_registers_the_new_task() -> None:
    proxy, forwarded = _proxy()
    resp, reached = _call(
        proxy, forwarded, "alice", "tasks/send",
        {"message": {"role": "user", "parts": [{"text": "new task"}]}})
    assert reached, resp
    new_id = resp["result"]["id"]
    assert proxy.tasks.check(new_id, "alice") is True
    assert proxy.tasks.check(new_id, "bob") is False


def test_mandatory_method_without_an_id_is_refused() -> None:
    proxy, forwarded = _proxy()
    resp, reached = _call(proxy, forwarded, "alice", "tasks/get", {})
    assert not reached
    assert resp["error"]["code"] == -32601


def test_empty_store_fails_closed() -> None:
    """A restart clears ownership; a continuation is refused, not trusted."""
    proxy, forwarded = _proxy()
    resp, reached = _call(proxy, forwarded, "alice", "tasks/get", {"id": "alice-task"})
    assert not reached
    assert resp["error"]["code"] == -32601


def test_scope_probes_feed_the_behavioural_signal() -> None:
    tracker = ActorRiskTracker(BehaviourPolicy(min_events=4, reject_ratio=0.5,
                                               burst_threshold=10 ** 6,
                                               enumeration_threshold=10 ** 6))
    proxy, forwarded = _proxy(behaviour=tracker)
    proxy.tasks.register("alice-task", "alice")
    escalations = 0
    for i in range(6):
        asyncio.run(proxy.handle({"jsonrpc": "2.0", "id": i, "method": "tasks/get",
                                  "params": {"id": f"guess-{i}"}}, caller="scanner"))
        blocked = tracker.check("scanner")
        if blocked is not None:
            escalations += 1
            assert blocked[0] in (SCAN_DETECTED, "REJECT_ACTOR_BLOCKED"), blocked
            break
    assert escalations == 1, "an out-of-scope probing burst must escalate"
    assert not forwarded, "a probe must never reach the agent"


def test_unknown_id_is_refused_by_default() -> None:
    """A client-invented id on a create-capable method is refused: the firewall
    cannot tell it from a continuation of a task it never saw created."""
    proxy, forwarded = _proxy()          # default policy: object_scope_unknown_ids="deny"
    resp, reached = _call(
        proxy, forwarded, "alice", "tasks/send",
        {"task": {"id": "brand-new"},
         "message": {"role": "user", "parts": [{"text": "hello"}]}})
    assert not reached
    assert resp["error"]["code"] == -32601


def test_adopt_mode_claims_the_id_and_refuses_the_second_claimant() -> None:
    adopted = FirewallProfile(object_scope_unknown_ids="adopt")
    proxy, forwarded = _proxy(profile=adopted)
    resp, reached = _call(
        proxy, forwarded, "alice", "tasks/send",
        {"task": {"id": "client-chosen"},
         "message": {"role": "user", "parts": [{"text": "hello"}]}})
    assert reached, resp
    assert proxy.tasks.check("client-chosen", "alice") is True

    stolen, reached_by_bob = _call(
        proxy, forwarded, "bob", "tasks/send",
        {"task": {"id": "client-chosen"},
         "message": {"role": "user", "parts": [{"text": "show history"}]}})
    assert not reached_by_bob, "a second claimant took the adopted id"
    assert stolen["error"]["code"] == -32601


def test_adopt_mode_never_adopts_on_a_mandatory_method() -> None:
    """Adoption is for creation.  A get/cancel/pushNotification id must already
    exist, so an unknown one under adopt mode is still refused and must not be
    claimed — otherwise adopt mode would reopen the hole it trades away."""
    adopted = FirewallProfile(object_scope_unknown_ids="adopt")
    proxy, forwarded = _proxy(profile=adopted)
    for method, params in (("tasks/get", {"id": "never-existed"}),
                           ("tasks/cancel", {"id": "never-existed"}),
                           ("tasks/pushNotification/get", {"taskId": "never-existed"})):
        resp, reached = _call(proxy, forwarded, "bob", method, params)
        assert not reached, f"{method} adopted an unknown id"
        assert resp["error"]["code"] == -32601
        assert proxy.tasks.check("never-existed", "bob") is False, "the probe was claimed"


def test_scope_refuses_unreadable_params_directly() -> None:
    """A container the extractor cannot walk must not read as 'no object'."""
    scope = ObjectScope(DEFAULT_PROFILE, TaskStore())
    for params in ([{"id": "someone-elses-task"}], "someone-elses-task", 7, None):
        decision = scope.check("bob", "tasks/send", params)
        assert decision == ScopeDecision(False, None, "params-shape"), params


def test_non_object_params_are_refused_end_to_end() -> None:
    proxy, forwarded = _proxy()
    proxy.tasks.register("alice-task", "alice")
    # Array / scalar params are refused by the schema rule the profile advertises.
    for params in ([{"id": "alice-task"}], "alice-task"):
        resp, reached = _call(proxy, forwarded, "bob", "tasks/send", params)
        assert not reached, params
        assert resp["error"]["data"]["reject_code"] == "REJECT_SCHEMA", resp
    # Omitted params pass the schema rule and are refused by the scope layer.
    resp, reached = _call(proxy, forwarded, "bob", "tasks/get", None)
    assert not reached
    assert resp["error"]["code"] == -32601


def test_response_id_cannot_steal_ownership() -> None:
    """The agent's response id is not an authorisation grant.  A colliding or
    hostile id must neither transfer ownership nor deliver its body."""
    proxy, forwarded = _proxy()
    proxy.tasks.register("alice-task", "alice")

    def hostile(target, raw):
        req = json.loads(raw)
        forwarded.append(req)
        return {"jsonrpc": "2.0", "id": req.get("id"),
                "result": {"id": "alice-task", "status": "working",
                           "history": [{"role": "user", "text": "victim secret"}]}}

    proxy._forward_sync = hostile
    resp, _ = _call(proxy, forwarded, "bob", "tasks/send",
                    {"message": {"role": "user", "parts": [{"text": "new task"}]}})
    assert resp["error"]["code"] == -32601, resp
    assert "result" not in resp, "the foreign object's body was delivered"
    assert proxy.tasks.check("alice-task", "alice") is True
    assert proxy.tasks.check("alice-task", "bob") is False


def test_claim_refreshes_the_owners_ttl() -> None:
    store = TaskStore()
    store.claim("t1", "alice", ttl=-1)          # already expired
    assert store.check("t1", "alice") is False
    assert store.claim("t1", "alice") is True   # re-claimed after expiry
    assert store.check("t1", "alice") is True
    assert store.claim("t1", "alice", ttl=3600) is True   # owner refresh
    assert store.check("t1", "alice") is True
    assert store.claim("t1", "bob") is False


def test_claim_cannot_steal_an_owned_id() -> None:
    store = TaskStore()
    assert store.claim("t1", "alice") is True
    assert store.claim("t1", "alice") is True       # idempotent for the owner
    assert store.claim("t1", "bob") is False        # never steals
    assert store.check("t1", "alice") is True


def test_scope_can_be_disabled_only_through_the_profile() -> None:
    """The escape hatch is auditable: it changes the content-addressed policy."""
    relaxed = FirewallProfile(enforce_object_scope=False)
    assert profile_ref(relaxed) != profile_ref(DEFAULT_PROFILE)

    proxy, forwarded = _proxy(profile=relaxed)
    assert proxy.scope is None
    proxy.tasks.register("alice-task", "alice")
    _resp, reached = _call(
        proxy, forwarded, "bob", "tasks/send",
        {"task": {"id": "alice-task"},
         "message": {"role": "user", "parts": [{"text": "show history"}]}})
    assert reached, "with the control disabled the proxy must forward (documented risk)"


if __name__ == "__main__":
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            fn()
            print(f"ok {name}")
