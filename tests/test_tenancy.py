"""Stateful tests: task-ownership store + proxy cross-tenant enforcement.

Covers the BOLA class (a2a-go #351/#357): a caller must not resolve, cancel, or
read/rewrite the pushNotification config of a task it does not own.

    python tests/test_tenancy.py
"""

import asyncio
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from algovoi_waf.gate import FirewallProfile
from algovoi_waf.serve import make_app
from algovoi_waf.tenancy import TaskStore


# ── TaskStore unit ──────────────────────────────────────────────────────

def test_task_store() -> None:
    s = TaskStore()
    s.register("t1", "alice")
    assert s.check("t1", "alice") is True
    assert s.check("t1", "bob") is False       # wrong owner
    assert s.check("unknown", "alice") is False  # masks non-existence
    s.revoke("t1")
    assert s.check("t1", "alice") is False       # gone after revoke
    # expired entries are masked
    s.register("t2", "alice", ttl=-1)
    assert s.check("t2", "alice") is False


# ── Proxy cross-tenant enforcement ──────────────────────────────────────

def _app():
    # resolve_hosts=False: this suite exercises tenancy, not DNS SSRF; keep it
    # off so the webhook URL is not resolved against real DNS.  The fixture
    # creates tasks with client-assigned ids, so it runs in adopt mode.
    app = make_app("http://agent.internal", resolve_hosts=False,
                   profile=FirewallProfile(object_scope_unknown_ids="adopt"))

    def fake_forward(target, raw):
        req = json.loads(raw)
        if req.get("method") in ("tasks/send", "tasks/sendSubscribe"):
            tid = req["params"]["task"]["id"]
            return {"jsonrpc": "2.0", "id": req.get("id"),
                    "result": {"id": tid, "status": "submitted"}}
        return {"jsonrpc": "2.0", "id": req.get("id"), "result": {"ok": True}}

    app.proxy._forward_sync = fake_forward
    return app.proxy


def _send(tid):
    return {"jsonrpc": "2.0", "method": "tasks/send", "id": "s",
            "params": {"task": {"id": tid, "message": {"parts": [
                {"type": "text", "text": "hello"}]}}}}


def _by_id(method, tid):
    return {"jsonrpc": "2.0", "method": method, "id": "x", "params": {"id": tid}}


def _push(method, tid):
    return {"jsonrpc": "2.0", "method": method, "id": "x",
            "params": {"taskId": tid,
                       "pushNotificationConfig": {"url": "https://hook.example.com/cb"}}}


def _masked(resp) -> bool:
    return "error" in resp and resp["error"]["code"] == -32601


def _ok(resp) -> bool:
    return "result" in resp


async def _run() -> None:
    proxy = _app()

    # alice creates and owns task-A
    assert _ok(await proxy.handle(_send("task-A"), "alice"))

    # bob may not resolve, cancel, or touch alice's push config
    assert _masked(await proxy.handle(_by_id("tasks/get", "task-A"), "bob"))
    assert _masked(await proxy.handle(_by_id("tasks/cancel", "task-A"), "bob"))
    assert _masked(await proxy.handle(_push("tasks/pushNotification/set", "task-A"), "bob"))
    assert _masked(await proxy.handle(_push("tasks/pushNotification/get", "task-A"), "bob"))

    # alice, the owner, is allowed through on every one
    assert _ok(await proxy.handle(_by_id("tasks/get", "task-A"), "alice"))
    assert _ok(await proxy.handle(_push("tasks/pushNotification/set", "task-A"), "alice"))
    assert _ok(await proxy.handle(_push("tasks/pushNotification/get", "task-A"), "alice"))

    # a push method with no task id is rejected (never null-id bypass)
    nopush = {"jsonrpc": "2.0", "method": "tasks/pushNotification/get", "id": "x",
              "params": {}}
    assert _masked(await proxy.handle(nopush, "alice"))


def test_proxy_cross_tenant() -> None:
    asyncio.run(_run())


def test_task_store_capacity_evicts_oldest() -> None:
    s = TaskStore(max_entries=2)
    s.register("a", "alice")
    s.register("b", "alice")
    s.register("c", "alice")
    assert s.check("c", "alice") is True
    assert s.check("b", "alice") is True
    assert s.check("a", "alice") is False    # oldest evicted at the cap


def test_task_store_reregistration_moves_recency_and_owner() -> None:
    s = TaskStore(max_entries=2)
    s.register("a", "alice")
    s.register("b", "alice")
    s.register("a", "alice")                 # a is now most-recent
    s.register("c", "alice")                 # evicts b, keeps a
    assert s.check("a", "alice") is True
    assert s.check("b", "alice") is False
    s.register("d", "alice", ttl=60)
    s.register("d", "bob", ttl=60)           # register() overwrites the owner
    assert s.check("d", "bob") is True
    assert s.check("d", "alice") is False


def test_foreign_and_nonexistent_tasks_are_indistinguishable() -> None:
    # The masked refusal must not be an existence oracle: same method, same id,
    # exactly the same response body for a foreign task and an unknown one.
    async def run() -> None:
        proxy = _app()
        assert _ok(await proxy.handle(_send("task-A"), "alice"))
        foreign = await proxy.handle(_by_id("tasks/get", "task-A"), "bob")
        unknown = await proxy.handle(_by_id("tasks/get", "task-does-not-exist"), "bob")
        assert _masked(foreign) and _masked(unknown)
        assert foreign == unknown, (foreign, unknown)

    asyncio.run(run())


if __name__ == "__main__":
    test_task_store()
    test_proxy_cross_tenant()
    test_task_store_capacity_evicts_oldest()
    test_task_store_reregistration_moves_recency_and_owner()
    test_foreign_and_nonexistent_tasks_are_indistinguishable()
    print("test_tenancy OK")
