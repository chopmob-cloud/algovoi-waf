"""ASGI reference proxy: the stateful gateway between the world and an A2A agent.

This is the "app" layer — deployable, stateful.  It composes:

    gate_message (stateless: prompt, SSRF, payload classes, schema, method)
  + tenancy      (stateful: task ownership, every object-bearing method)
  + rate limiting (stateful: caller budget)

Wire it behind an auth proxy (e.g. nginx + API key, oauth2-proxy) that sets
``X-Authenticated-Caller`` — the firewall consumes identity, it does not
implement authentication.
"""

from __future__ import annotations

import asyncio
import json
import logging
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable

from algovoi_waf.gate import (
    DEFAULT_PROFILE,
    OWASP_CATEGORY,
    FirewallError,
    FirewallProfile,
    gate_message,
    profile_ref,
)
from algovoi_waf.behaviour import ActorRiskTracker
from algovoi_waf.concurrency import ConcurrencyLimiter
from algovoi_waf.payment import find_field
from algovoi_waf.rate_limiter import RateLimiter
from algovoi_waf.resolver import screen_message
from algovoi_waf.scope import ObjectScope
from algovoi_waf.tenancy import TaskStore

logger = logging.getLogger("algovoi.waf")

# Cap on the agent's response body read back by the forwarder (8 MiB): a
# hostile or broken agent must not be able to exhaust WAF memory.
_MAX_AGENT_RESPONSE_BYTES = 8 * 1024 * 1024

# Screening and forwarding get separate worker pools.  Sharing asyncio's default
# pool (as few as five threads) lets one caller's slow lookups or slow agent
# calls hold up every other caller's requests.
_SCREEN_WORKERS = 32
_FORWARD_WORKERS = 128


def _log_safe(value: Any, limit: int = 200) -> str:
    """*value* as one bounded log line: control characters and newlines escaped,
    so a caller cannot forge log entries through a method name or an id."""
    text = str(value)[:limit]
    return text.encode("unicode_escape").decode("ascii")


class FirewallProxy:
    """Stateful A2A JSON-RPC reverse proxy.

    Instantiate with a target agent URL and a profile.  Call ``handle(request)``
    for each incoming JSON-RPC message; returns the JSON-RPC response dict.
    """

    def __init__(self,
                 agent_url: str,
                 profile: FirewallProfile = DEFAULT_PROFILE,
                 task_store: TaskStore | None = None,
                 rate_limiter: RateLimiter | None = None,
                 concurrency_limiter: ConcurrencyLimiter | None = None,
                 behaviour: ActorRiskTracker | None = None,
                 resolve_hosts: bool = True) -> None:
        self.agent_url = agent_url.rstrip("/")
        self.profile = profile
        # DNS-resolution SSRF screen (closes the hostname gap the string-only
        # gate cannot see). Operational, not part of the content-addressed
        # policy, so profile_ref stays stable.
        self.resolve_hosts = resolve_hosts
        # Identity check, not truthiness: these collaborators define __len__,
        # so an injected-but-empty limiter would be falsy and silently replaced
        # by a fresh default, discarding the caller's configured limits.
        self.tasks = task_store if task_store is not None else TaskStore()
        self.rl = rate_limiter if rate_limiter is not None else RateLimiter()
        self.cl = concurrency_limiter if concurrency_limiter is not None else ConcurrencyLimiter()
        # Behavioural risk tracker: agentic pentest frameworks are not
        # distinguishable per request, only by what a caller does over time
        # (bursts, method enumeration, a high refusal ratio).  Operational
        # like resolve_hosts, so profile_ref stays stable.
        self.behaviour = behaviour if behaviour is not None else ActorRiskTracker()
        # Object scope (API1 BOLA): every method that names an existing object
        # must be proved to own it by the caller.  Built from the profile, so an
        # allowlist that this layer cannot classify fails here at construction
        # rather than forwarding an unchecked method.
        self.scope: ObjectScope | None = (
            ObjectScope(profile, self.tasks) if profile.enforce_object_scope else None
        )
        self._profile_ref = profile_ref(profile)   # cached for reject logs
        self._screen_pool = ThreadPoolExecutor(
            max_workers=_SCREEN_WORKERS, thread_name_prefix="waf-screen")
        self._forward_pool = ThreadPoolExecutor(
            max_workers=_FORWARD_WORKERS, thread_name_prefix="waf-forward")

    # ── Public entrypoint ─────────────────────────────────────────────

    async def handle(self, request: dict[str, Any], caller: str) -> dict[str, Any]:
        """Validate *request* and either reject or forward to the agent (async-safe).

        ``caller`` is the authenticated principal (from X-Authenticated-Caller
        or equivalent).  Returns the JSON-RPC response to send back to the
        client.

        Fails closed on any gate crash: an unexpected exception in the gate is
        answered as a REJECT_SCHEMA refusal (logged), never allowed to escape
        as an unhandled 500.
        """
        if not isinstance(request, dict):
            return self._reject(None, "REJECT_SCHEMA",
                                f"message must be a JSON object, got {type(request).__name__}",
                                caller=caller, method="")
        req_id = request.get("id")
        method = request.get("method", "")

        # 0. Behavioural gate: an actor the risk tracker has escalated is
        #    refused before any work, so a sustained campaign costs nothing.
        if self.behaviour is not None:
            blocked = self.behaviour.check(caller)
            if blocked is not None:
                code, detail = blocked
                return self._reject(req_id, code, detail,
                                    caller=caller, method=method)

        # 1. Rate check (before any work)
        if not self.rl.consume(caller):
            return self._reject(req_id, "REJECT_OVER_RATE", "rate limit exceeded",
                                caller=caller, method=method)

        # 1b. Concurrency slot — bound this caller's simultaneous requests, from
        #     screening through to the agent's reply.  Screening a large message
        #     is itself work: with the slot taken only at the forward, one
        #     caller's burst could fill the screening pool and hold up everyone.
        with self.cl.slot(caller) as admitted:
            if not admitted:
                return self._reject(req_id, "REJECT_OVER_CONCURRENT",
                                    "too many concurrent requests",
                                    caller=caller, method=method)
            return await self._screen_and_forward(request, caller, req_id, method)

    async def _screen_and_forward(self, request: dict[str, Any], caller: str,
                                  req_id: Any, method: Any) -> dict[str, Any]:
        """Screen an admitted request, forward it, and bind the task it created."""
        # 2. Stateless gate (prompt, SSRF, schema, payment binding).
        #    Supply the wall clock so payment freshness is enforced here.  It is
        #    pure CPU work, up to about a second for the largest message, so it
        #    runs off the event loop and other callers keep being served.
        try:
            await self._in_pool(
                self._screen_pool,
                lambda: gate_message(request, self.profile, now=time.time()))
        except FirewallError as e:
            return self._reject(req_id, e.code, e.detail,
                                caller=caller, method=method)
        except Exception as exc:  # noqa: BLE001 - a gate crash must fail closed
            logger.exception("waf gate crashed; failing closed")
            return self._reject(req_id, "REJECT_SCHEMA",
                                f"unprocessable message ({type(exc).__name__})",
                                caller=caller, method=method)

        # 2b. Payment-caller binding — if the x402 reference names the principal
        #     it was authorized for, that principal must be the caller. Stops a
        #     caller from replaying another tenant's authorization. Only fires
        #     when the ref self-declares a payer, so it is never dead config.
        ref = find_field(request, self.profile.payment_ref_field)
        if isinstance(ref, dict):
            payer = ref.get("payer")
            if payer is not None and payer != caller:
                return self._reject(req_id, "REJECT_PAYMENT_MISMATCH",
                                    f"payment authorized for '{str(payer)[:80]}', "
                                    f"not caller '{caller}'",
                                    caller=caller, method=method)

        # 2c. Object scope — the pivot a payload-blocked autonomous attacker
        #     takes next: a well-formed, authenticated request that names
        #     another caller's task.  Refused with the same body as a task that
        #     does not exist, so the enforcement is not an existence oracle.
        #     Runs before any DNS lookup or forwarding: a probe should cost the
        #     prober, not the agent.
        if self.scope is not None:
            decision = self.scope.check(caller, method, request.get("params"))
            if not decision.allowed:
                logger.warning(
                    "waf object scope refused caller '%s' method '%s' (%s) profile=%s",
                    _log_safe(caller), _log_safe(method), decision.reason, self._profile_ref)
                self._observe(caller, method, rejected=True, code="REJECT_TENANCY")
                return self._method_not_found(req_id, method)

        # 3. Resolution-based SSRF screen — catches hostnames that pass the
        #    string gate but resolve to internal/metadata IPs.  DNS is blocking,
        #    so it runs off the event loop.
        if self.resolve_hosts:
            try:
                hit = await self._in_pool(self._screen_pool,
                                          lambda: screen_message(request))
            except Exception:  # noqa: BLE001 - a crashed screen must fail closed
                logger.exception("waf DNS screen crashed; failing closed")
                hit = ("<screen>", "DNS screen failed (fail closed)")
            if hit is not None:
                host, reason = hit
                return self._reject(req_id, "REJECT_SSRF_URL",
                                    f"host '{host[:80]}': {reason}",
                                    caller=caller, method=method)

        # 4. Forward to agent (async-safe — offloads blocking HTTP to a thread)
        response = await self._forward_async(request)

        # 5. Bind the object the agent named — and never transfer one that
        #    already belongs to somebody else.  A colliding, reused or
        #    hostile response id must not hand this caller an object it
        #    never owned, and that response body must not be delivered
        #    either: the id came from the agent, not from a scope check.
        if method in ("tasks/send", "tasks/sendSubscribe"):
            task_id = self._extract_task_id_from_response(request, response)
            if task_id and not self.tasks.claim(task_id, caller):
                logger.warning(
                    "waf object scope refused agent response naming '%s', owned by "
                    "another caller (caller '%s') profile=%s",
                    _log_safe(task_id), _log_safe(caller), self._profile_ref)
                self._observe(caller, method, rejected=True, code="REJECT_TENANCY")
                return self._method_not_found(req_id, method)

        self._observe(caller, method, rejected=False)
        return response

    # ── Internal ──────────────────────────────────────────────────────

    @staticmethod
    async def _in_pool(pool: ThreadPoolExecutor, work: Callable[[], Any]) -> Any:
        """Run blocking *work* on *pool* without blocking the event loop."""
        return await asyncio.get_running_loop().run_in_executor(pool, work)

    def _observe(self, caller: str, method: str, *, rejected: bool,
                 code: str | None = None) -> None:
        """Feed one decision to the behavioural tracker.

        An escalation notice is logged, never returned in place of the
        caller's own reject code: the request that crossed the threshold
        gets the accurate reason, and the block binds from the next one.
        """
        if self.behaviour is None:
            return
        escalated = self.behaviour.observe(caller, method, rejected=rejected,
                                          code=code)
        if escalated is not None:
            esc_code, esc_detail = escalated
            logger.warning("waf behaviour %s for caller '%s' profile=%s: %s",
                           esc_code, _log_safe(caller), self._profile_ref,
                           _log_safe(esc_detail))

    def _reject(self, req_id: Any, code: str, detail: str, *,
                caller: str | None = None, method: str = "") -> dict[str, Any]:
        owasp = OWASP_CATEGORY.get(code, "")
        if caller is not None:
            self._observe(caller, method, rejected=True, code=code)
        logger.warning("waf reject %s (%s) profile=%s: %s",
                       code, owasp, self._profile_ref, _log_safe(detail))
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {
                "code": -32000,   # Server error
                "message": f"WAF: {code}",
                "data": {"reject_code": code, "detail": detail, "owasp": owasp},
            },
        }

    def _method_not_found(self, req_id: Any, method: str) -> dict[str, Any]:
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {
                "code": -32601,   # Method not found
                "message": f"Method not found: {str(method)[:80]}",
            },
        }

    @staticmethod
    def _extract_task_id_from_response(request: dict[str, Any],
                                       response: dict[str, Any]) -> str | None:
        """After tasks/send, try to find the task ID in the agent's response."""
        # A non-object response (list, scalar, None) names no object; the
        # caller keeps ownership of nothing and no AttributeError escapes.
        if not isinstance(response, dict):
            return None
        # Try response.result.id first
        result = response.get("result")
        if isinstance(result, dict):
            tid = result.get("id")
            if isinstance(tid, str):
                return tid
        # Fallback: the request params.task.id
        params = request.get("params", {})
        if isinstance(params, dict):
            task = params.get("task")
            if isinstance(task, dict):
                tid = task.get("id")
                if isinstance(tid, str):
                    return tid
        return None

    async def _forward_async(self, request: dict[str, Any]) -> dict[str, Any]:
        """Forward *request* to the agent via a thread (async-safe)."""
        target = self.agent_url + "/"
        raw = json.dumps(request, separators=(",", ":")).encode("utf-8")
        try:
            return await self._in_pool(self._forward_pool,
                                       lambda: self._forward_sync(target, raw))
        except Exception as exc:
            logger.error("agent forward failed: %s", _log_safe(exc))
            return {
                "jsonrpc": "2.0",
                "id": request.get("id"),
                "error": {
                    "code": -32000,
                    "message": "Agent unreachable",
                },
            }

    @staticmethod
    def _forward_sync(target: str, raw: bytes) -> dict[str, Any]:
        """Blocking HTTP POST — called on the forwarding pool.

        Redirects are refused (a 3xx is raised as an error, never followed:
        following one would let the protected agent bounce the WAF's own
        request to another host, outside the URL screen), the response body
        is read with a hard cap, and the parsed body must be a JSON object.
        """
        import urllib.error as _urlerror
        import urllib.request as _urllib

        class _NoRedirect(_urllib.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers, newurl):
                raise _urlerror.HTTPError(
                    req.full_url, code, f"redirect refused: {newurl}",
                    headers, fp)

        req = _urllib.Request(
            target,
            data=raw,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        opener = _urllib.build_opener(_NoRedirect)
        with opener.open(req, timeout=30) as resp:
            body = resp.read(_MAX_AGENT_RESPONSE_BYTES + 1)
        if len(body) > _MAX_AGENT_RESPONSE_BYTES:
            raise ValueError(
                f"agent response exceeds {_MAX_AGENT_RESPONSE_BYTES} bytes")
        parsed = json.loads(body.decode("utf-8"))
        if not isinstance(parsed, dict):
            raise ValueError("agent response is not a JSON object")
        return parsed
