"""Object-scope enforcement — the authorisation step a payload screen cannot take.

An autonomous agent that is refused at the payload layer does not stop; it sends
a request that is well formed, correctly authenticated and names an object that
exists.  To every stateless rule that request is ordinary traffic.  The only
thing wrong with it is that the object belongs to somebody else, and no amount
of pattern matching over the bytes can see that, because the defect is in the
relationship between the caller and the object, not in the message.

This module supplies the missing check, plus the property that makes it safe to
deploy: a refusal must not tell the caller which of "not yours" and "does not
exist" is true.  Both produce the same response, so the enforcement cannot be
turned back into the enumeration oracle it exists to close.

Four rules, applied in order:

1. **Every allowed method is classified.**  Each method in
   ``profile.allowed_methods`` must appear in :data:`OBJECT_BEARING` (it can
   name an existing object) or :data:`OBJECT_FREE` (it cannot).  An
   unclassified method raises at construction, so adding a method to the
   allowlist cannot silently leave this layer guessing — the deployment fails
   instead.
2. **A named object must be owned.**  When an object id is present, the request
   is allowed only if the store says the caller owns it.  A store that raises
   refuses: the failure mode of an authorisation check is denial.
3. **A mandatory object id must be present.**  Methods that operate on an
   existing object are refused when the id is missing, rather than forwarded
   for the agent to interpret.
4. **One request names one object.**  The firewall does not know which field the
   agent reads, so every field that can carry a task id is read here, in any
   letter case, and they must all agree.  ``{"id": mine, "taskId": yours}`` is
   refused: checking only the first field would authorise an object the agent
   never touches.  Tasks listed in ``referenceTaskIds`` must each be owned too.

Ownership of objects the firewall did not see created cannot be proved, so the
store is authoritative and its emptiness is a refusal, not an assumption of
innocence.  A firewall that restarts therefore refuses continuations until the
tasks are re-registered through ``tasks/send`` — the fail-closed direction, the
same one the tenancy store already documents.

A fifth rule covers the one case where a legitimate client and a takeover
attempt are the same request: a client that assigns its own task id sends an id
the store has never seen.  ``profile.object_scope_unknown_ids`` decides it, and
defaults to ``"deny"`` — the request is refused, because an unknown id on a
create-capable method is indistinguishable from a continuation of a task this
firewall never saw.  ``"adopt"`` exists for deployments that need client-assigned
ids: the first caller to name the id owns it through an atomic
:meth:`~algovoi_waf.tenancy.TaskStore.claim`, and a later claimant is refused.
Adoption is a deliberate trade of authorisation for reachability, visible in the
policy hash, and it is scoped to create-capable methods only — a mandatory-id
method never adopts.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterator, Mapping

from algovoi_waf.gate import FirewallProfile

# ── Method classification ───────────────────────────────────────────────
#
# Value = the parameter paths that may carry the object id, most specific
# first.  A2A v0.2 task methods use ``params.id`` (TaskIdParams.id); the
# pushNotification config carries ``task_id``, whose wire name is ``taskId``
# under the camelCase alias the SDK models use, and older clients nest the task
# under ``params.task.id``.  Only shapes that exist in the protocol are listed:
# an invented path is dead code that reads like coverage.

OBJECT_BEARING: dict[str, tuple[str, ...]] = {
    "tasks/get": ("id", "taskId"),
    "tasks/cancel": ("id", "taskId"),
    "tasks/pushNotification/set": ("taskId", "id"),
    "tasks/pushNotification/get": ("taskId", "id"),
    # Continuing an existing task is a read *and* a write on that task's
    # history: the pivot an agentic attacker takes once payloads are refused.
    "tasks/send": ("task.id", "id", "taskId"),
    "tasks/sendSubscribe": ("task.id", "id", "taskId"),
}

# Every place an A2A task id can appear in params, whatever the method documents:
# current and older field names, the SDK's snake_case population names, and the
# id a message carries.  Written in key-folded form (see _fold_key), because Go
# and .NET agents match JSON keys without regard to case.
_ID_PATHS: tuple[str, ...] = (
    "id", "taskid",
    "task.id", "task.taskid",
    "message.taskid", "task.message.taskid",
)
_REFERENCE_PATHS: tuple[str, ...] = (
    "message.referencetaskids", "task.message.referencetaskids",
)

# Methods for which the object id is mandatory: absent means the request is
# malformed or is probing the shape of the API, and either way it is refused.
MANDATORY: frozenset[str] = frozenset({
    "tasks/get",
    "tasks/cancel",
    "tasks/pushNotification/set",
    "tasks/pushNotification/get",
})

# Methods that cannot name an existing object.  Empty for A2A v0.2: every
# allowed method either resolves an object or creates one.  Kept as a declared
# set so a future method (an agent-card read, a health probe) is classified
# deliberately rather than by omission.
OBJECT_FREE: frozenset[str] = frozenset()


@dataclass(frozen=True)
class ScopeDecision:
    """Outcome of one object-scope check.

    ``reason`` is for the log, never for the client: it names the case that
    fired (``owned``, ``adopted``, ``foreign-or-absent``, ``object-id-missing``,
    ``object-id-conflict``, ``object-id-unreadable``, ``reference-foreign``,
    ``params-shape``, ``create``, ``object-free``, ``unclassified``,
    ``store-error``).
    """

    allowed: bool
    object_id: str | None
    reason: str


def _dig(params: Any, path: str) -> Any:
    """Follow a dotted *path* through nested mappings, or return None."""
    node = params
    for part in path.split("."):
        if not isinstance(node, Mapping):
            return None
        node = node.get(part)
    return node


def _fold_key(key: Any) -> str:
    """Key as a lenient agent matches it: no case, no underscores."""
    return key.replace("_", "").casefold() if isinstance(key, str) else ""


def _values_at(params: Any, path: str) -> Iterator[Any]:
    """Yield every value a lenient agent could read at key-folded *path*."""
    head, _, rest = path.partition(".")
    if not isinstance(params, Mapping):
        return
    for key, value in params.items():
        if _fold_key(key) == head:
            if rest:
                yield from _values_at(value, rest)
            else:
                yield value


class ObjectScope:
    """Ownership check over every object-bearing method the profile allows."""

    def __init__(self,
                 policy: FirewallProfile,
                 store: Any,
                 object_bearing: Mapping[str, tuple[str, ...]] | None = None,
                 mandatory: frozenset[str] | None = None,
                 object_free: frozenset[str] | None = None) -> None:
        self._bearing = dict(OBJECT_BEARING if object_bearing is None else object_bearing)
        self._mandatory = MANDATORY if mandatory is None else frozenset(mandatory)
        self._free = OBJECT_FREE if object_free is None else frozenset(object_free)
        self._store = store
        self._adopt = getattr(policy, "object_scope_unknown_ids", "deny") == "adopt"

        if self._adopt and not hasattr(store, "claim"):
            raise ValueError(
                "object_scope_unknown_ids='adopt' needs a store with an atomic "
                "claim(); without it two callers could both take one id")

        contradictory = sorted(set(self._bearing) & self._free)
        if contradictory:
            raise ValueError(
                "object scope classifies these methods as both object-bearing and "
                "object-free: " + ", ".join(contradictory))

        unclassified = [m for m in policy.allowed_methods
                        if m not in self._bearing and m not in self._free]
        if unclassified:
            raise ValueError(
                "object scope cannot classify these allowed methods: "
                + ", ".join(sorted(unclassified))
                + " — add each to OBJECT_BEARING or OBJECT_FREE in algovoi_waf.scope")

        # A mandatory method with no id path is a contradiction: it would be
        # refused for every request, including legitimate ones.
        unreadable = sorted(m for m in self._mandatory if not self._bearing.get(m))
        if unreadable:
            raise ValueError(
                "mandatory object methods have no id path: " + ", ".join(unreadable))

    # ── Query surface ───────────────────────────────────────────────────

    @property
    def classified_methods(self) -> dict[str, str]:
        """method -> "object-bearing" | "object-free", for audit and tests."""
        out = {m: "object-bearing" for m in self._bearing}
        out.update({m: "object-free" for m in self._free})
        return out

    def object_id(self, method: str, params: Any) -> str | None:
        """Return the object id *method* names in *params*, or None.

        None means "no id supplied" — never "id supplied but unreadable": a
        present-but-wrong-typed value falls through to the next candidate path
        and then to None, which a mandatory method refuses.
        """
        for path in self._bearing.get(method, ()):  # ordered, most specific first
            value = _dig(params, path)
            if isinstance(value, str) and value:
                return value
        return None

    def check(self, caller: str, method: str, params: Any) -> ScopeDecision:
        """Decide whether *caller* may name what *method* names in *params*."""
        if method in self._free:
            return ScopeDecision(True, None, "object-free")
        if method not in self._bearing:
            # Unreachable through a validated profile (construction refuses an
            # unclassified allowlist), so this is defence in depth rather than
            # the primary guard.
            return ScopeDecision(False, None, "unclassified")

        # A shape the extractor cannot read must not be read as "no object".
        # JSON-RPC permits positional (array) params, and an id wrapped in a
        # container this layer does not walk would otherwise arrive as a fresh
        # creation and be forwarded unchecked.
        if not isinstance(params, Mapping):
            return ScopeDecision(False, None, "params-shape")

        # Read every field the agent might take the id from.  A value that is
        # present but not a string is refused rather than skipped: an agent may
        # still coerce it into an id this layer never checked.
        documented = self.object_id(method, params)
        named = [] if documented is None else [documented]
        if method in OBJECT_BEARING:
            for path in _ID_PATHS:
                for value in _values_at(params, path):
                    if value is None or value == "":
                        continue
                    if not isinstance(value, str):
                        return ScopeDecision(False, None, "object-id-unreadable")
                    named.append(value)
            for path in _REFERENCE_PATHS:
                for listed in _values_at(params, path):
                    refused = self._check_references(caller, listed)
                    if refused is not None:
                        return refused
        if len(set(named)) > 1:
            return ScopeDecision(False, None, "object-id-conflict")

        if documented is None:
            # An id only under a spelling the protocol does not define is not the
            # id a mandatory method needs, even when the caller owns it.
            if method in self._mandatory:
                return ScopeDecision(False, None, "object-id-missing")
            if not named:
                return ScopeDecision(True, None, "create")
        object_id = named[0]

        try:
            owned = self._store.check(object_id, caller)
        except Exception:      # noqa: BLE001 — an authorisation check fails closed
            return ScopeDecision(False, object_id, "store-error")

        if owned:
            return ScopeDecision(True, object_id, "owned")

        if self._adopt and method not in self._mandatory:
            # Client-assigned ids: the first caller to name an unknown id owns
            # it, atomically.  A second claimant is refused, and the race
            # between two claimers is resolved inside the store's lock rather
            # than here.  Mandatory-id methods never reach this branch: an id
            # on get/cancel/pushNotification names an object that must already
            # exist, so an unknown one is a probe, not a creation.
            try:
                if self._store.claim(object_id, caller):
                    return ScopeDecision(True, object_id, "adopted")
            except Exception:      # noqa: BLE001
                return ScopeDecision(False, object_id, "store-error")

        return ScopeDecision(False, object_id, "foreign-or-absent")

    def _check_references(self, caller: str, listed: Any) -> ScopeDecision | None:
        """Refuse unless *caller* owns every task in a ``referenceTaskIds`` list.

        A reference pulls that task's content into the agent's context, so it is
        a read of the task.  References never adopt: they name existing work.
        """
        if listed is None:
            return None
        if not isinstance(listed, (list, tuple)) or not all(isinstance(t, str) for t in listed):
            return ScopeDecision(False, None, "object-id-unreadable")
        for task_id in listed:
            try:
                owned = self._store.check(task_id, caller)
            except Exception:      # noqa: BLE001 — an authorisation check fails closed
                return ScopeDecision(False, task_id, "store-error")
            if not owned:
                return ScopeDecision(False, task_id, "reference-foreign")
        return None
