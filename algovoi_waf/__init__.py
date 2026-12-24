"""algovoi-waf — semantic WAF for agentic / e-commerce payments (pure Python).

Fail-closed A2A JSON-RPC gate between the world and an AI agent.  Composes with
``algovoi-substrate-guard`` (structural) and sits immediately before
canonicalisation in the Keystone spine.  Every control maps to an OWASP
category (:data:`OWASP_CATEGORY`) — OWASP API Security Top 10, OWASP Top 10, and
OWASP Top 10 for LLM Applications.

Discoverable as a Keystone app: its policy is content-addressed via
``profile_ref()`` and advertised in ``.well-known/agent-card.json``.

Exports:
    FirewallProfile — pinnable, content-addressed policy profile.
    FirewallError   — raised with a stable named reject code + OWASP category.
    REJECT_CODES    — the full stable reject vocabulary.
    OWASP_CATEGORY  — reject code -> OWASP category map.
    profile_ref     — ``sha256:...`` address of a profile.
    gate_message    — stateless core: validate one parsed A2A message.
    check_payment   — standalone x402 payment-binding check.

``FirewallProxy`` (stateful reverse proxy: tenancy + rate) lives in
``algovoi_waf.proxy``.
"""

from algovoi_waf.gate import (
    DEFAULT_PROFILE,
    OWASP_CATEGORY,
    REJECT_CODES,
    FirewallError,
    FirewallProfile,
    gate_message,
    profile_ref,
)
from algovoi_waf.attack import PAYLOAD_CODES, scan_message
from algovoi_waf.behaviour import (
    ACTOR_BLOCKED,
    BEHAVIOUR_CODES,
    SCAN_DETECTED,
    ActorRiskTracker,
    BehaviourPolicy,
)
from algovoi_waf.discovery import build_agent_card
from algovoi_waf.payment import PaymentResult, check_payment
from algovoi_waf.scope import OBJECT_BEARING, ObjectScope, ScopeDecision

# PQC-extended modules
from algovoi_waf.pqc_profile import FirewallProfilePQC, PQCUnavailableError
from algovoi_waf.pqc_decision import GateDecisionReceipt, sign_decision
from algovoi_waf.pqc_payment import (
    PaymentBindingError,
    check_payment_pqc,
    decapsulate_payment_ref,
    encapsulate_payment_ref,
)
from algovoi_waf.pqc_behaviour import PQCActorRiskTracker
from algovoi_waf.pqc_proxy import TransparentFirewallProxy
from algovoi_waf.keys import (
    EnvKeyBackend,
    FileKeyBackend,
    GeneratedKeyBackend,
    create_pqc_profile_from_keys,
    load_pqc_keys,
)

__all__ = [
    "ACTOR_BLOCKED",
    "BEHAVIOUR_CODES",
    "DEFAULT_PROFILE",
    "OBJECT_BEARING",
    "PAYLOAD_CODES",
    "SCAN_DETECTED",
    "ActorRiskTracker",
    "BehaviourPolicy",
    "ObjectScope",
    "ScopeDecision",
    "scan_message",
    "OWASP_CATEGORY",
    "REJECT_CODES",
    "FirewallError",
    "FirewallProfile",
    "PaymentResult",
    "build_agent_card",
    "check_payment",
    "gate_message",
    "profile_ref",
    # PQC-extended exports
    "FirewallProfilePQC",
    "PQCUnavailableError",
    "GateDecisionReceipt",
    "sign_decision",
    "PaymentBindingError",
    "check_payment_pqc",
    "decapsulate_payment_ref",
    "encapsulate_payment_ref",
    "PQCActorRiskTracker",
    "TransparentFirewallProxy",
    "EnvKeyBackend",
    "FileKeyBackend",
    "GeneratedKeyBackend",
    "create_pqc_profile_from_keys",
    "load_pqc_keys",
]
__version__ = "0.5.0"
