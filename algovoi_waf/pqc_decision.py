# SPDX-License-Identifier: Apache-2.0
"""AlgoVoi-WAF — Hybrid-Signed Decision Receipts.

Every ``gate_message`` call that allows or denies produces a signed,
epoch-and-habitat-bound receipt verifiable offline.  Two signatures:
Ed25519 (classical) + ML-DSA-65 (PQC), both over the same context-bound
message.  Verification is AND: both halves must pass.

Mutation guards:
- Both-sigs guard: disable one sig -> verify() returns False
- Context binding: flip epoch -> verify() returns False
- Habitat binding: replace habitat -> verify() returns False
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any, Optional

from algovoi_waf.gate import SHA256_PREFIX, profile_ref as base_profile_ref


# ── Canonical context string ────────────────────────────────────────────

def _decision_context(*, profile_ref: str, epoch: int, habitat: bytes) -> str:
    """Context every decision signature binds: profile + epoch + habitat.

    Flipping any field changes the context, so a signature produced in one
    policy context cannot be replayed into another.
    """
    habitat_hex = habitat.hex() if isinstance(habitat, bytes) else str(habitat)
    return f"algovoi-waf-decision-v1|{profile_ref}|era={epoch}|habitat={habitat_hex}"


def _signing_payload(*, caller: str, method: str, message_digest: bytes,
                     decision: bool, reject_code: Optional[str]) -> bytes:
    """Deterministic payload bytes over which both signatures are computed."""
    doc = {
        "caller": caller,
        "method": method,
        "message_digest": message_digest.hex(),
        "decision": decision,
        "reject_code": reject_code or "",
    }
    return json.dumps(doc, separators=(",", ":"), sort_keys=True,
                      ensure_ascii=False).encode("utf-8")


# ── GateDecisionReceipt ─────────────────────────────────────────────────

@dataclass(frozen=True)
class GateDecisionReceipt:
    """A hybrid-signed, epoch-and-habitat-bound gate decision.

    Produced by :func:`issue_receipt`; verified offline by
    :meth:`verify`.  Both signatures must pass (AND); a missing half,
    a tampered half, or a half signed in a different context all fail.
    """

    decision: bool
    reject_code: Optional[str]
    profile_ref: str          # sha256:... of FirewallProfilePQC
    caller: str
    method: str
    message_digest: bytes     # SHA-256 of canonicalised message
    epoch: int
    habitat: bytes            # 32-byte chain habitat digest
    classical_sig: bytes      # Ed25519 over context+payload
    pqc_sig: bytes            # ML-DSA-65 over same context+payload

    def context(self) -> str:
        """The context string both signatures bind."""
        return _decision_context(
            profile_ref=self.profile_ref,
            epoch=self.epoch,
            habitat=self.habitat,
        )

    def payload(self) -> bytes:
        """The deterministic payload bytes both signatures cover."""
        return _signing_payload(
            caller=self.caller,
            method=self.method,
            message_digest=self.message_digest,
            decision=self.decision,
            reject_code=self.reject_code,
        )

    def verify(self, *, classical_public_key: Any, pqc_public_key: Any) -> bool:
        """True only when BOTH signatures verify over this exact context.

        Fail-closed: any exception (wrong key type, malformed sig, library
        error) is a verification FAILURE — never a crash, never a pass.
        """
        ctx = self.context()
        payload = self.payload()

        # AND: both halves must be present and valid
        if self.classical_sig is None or self.pqc_sig is None:
            return False

        # Both keys must be distinct (one key cannot occupy both roles)
        try:
            same_key = (_public_bytes(classical_public_key)
                        == _public_bytes(pqc_public_key))
        except Exception:
            return False  # cannot establish distinctness: fail closed
        if same_key:
            return False

        # Verify each half over the context-bound message
        msg = ctx.encode("utf-8") + hashlib.sha256(payload).digest()

        try:
            classical_public_key.verify(self.classical_sig, msg)
        except Exception:
            return False

        try:
            pqc_public_key.verify(self.pqc_sig, msg)
        except Exception:
            return False

        return True

    def encode(self) -> bytes:
        """Deterministic JSON encoding for storage / SCITT registration."""
        doc = {
            "decision": self.decision,
            "reject_code": self.reject_code,
            "profile_ref": self.profile_ref,
            "caller": self.caller,
            "method": self.method,
            "message_digest": self.message_digest.hex(),
            "epoch": self.epoch,
            "habitat": self.habitat.hex(),
            "classical_sig": self.classical_sig.hex(),
            "pqc_sig": self.pqc_sig.hex(),
        }
        return json.dumps(doc, separators=(",", ":"), sort_keys=True,
                          ensure_ascii=False).encode("utf-8")

    @classmethod
    def decode(cls, raw: bytes) -> "GateDecisionReceipt":
        """Reconstruct a receipt from :meth:`encode` output."""
        doc = json.loads(raw.decode("utf-8"))
        return cls(
            decision=doc["decision"],
            reject_code=doc["reject_code"] or None,
            profile_ref=doc["profile_ref"],
            caller=doc["caller"],
            method=doc["method"],
            message_digest=bytes.fromhex(doc["message_digest"]),
            epoch=doc["epoch"],
            habitat=bytes.fromhex(doc["habitat"]),
            classical_sig=bytes.fromhex(doc["classical_sig"]),
            pqc_sig=bytes.fromhex(doc["pqc_sig"]),
        )


def _public_bytes(pub) -> bytes:
    """Raw public-key bytes; both Ed25519 and ML-DSA-65 expose this."""
    return pub.public_bytes_raw()


# ── Receipt issuance ────────────────────────────────────────────────────

def issue_receipt(
    *,
    decision: bool,
    reject_code: Optional[str],
    profile: Any,
    caller: str,
    method: str,
    message: dict[str, Any],
    epoch: int,
    habitat: bytes,
    classical_key: Any,
    pqc_key: Any,
) -> GateDecisionReceipt:
    """Produce a hybrid-signed GateDecisionReceipt for one gate call.

    Args:
        decision: True if the gate allowed, False if it denied.
        reject_code: The stable reject code (or None for allow).
        profile: FirewallProfilePQC instance (for profile_ref).
        caller: The authenticated principal.
        method: The A2A method invoked.
        message: The parsed A2A JSON-RPC message.
        epoch: Current epoch (binds time into the signature context).
        habitat: 32-byte chain habitat digest.
        classical_key: Ed25519 private key.
        pqc_key: ML-DSA-65 private key.

    Returns:
        A frozen GateDecisionReceipt with both signatures computed.
    """
    import json as _json

    ref = base_profile_ref(profile)
    raw = _json.dumps(message, separators=(",", ":"), sort_keys=True,
                      ensure_ascii=False).encode("utf-8")
    digest = hashlib.sha256(raw).digest()
    ctx = _decision_context(profile_ref=ref, epoch=epoch, habitat=habitat)
    payload = _signing_payload(
        caller=caller, method=method, message_digest=digest,
        decision=decision, reject_code=reject_code,
    )
    msg = ctx.encode("utf-8") + hashlib.sha256(payload).digest()

    classical_sig = classical_key.sign(msg)
    pqc_sig = pqc_key.sign(msg)

    return GateDecisionReceipt(
        decision=decision,
        reject_code=reject_code,
        profile_ref=ref,
        caller=caller,
        method=method,
        message_digest=digest,
        epoch=epoch,
        habitat=habitat,
        classical_sig=classical_sig,
        pqc_sig=pqc_sig,
    )
