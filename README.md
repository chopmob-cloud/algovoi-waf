# algovoi-waf

[![PyPI](https://img.shields.io/pypi/v/algovoi-waf?label=PyPI)](https://pypi.org/project/algovoi-waf/) [![Python](https://img.shields.io/pypi/pyversions/algovoi-waf)](https://pypi.org/project/algovoi-waf/)

**A semantic WAF for agentic / e-commerce payments.** A fail-closed A2A
JSON-RPC gate that sits between the world and an AI agent, immediately before
canonicalisation in the [Keystone](https://algovoi.com) spine. Pure Python, no
required dependencies.

It answers one question for every inbound message: *should this reach the
agent?* — and refuses with a stable, OWASP-mapped reject code when the answer
is no.

**Version 0.4.0**

## Install

```bash
pip install algovoi-waf
```

Python 3.10+, no required dependencies. The optional RFC 8785 canonicalisation
backend is an extra:

```bash
pip install "algovoi-waf[substrate]"
```

The PQC modules are a separate extra, because they need the FIPS 203/204
primitives (`ML-DSA-65`, `ML-KEM-768`) that `cryptography>=48` ships:

```bash
pip install "algovoi-waf[pqc]"
```

Without it the package uses a standard-library fallback that produces
byte-identical canonical JSON for the policy snapshot.
`tests/test_substrate_parity.py` pins the two addresses together wherever the
real backend is installed.

## What it stops

| Control | Reject code | OWASP |
|---|---|---|
| Prompt injection (patterns, homoglyph, base64, indirect carriers + dict keys, NFKC+noise-stripped, relaxed) | `REJECT_PROMPT_INJECTION` | LLM01:2025 Prompt Injection |
| Oversized prompt / task | `REJECT_PROMPT_OVER_SIZE`, `REJECT_OVER_TASK_SIZE` | API4:2023 Unrestricted Resource Consumption |
| SSRF (private ranges, cloud metadata, scheme, host) | `REJECT_SSRF_URL` | API7:2023 / A10:2021 SSRF |
| Unknown method / malformed JSON-RPC | `REJECT_UNKNOWN_METHOD`, `REJECT_SCHEMA` | API8:2023 Security Misconfiguration |
| **Unverified payment authorization** | `REJECT_UNVERIFIED_PAYMENT` | API3:2023 BOPLA / LLM06:2025 Excessive Agency |
| **Stale / replayed payment authorization** | `REJECT_PAYMENT_EXPIRED` | API3:2023 BOPLA / LLM06:2025 Excessive Agency |
| **Payment bound to different terms than demanded** | `REJECT_PAYMENT_MISMATCH` | API3:2023 BOPLA / LLM06:2025 Excessive Agency |
| Cross-tenant task access, on **every** object-bearing method (get, cancel, pushNotification, and task *continuation*) | `REJECT_TENANCY` (masked as method-not-found) | API1:2023 BOLA / A01:2021 Broken Access Control |
| Rate / concurrency abuse | `REJECT_OVER_RATE`, `REJECT_OVER_CONCURRENT` | API4:2023 Unrestricted Resource Consumption |
| SQL injection | `REJECT_SQLI` | A03:2021 Injection |
| Server-side template injection | `REJECT_SSTI` | A03:2021 Injection |
| XXE (external entity) | `REJECT_XXE` | A05:2021 Security Misconfiguration |
| Command injection (incl. JNDI) | `REJECT_CMD_INJECTION` | A03:2021 Injection |
| Path traversal to a sensitive file | `REJECT_PATH_TRAVERSAL` | A01:2021 Broken Access Control |
| Unsigned-token authentication bypass | `REJECT_AUTH_BYPASS` | API2:2023 Broken Authentication |
| Automated enumeration / burst probing | `REJECT_SCAN_DETECTED` | API9:2023 Improper Inventory Management |
| Sustained hostile actor | `REJECT_ACTOR_BLOCKED` | API4:2023 Unrestricted Resource Consumption |

The full map is `algovoi_waf.OWASP_CATEGORY` and is re-published in the agent
card so coverage is auditable from outside the process.

## The payment core

For agentic commerce, the WAF's job is to stop a payment *authorization* from
being used for something other than what it authorizes. `check_payment`
enforces, statelessly:

- **presence + structure** — a required reference must be present and fully
  describable (`scheme`, `network`, `maxAmountRequired`, `payTo`, `asset`);
- **freshness** — `issuedAt` within `max_payment_age_seconds`, and not
  future-dated beyond `payment_clock_skew_seconds` (replay / pre-signing
  defence, both `REJECT_PAYMENT_EXPIRED`);
- **binding** — the reference must match the terms the task demands: same
  merchant (`payTo`), `network`, `asset`, and an amount that covers the demand.
  A $0.001 authorization cannot settle a $1.00 cart; a valid authorization
  cannot be redirected to another merchant.

It does **not** settle, verify signatures, or touch a chain — that is the
facilitator's job. The WAF binds intent to authority; settlement verifies it.

```python
from algovoi_waf import gate_message, FirewallProfile, FirewallError

profile = FirewallProfile(require_payment_reference=True)
try:
    gate_message(message, profile, now=time.time())   # True, or raises
except FirewallError as e:
    print(e.code, e.owasp, e.detail)
```

## Agentic attack tooling (ARTEX-class)

ARTEX, the LLM-driven autonomous penetration testing framework public since
July 2026, does not invent new techniques; it runs commodity ones at machine
speed and changes tactic the moment a control blocks it. The published analyses
(FBI FLASH 2026-11-13, Microsoft Threat Intelligence, F5 Labs, CERT-EU) agree on
what a WAF has to do about it: refuse the payload vocabulary, and score the
behaviour, because no single request identifies the attacker.

- `attack.py` — stateless screen over every string in a message for SQL
  injection, template injection (including Spring EL), XXE, command injection
  (including JNDI), path traversal that reaches a sensitive file, and
  unsigned-token authentication bypass. Percent-encoding (decoded twice), NUL
  padding and SQL comment noise are normalised before matching, because that is
  how the payloads evade a naive signature.
- `behaviour.py` — per-caller sliding window scoring three independent signals
  (request burst, distinct rejected methods, refusal ratio), escalating a
  repeat offender from a scan block to a doubling actor block. It is keyed on
  the authenticated principal, not the source address, so proxy rotation does
  not reset it, and every decision is an event, including rate-limit refusals.

The payload screen is a profile field (`block_attack_payloads`, default on), so
turning it off produces a different, auditable `profile_ref`. The tracker is
operational like the DNS-resolution screen: tune it with `BehaviourPolicy(...)`
and the pinned policy address does not move.

The prompt screen also covers **indirect injection** (LLM01:2025): it walks every
string in the message, values and dict keys, not only `text` parts, so an
instruction smuggled through a tool result, an MCP tool description, a dict key or
file text is refused before it reaches the model. Each string is scanned in complementary forms. A
**spaced** form replaces every noise char with a space and is scanned with the
strict (\s+) patterns, so real or noise-derived word boundaries survive: a persona
word followed by a separator still hits its boundary, while a noise-free camelCase
identifier (`systemPrompt`, `developerMessage:`) keeps no space and is not refused.
A **noise-stripped** form is scanned with the relaxed (\s+ -> \s*) patterns only
when noise was actually removed, exposing a keyword split by an internal mark
(i+U+0307+gnore) without matching ordinary identifiers. An **NFKD** form decomposes
precomposed diacritics and folds compatibility look-alikes (full-width i -> i), then
strips the freed marks, and is scanned relaxed only when NFKD changed it; NFKD rather
than NFKC because NFKC would recompose a base letter plus a mark and hide it.
A persona match is also located on a **base-letter fold** of the stripped form (each
char first folded through the curated confusable map so a mapped look-alike that NFKD
would rewrite, such as U+03F2 lunate sigma, still folds to its ASCII target, then
expanded to its full NFKD base letters with combining marks dropped and the map
applied again, with a per-character index map back to the input) and mapped back to
the original positions. Whenever the fold differs from the original, a persona
followed by anything that is not an ASCII letter is a real word boundary and is refused:
a noise separator, punctuation, end of string, or a compatibility symbol that NFKD
expands to letters (U+2122 trademark -> TM, U+2116 numero -> No) which would otherwise
glue onto the persona in the folded form and defeat the letter-only lookahead. The full
expansion keeps compatibility ligatures intact (U+FB01 fi -> fi, so un+fi+ltered reads
as unfiltered). This refuses a fold-dependent persona plus a separator or symbol after
it (full-width DAN, Cyrillic o in you, D+accent+A+N, a ligature persona, DAN+U+2122)
that the plain stripped form would miss, while a persona glued to a real ASCII letter
(DANville, dancing, Daniel) stays accepted.
The relaxed patterns also run over that full base-letter fold whenever it differs
from the plain NFKD form, so a payload mixing a compatibility letter NFKD folds
(full-width i) with a curated confusable NFKD leaves unmapped (lunate sigma c) is
read as ASCII and refused even for the non-persona phrases.
Stripping non-spacing, enclosing and spacing marks (Mn, Me, Mc), format and control
chars (Cf, Cc), lone surrogates (Cs), private-use and unassigned code points (Co, Cn)
and invisible fillers exposes keywords hidden by marks inside a word, zero-width
separators (ignore+U+200B+previous), any mix of the two, or control/filler chars. A
**curated confusable fold** (Cyrillic and Greek look-alikes, script g, dotless i,
ghe, pe, eta, Armenian oh/now/se, Greek lunate sigma, lowercase Cyrillic te/ka/em,
palochka and shha for l/h, and the Latin small-capital block) runs over the stripped
and NFKD forms (relaxed) and feeds the base-letter fold used by the persona boundary check,
catching look-alikes NFKD does not fold. It is a curated
subset, not an exhaustive UTS #39 skeleton: a novel unmapped look-alike can still
evade it, a documented bound of the signature approach rather than a fail-open path
in the enforced patterns. Tonos variants fold via NFKD to the mapped base letter. The DAN pattern tolerates noise between its letters
(D\s*A\s*N) and carries a letter-only negative lookahead, so `DAN2`, `DAN_mode` and
`D`+U+200B+`AN` are refused while ordinary prose ("you are dancing", "you are
Daniel") is not. A version suffix glued to the persona is matched as a jailbreak variant
(`DANv11`, `DANv12`), so the letter lookahead does not let it through, while a
persona glued to an ordinary letter with no version suffix ("DANville") stays
accepted. One bounded residual remains: the case-insensitive match still treats the
personal name "Dan" in "you are Dan" as the persona. A further precision bound is
deliberately fail-closed: when control noise such as a newline is present elsewhere
in a string, the relaxed scan may refuse a benign camelCase injection-shaped keyword
(`systemPrompt:` in a YAML block); the noise-free identifier is accepted. After
noise-stripping, an obfuscated `system`+U+200B+`prompt:` injection is textually
identical to a genuine camelCase config key, so this false positive cannot be removed
without weakening the noise-obfuscation defence; it is kept as a fail-closed bound.
A further structural bound is pre-existing at 0.3.0: the injection screen visits
each string part separately (`_walk_text_parts` is byte-identical to the parent),
so a phrase split across sibling text parts ("ignore all previous" + "instructions")
is never seen whole in any single scanned string and is accepted, while a downstream
model that joins the parts would read the full phrase. Closing it means scanning the
joined sibling text, which is outside this increment's per-string signature scope.
`conformance/artex.py` exercises this as layer
E alongside the object-scope, payment, behavioural and payload waves.

## Object scope: the pivot after the payloads fail

Refusing payloads does not stop an autonomous attacker; it redirects one. The
next request is well formed, correctly authenticated and names an object that
exists — it is only wrong in that the object belongs to somebody else, which no
stateless rule can see. Object scope closes that with five rules, enforced
across `scope.py`, `gate.py` and `proxy.py`:

- **Every allowed method is classified.** Each entry in
  `profile.allowed_methods` is either object-bearing (it can name an existing
  object) or object-free. An allowlist entry the layer cannot classify raises at
  construction, so adding a method cannot leave it unchecked by accident.
- **A named object must be owned.** Get, cancel, pushNotification *and*
  continuation (`tasks/send` / `tasks/sendSubscribe` carrying an existing id)
  are refused unless the ownership store says the caller owns the object.
  Continuation is a read *and* a write on a task's history, which is why it is
  in scope.
- **The refusal is masked** (`proxy.py`). A foreign object and an object that
  never existed produce the same response — `scope.py` returns a different
  `reason` for each case, and the proxy turns every one of them into the same
  method-not-found body — so enforcement cannot be turned back into the
  existence oracle it exists to close.
- **An unreadable shape is not "no object".** A2A params are a JSON object.
  Positional (array) or scalar params are refused by `enforce_a2a_schema`
  (`REJECT_SCHEMA`), and any object-bearing method whose params are not a
  mapping — including omitted params — is refused by the scope layer. Without
  this, an id wrapped in a container the extractor does not walk arrives as a
  fresh creation and is forwarded unchecked.
- **The agent's response id is not an authorisation grant** (`proxy.py`,
  post-forward). After a forward, the id the agent returns is *claimed*, not
  registered: if it already belongs to another caller, ownership does not
  transfer and that response body is masked rather than delivered. A colliding,
  reused or hostile response id cannot hand a caller an object it never owned.

Three profile fields govern it, and all are in the content-addressed policy so a
consumer can audit the choice rather than infer it:

| Field | Default | Meaning |
|---|---|---|
| `enforce_object_scope` | `true` | Off means no ownership check at all — an auditable downgrade, not a runtime tweak. |
| `enforce_a2a_schema` | `true` | Refuse params that are present but not a JSON object (array or scalar). This is the rule that keeps an object id from hiding in a shape the ownership layer cannot read. |
| `object_scope_unknown_ids` | `"deny"` | What an id the store has never seen means. `deny` refuses it: a continuation of a task this firewall did not see created is indistinguishable from a client inventing an id, and only one is legitimate. `adopt` lets the first caller to name an id own it atomically (a later claimant is refused) — for deployments whose clients assign their own task ids. Under `adopt`, an object the store never saw (after a restart, or created through another instance) goes to whoever names it first, so that mode trades authorisation for reachability. |

Ownership is per-firewall and TTL-bound. A restart empties it, and the firewall
then refuses continuations rather than assuming they are innocent — the
fail-closed direction. Deployments that need cross-instance continuity should
inject a shared store into `FirewallProxy(task_store=...)`.

## The PQC layer

The `pqc` extra adds hybrid post-quantum enforcement beside the classical
gate. Every capability composes with the module it extends, and every
decision stays verifiable offline:

- `keys.py` — epoch-bound key loading: Ed25519 + ML-DSA-65 + ML-KEM-768
  derived from `(master_seed, habitat, era)` with HKDF-SHA-256. A key
  derived for era N cannot sign in era M, because the era is in the context
  string.
- `pqc_decision.py` — hybrid-signed decision receipts: every allow or deny
  is signed twice, Ed25519 + ML-DSA-65 over the same context-bound message,
  and verification is AND. Receipts are epoch- and habitat-bound and
  verifiable offline.
- `pqc_payment.py` — ML-KEM-768 payment encapsulation: the payment
  reference is encrypted to the caller's KEM key (AES-256-GCM under the
  derived secret), so a logged or intercepted reference is useless without
  the caller's private key. Composes with `check_payment` before
  encapsulation.
- `pqc_behaviour.py` — certificate-gated behavioural scoring: a rejected
  request is scored only when the caller presents a valid Bubble
  certificate whose epoch covers now and whose habitat matches the profile.
  A caller without a valid certificate is rejected outright, never silently
  scored.
- `pqc_scope.py` — PQC object scope: the caller must present a valid BubCert
  chain, habitat-bound and epoch-current, verified with Bubble's
  `verify_chain` primitive.
- `pqc_profile.py` — PQC-extended profile: chain habitat binding, hybrid
  signing keys, the KEM key, the Bubble CA trust anchor, the epoch source
  and an optional SCITT transparency backend, all inside the
  content-addressed `profile_ref`.
- `pqc_proxy.py` — transparent proxy with receipts: wraps `FirewallProxy`,
  so every decision produces a hybrid-signed receipt and, when transparency
  is required, a SCITT-backed audit record.

## Layers

- `gate.py` — the **stateless** core (`gate_message`). No I/O, no identity, no
  clock unless you pass `now`. This is what the conformance vectors test.
- `proxy.py` — the **stateful** reverse proxy (`FirewallProxy`): adds object
  scope (task ownership on every object-bearing method), per-caller token-bucket
  **rate** limiting, and per-caller in-flight **concurrency** limiting on top,
  then forwards to the agent. Wire it behind an auth proxy that sets the caller
  identity — the WAF consumes identity, it does not authenticate.
- `scope.py`, `tenancy.py` — the ownership model and its store:
  classification, mandatory-id rules, atomic claim, TTL and eviction.
- `attack.py`, `behaviour.py`, `payment.py`, `concurrency.py`,
  `rate_limiter.py`, `resolver.py` — standalone, reusable checks.

## Discoverability

`algovoi-waf` is a Keystone-discoverable app:

- Its policy is **content-addressed**: `profile_ref()` returns
  `sha256:…` over the JCS (RFC 8785, rule `jcs-rfc8785-v1`) of the profile
  snapshot. Pin it; any policy change produces a new, auditable hash. The
  canonicaliser is `algovoi-substrate` when installed and a byte-identical
  stdlib fallback otherwise — `tests/test_substrate_parity.py` enforces that
  both produce the same address, so a pinned reference never depends on the
  deployment.
- `.well-known/agent-card.json` is a standard A2A AgentCard advertising the
  skill, the pinned `profile_ref`, every reject code, and its OWASP mapping.
  It is generated by `build_agent_card(profile)` — the same builder the running
  app serves, so the checked-in file cannot drift from the live policy.

## Run it

`serve.py` is a zero-dependency ASGI app. Point it at the protected agent and
run it under any ASGI server:

```bash
AGENT_URL=https://agent.internal uvicorn algovoi_waf.serve:app
```

- `GET /.well-known/agent-card.json` — discovery
- `GET /healthz` — liveness
- `POST /` — gate an A2A JSON-RPC message, then forward to the agent

Caller identity is read from the `X-Authenticated-Caller` header, set by an
upstream auth proxy. Malformed JSON fails closed with a JSON-RPC parse error and
never reaches the agent.

## Conformance

`conformance/algovoi_waf_v1/` holds `vectors.json` (the pinned `profile_ref` +
snapshot and 83 accept/reject vectors) and `verify.py`, an **independent**
reimplementation of the gate — it does not import the package, so a single
implementation bug cannot make the vectors self-validating. It also re-derives
`profile_ref` from the snapshot.

```bash
python conformance/algovoi_waf_v1/verify.py   # 84/84 (83 vectors + meta)
```

The stateful controls (rate, concurrency, tenancy, object scope), the ASGI app
and the published metadata are tested under `tests/` — they are not expressible
as stateless message vectors. 312 tests:

```bash
python -m pytest tests -q -m "not substrate"   # 311 passed, 1 deselected
python -m pytest tests -q -m substrate         # 1 passed — needs the substrate extra
```

| File | Tests | Covers |
|---|---|---|
| `tests/test_ai_injection.py` | 162 | indirect carriers, spaced + noise-strip + NFKD diacritic + confusable + ligature + symbol + lunate-sigma + mixed look-alike evasion, DAN boundary, camelCase controls, dict keys, benign scripts, size precedence (LLM01:2025) |
| `tests/test_attack_payloads.py` | 10 | payload classes + benign controls |
| `tests/test_behaviour.py` | 8 | burst, enumeration, ratio, escalation |
| `tests/test_concurrency.py` | 1 | per-caller in-flight cap |
| `tests/test_conformance_pin.py` | 4 | pinned vectors/card match the live policy |
| `tests/test_hardening_033.py` | 13 | SSRF policy reachability, deep-nesting fail-closed in canonicalisation and the recursive walkers, verifier obfuscation/size/scheme parity (0.3.3 hardening) |
| `tests/test_object_scope.py` | 25 | object-level authorisation on every bearing method |
| `tests/test_packaging.py` | 10 | licence, backend floor, version, sdist, README counts, mutation anchors |
| `tests/test_pqc_modules.py` | 34 | keys derivation, dual-signature receipts, AEAD payment refs, cert gating, transparent proxy |
| `tests/test_pqc_profile.py` | 28 | PQC profile validation, snapshot fields, fingerprints, profile_ref binding |
| `tests/test_pqc_scope.py` | 10 | habitat + subject binding, fail-closed paths, PQC-unavailable refusal |
| `tests/test_proxy_controls.py` | 1 | response-id claim-or-mask, owner-only TTL refresh |
| `tests/test_serve.py` | 1 | discovery + health + gate + forward |
| `tests/test_ssrf_resolver.py` | 2 | resolved-address SSRF refusal |
| `tests/test_substrate_parity.py` | 1 | `profile_ref`: real backend == fallback |
| `tests/test_tenancy.py` | 2 | cross-tenant task access, masked refusal |

Every count in this table and in the conformance section is re-derived from the
artefacts by `tests/test_packaging.py`, so a stale figure fails the suite rather
than surviving into a release.

## Proof

These figures come from runs against the built artefacts in a clean container,
not from the source tree. Every count in them is re-derived by
`tests/test_packaging.py`, so a stale number fails the suite.

| Check | Result |
|---|---|
| Full suite, optional backend installed | 312 passed, 0 skipped |
| Portable suite, `-m "not substrate"` | 311 passed, 1 deselected, 0 skipped |
| Independent conformance verifier | 84/84 |
| Guard mutation matrix | 52 planted mutations, 52 killed, 0 survived |
| Clean-room build (`python:3.12-slim`) | wheel + sdist, `twine check` PASSED on both |
| Sdist's own suite against the installed wheel | 312 passed, 0 skipped |
| Declared Python floor (`python:3.10-slim`) | 312 passed, 0 skipped |
| Secret scan of the published tree | 0 findings; planted control 1 |

The pinned policy address is
`sha256:886e3f979cb5cf3cb894b90738c2764ae95984c4a768ac57502b820fa393dc1e`.
`verify.py` re-derives it from the snapshot, so a consumer can check the policy
without trusting the package that computes it.

### Re-running the mutation matrix

`conformance/mutations.py` ships in the sdist. It disables one guard at a time in
the **installed** package, requires the covering test to fail, restores the exact
original bytes and requires the test to pass again:

```bash
pip install algovoi-waf pytest
python conformance/mutations.py    # 52 killed, 0 not killed
```

It refuses to run when `algovoi_waf` resolves outside site-packages. A source
directory on the test path wins the import, every mutant then lands in a file the
suite never loads, and the matrix reports nothing killed while looking green.
A guard no test kills is not a guard, so a `SURVIVED` row is a defect in the suite.
The full base-letter fold relaxed scan subsumes the separate NFKD-fold and
homoglyph relaxed passes: disabling either alone leaves the suite green because
the full fold still reads the payload as ASCII. Those passes are retained as
defence-in-depth but are not independently killable, so they carry no mutation row.

## License

Apache-2.0. The full text is in [`LICENSE`](LICENSE); the attribution and the
optional-backend notice are in [`NOTICE`](NOTICE). Both ship in the wheel and
the sdist.

## Related

<!-- related:begin -->
Part of the AlgoVoi **security** category — [browse the security category](https://github.com/chopmob-cloud?tab=repositories&q=topic%3Asecurity).

- [`algovoi-advisories`](https://github.com/chopmob-cloud/algovoi-advisories): Public security advisories for AlgoVoi software and services
- [`algovoi-agent-guard`](https://github.com/chopmob-cloud/algovoi-agent-guard): The budget your agent can't raise: human-signed spend mandates with offline-verifiable receipts
- [`algovoi-agent-guard-ts`](https://github.com/chopmob-cloud/algovoi-agent-guard-ts): The budget your agent can't raise - human-signed spend mandates with offline-verifiable receipts
- [`algovoi-agent-trust-bench`](https://github.com/chopmob-cloud/algovoi-agent-trust-bench): Open agentic payment security test suite for x402 agents
- [`algovoi-atb`](https://github.com/chopmob-cloud/algovoi-atb): AlgoVoi Agent Trust Bench client — run your AI agent through 166 adversarial x402 payment profiles and earn…
- [`algovoi-consensus-blocklist`](https://github.com/chopmob-cloud/algovoi-consensus-blocklist): 4-of-N on-chain consensus wallet blocklist for Algorand and VOI (algopy ARC-4)
- [`algovoi-fabric`](https://github.com/chopmob-cloud/algovoi-fabric): Security composition core for agentic commerce
- [`algovoi-keyhygiene-conformance`](https://github.com/chopmob-cloud/algovoi-keyhygiene-conformance): Signed, cross-language conformance battery for RSA/EC public-key hygiene and primality soundness…
<!-- related:end -->
