# Raucle ⇄ A2A binding — verifiable per-skill authorisation for Agent-to-Agent

**Status:** Draft profile, 2026-05-31. Extension URI:
`https://raucle.com/spec/a2a/provenance/v1`.

[A2A](https://a2a-protocol.org/) lets agents discover and invoke each
other's skills via an **Agent Card** and `message/send`. What it does
not define is **per-skill authorisation that a third party can verify**:
when agent A asks agent B to run a skill, nothing in the protocol
produces portable evidence that A was *authorised* to invoke that skill,
nor a verifiable record of the hand-off. This profile fills that slot
using the [Raucle Provenance Receipt](../../docs/spec/provenance/v1.md) —
without changing A2A's wire format, by using A2A's own extension and
metadata mechanisms.

## The binding in one paragraph

An agent advertises support by declaring an `AgentExtension` with the
URI above in its Agent Card, and publishes its receipt **issuer public
key** plus an optional per-skill **capability hash** in the Card
`metadata` under that URI. When agent A invokes a skill on agent B, A
attaches a signed **`agent_handoff` provenance receipt** to the
`Message` (in `metadata`, and lists the extension URI in the message's
`extensions` field). B — or any third party, offline — verifies the
receipt against A's published key, confirms the receipt names the skill
being invoked, and (if a capability hash is declared) confirms the call
was within an authorised, policy-proven envelope. The hand-off is now
portable, attributable evidence, not an unverifiable RPC.

## 1. Agent Card declaration

Declare the extension and publish the binding parameters. A2A serves
the Agent Card at the well-known discovery path (per A2A §8).

```jsonc
{
  "name": "Acme Payments Agent",
  "url": "https://agents.acme.example/pay",
  "version": "1.4.0",
  "skills": [
    { "id": "transfer", "name": "Transfer funds", "description": "...",
      "inputSchema": { /* JSON Schema */ } }
  ],
  "extensions": [
    {
      "uri": "https://raucle.com/spec/a2a/provenance/v1",
      "description": "Signed provenance receipts + per-skill capability authorisation for inter-agent calls.",
      "version": "1",
      "required": false
    }
  ],
  "metadata": {
    "https://raucle.com/spec/a2a/provenance/v1": {
      "receipt_version": "1",
      "issuer": { "iss": "https://acme.example/raucle", "key_id": "k_pay1",
                  "public_key": "<base64 raw Ed25519 public key>" },
      "skill_capabilities": {
        "transfer": "<sha256 capability/policy hash the caller must satisfy>"
      }
    }
  }
}
```

- `issuer.public_key` is what verifiers pin to check receipts — no shared
  secret, works offline and cross-vendor.
- An issuer that emits `raucle/pq1` hybrid receipts additionally
  publishes `issuer.pq_public_key` (raw-bytes base64 of its ML-DSA-65
  public key) next to `public_key` - the dual-key publish a verifier
  checks both components of a hybrid receipt against (see §4).
- `skill_capabilities[skillId]` (optional) binds a skill to a *proven*
  capability/policy hash (see the provenance spec §3 + the SMT-proven
  policy in raucle). Absent ⇒ receipts are emitted/verified but
  no capability envelope is enforced.

## 2. Per-call hand-off receipt

When A invokes a skill on B, A emits an `agent_handoff` receipt and
attaches it to the outgoing `Message`:

```jsonc
{
  "messageId": "…",
  "role": "ROLE_USER",
  "parts": [ /* the skill input */ ],
  "extensions": ["https://raucle.com/spec/a2a/provenance/v1"],
  "metadata": {
    "https://raucle.com/spec/a2a/provenance/v1": {
      "receipt": "<Compact JWS provenance receipt, operation=agent_handoff>"
    }
  }
}
```

The receipt payload (provenance spec §4) is `operation: "agent_handoff"`,
signed by A's issuer key, chained (`parents`) to A's session/task root,
with the target skill + callee bound in `x_`-namespaced fields:

```jsonc
{
  "iss": "https://a-corp.example/raucle", "iat": 1748736000,
  "agent_id": "agent:a-corp.orchestrator", "agent_key_id": "k_a1",
  "operation": "agent_handoff",
  "parents": ["<A's task-root receipt id>"],
  "input_hash": "<sha256 of the canonical skill input>",
  "output_hash": "<sha256 of the canonical skill input>",
  "taint": ["untrusted_user"],
  "x_a2a_skill": "transfer",
  "x_a2a_target": "https://agents.acme.example/pay"
}
```

`x_a2a_skill` / `x_a2a_target` are `x_`-extension fields — fully valid
under provenance spec §14, ignored by non-A2A verifiers.

## 3. Verification (callee, or any third party, offline)

1. Resolve A's Agent Card; read the issuer public key under the
   extension URI.
2. `verify()` the receipt JWS against that key (provenance spec §9):
   signature, `typ`, `crit`, content-addressed id.
3. Confirm `operation == "agent_handoff"`, `x_a2a_target` matches B's
   URL, and `x_a2a_skill` is one of B's advertised skills.
4. If B declares a `skill_capabilities[skill]` hash, require the receipt
   to cite a capability whose `policy_proof_hash` matches — i.e. the
   call is within a *proven* authorisation envelope, not just signed.
5. Before authorizing execution, compare `input_hash` against the SHA-256
   hash of the canonical actual skill input. An omitted input fails
   authorization. Use the canonical empty object for calls without input.
6. B records the receipt; it chains into B's own provenance graph, so an
   auditor can later replay the cross-agent flow end to end.

## 4. Post-quantum hand-offs (`raucle/pq1`, opt-in)

The hand-off receipt is a long-horizon evidence artefact: a captured A2A
exchange that becomes forgeable once a cryptographically relevant quantum
computer exists is an exchange worth capturing today ("harvest now, forge
later"). Emission is therefore optionally hybrid, mirroring the
`raucle/pq1` receipt profile (see
[`docs/spec/provenance/v1/pq1-hybrid.md`](../../docs/spec/provenance/v1/pq1-hybrid.md)):

- **Emission (opt-in).** The Python reference emits a hybrid receipt when
  `emit_handoff(..., hybrid=HybridSigner.from_ed25519(<the identity's
  Ed25519 key>))` is passed. The JOSE header gains the
  `"raucle/pq1": "ml-dsa-65"` marker in the `crit` list plus the
  issuer's `pqk` (the ML-DSA-65 key id). The signature slot stays ONE
  base64url segment over the raw concatenation of the two signatures:
  Ed25519 (64 bytes) then ML-DSA-65 (3309 bytes, FIPS 204), so the
  hand-off is still a conformant three-segment Compact JWS.
- **Card publish.** A hybrid-capable issuer publishes
  `issuer.pq_public_key` alongside `issuer.public_key` (§1); the card,
  pinned out of band through A2A discovery, is the dual key source exactly
  like the classical one.
- **Verification (fail-closed).** `verify_handoff` verifies BOTH
  components over the same canonical bytes; either alone is invalid. The
  ML-DSA-65 key is taken from the explicit `pq_public_key` argument when
  given, else from the card's published `pq_public_key`; the receipt's
  `pqk` must name whichever key is used (an unknown PQ key is a named
  refusal). A `raucle/pq1` receipt with no resolvable PQ key is refused:
  a verifier that cannot check the PQ half must not accept the receipt.
- **`require_pq`.** A deployment that demands hybrid emission sets
  `require_pq=True`; a classical-only hand-off is then refused by name,
  so the downgrade a stripped ML-DSA component would leave behind leaves
  no acceptance path. There is no downgrade by design.
- **Runtime limits.** A runtime without ML-DSA support raises
  `PQUnavailable` from `verify_handoff` (distinct from a bad receipt);
  it never silently passes a hybrid receipt on the classical component.

## Why this matters

A2A had 150+ participating orgs and **no per-skill authorisation slot**.
Whoever fills it with a portable, verifiable mechanism sets the pattern.
This binding does it with an artifact any party can check offline against
a pinned key — exactly what a regulator examining a multi-agent workflow
needs, and exactly what a single-vendor guardrail cannot provide. It is
proposed for upstream discussion. Reference helpers that build and verify
these receipts ship in two languages:
[`reference/a2a-provenance`](../../reference/a2a-provenance) (TypeScript)
and [`raucle/a2a.py`](../../raucle/a2a.py) (Python), with a
runnable two-agent demo in
[`examples/a2a_handoff`](../../examples/a2a_handoff). The receipts share
the Raucle provenance header + canonical JSON, so they are wire-compatible
across implementations.
