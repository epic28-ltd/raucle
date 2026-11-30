# 13. Agent passport — portable identity across frameworks

An agent's capability statement says what the agent claims about itself. An
**agent passport** adds the vouch: the **issuing organisation countersigns it**,
and that issuer is resolvable in the shared [Trust Registry](10-trust-registry.md).
One portable signed file then tells any verifier, in any framework, the same
thing:

> "Org X (an issuer the registry knows) vouches that `agent:billing.bot` holds
> key K and may use tools/models Z, until time T."

```bash
pip install 'raucle[compliance]'
```

## Issue (the org, once per agent)

```bash
# The org's issuer key is published to the registry; it signs the passport.
raucle passport issue agent-statement.json \
  --issuer-key org.key.pem --issuer "Org X" --ttl 2592000 --out agent.passport.json
```

```python
from raucle.passport import issue_passport

passport = issue_passport(
    agent.statement, issuer_signer=org_signer, issuer="Org X", ttl_seconds=30 * 86400
)
passport.save("agent.passport.json")
```

## Verify (anyone, in any framework)

```bash
raucle passport verify agent.passport.json --registry https://trust.example.com/registry.jsonl
# VALID  agent:billing.bot  (issuer: Org X)
#   allowed tools: lookup_invoice, send_email
```

```python
from raucle.passport import verify_passport

v = verify_passport(passport.to_dict(), registry=shared_registry)
if v.valid:
    # trust v.agent_id <-> v.key_id, enforce v.allowed_tools / v.allowed_models
    ...
```

The same passport works wherever the agent runs — LangChain, CrewAI, Agent
Framework, MCP, A2A. Each integration verifies it once against the registry,
then enforces the agent's declared scope.

## Fail-closed by construction

`verify_passport` is invalid (never silently trusted) when:

- the **issuer is unknown or revoked** in the registry (resolves to no active key),
- the **issuer signature** does not verify,
- the passport has **expired**,
- the **version** or any **statement field** was tampered (the whole body is signed,
  so editing `allowed_tools` to add `transfer_funds` breaks verification).

Revoking the issuer's key in the registry invalidates every passport it signed,
everywhere, with no per-passport coordination.

## Hybrid (post-quantum) issuance, opt-in

The [`raucle/pq1` profile](../security/quantum-readiness.md) can countersign a
passport with BOTH Ed25519 and ML-DSA-65 (FIPS 204) over the same canonical
body. Validity is the AND of both signatures: an attacker must break both
constructions. Emission is opt-in and the classical signature is byte-identical
to a v1 passport, so nothing already issued changes.

```bash
# The org publishes its ML-DSA-65 key beside its Ed25519 key, then issues hybrid
raucle passport issue agent-statement.json \
  --issuer-key org.key.pem --issuer-pq-key org.mldsa.key.pem \
  --issuer "Org X" --ttl 2592000 --out agent.passport.json
```

```python
from raucle.pq import HybridRecordSigner
from raucle.passport import issue_passport, verify_passport

registry.publish_pq_key(pq_public_key_pem, issuer="Org X")  # beside publish()

passport = issue_passport(agent.statement, quantum=True, issuer="Org X",
    issuer_signer=HybridRecordSigner(org_signer, pq_private))
v = verify_passport(passport.to_dict(), registry=shared_registry)  # needs both halves
```

Verification resolves the ML-DSA-65 key from the registry (`publish_pq_key`) or
from a `pq_public_keys` map, and refuses by name when the declared PQ component
cannot be checked. `verify_passport(..., require_pq=True)` is the quantum-strict
mode: a passport with no ML-DSA-65 issuer component is refused, so a stripped
hybrid passport cannot pass a verifier that was promised hybrid passports. A
runtime without ML-DSA raises `PQUnavailable` for a hybrid passport, which is
distinct from a bad-passport verdict.

---

Built on the [Trust Registry](10-trust-registry.md) (P1) and the existing
`AgentIdentity` / `CapabilityStatement`. This is the cross-framework identity
layer platforms adopt.
