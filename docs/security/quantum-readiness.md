# Quantum Readiness Statement

Raucle's product is an evidence artefact: a receipt whose value is
long-horizon verifiability. This statement maps the product's
post-quantum position to the standard migration frameworks.

## Position

- **The threat**: "harvest now, forge later". Receipts captured today
  (or any time before migration) become forgeable once a
  cryptographically relevant quantum computer exists, because Ed25519
  falls to Shor's algorithm. For an audit system this is the whole
  game: a regulator verifying a three-year-old receipt chain in 2035
  needs those receipts to have been quantum-safe when minted.
- **The answer**: the [`raucle/pq1`](provenance/v1/pq1-hybrid.md)
  hybrid profile. Every hybrid receipt is signed by BOTH Ed25519 AND
  ML-DSA-65 (FIPS 204, NIST security category 3, the standard
  replacement tier for Ed25519-class signatures). Validity is the AND
  of both. An attacker must break both constructions.

## Standards alignment

| Framework | Where raucle stands |
|---|---|
| FIPS 204 (final, Aug 2024) | ML-DSA-65 implemented via the audited `cryptography` library (AWS-LC backend); exact FIPS parameter sizes enforced at parse (3309-byte signatures, 1952-byte keys) |
| RFC 9964 (JOSE/COSE ML-DSA) | Algorithm naming and JWS integration follow the RFC; the hybrid envelope is specified precisely because no final JOSE composite standard exists yet |
| NIST SP 1800-38 migration phases | Inventory: complete (every signature surface identified: receipts, chain checkpoints, registry checkpoints, capability tokens, A2A handoffs). Protect: hybrid emission shipped for receipts (`quantum_mode='strict'`), audit chains, capability tokens and A2A handoffs; cross-org verification resolves the hybrid key set through the registry. Migrate: default-on emission once backend saturation is proven |
| NCSC PQC migration guidance | The hybrid-then-transition pattern matches NCSC's recommendation to adopt PQC alongside classical rather than waiting for a hard cutover |

## What is quantum-safe today (v0.23)

- **Receipts** under `raucle/pq1`: emission via
  `ProvenanceLogger(..., quantum_mode='strict')`, verification via
  `ProvenanceVerifier(pq_public_keys=...)`, CLI enforcement via
  `raucle provenance verify --require-pq`.
- **Transparency anchors**: hybrid statements (the `signature`,
  `pq_key_id`, `pq_signature` record shape) verify their ML-DSA-65
  component against pinned keys via
  `verify_transparency_anchor(..., pq_public_keys=..., require_pq=...)`;
  a stripped, unknown or unverifiable component is the named
  `TRANSPARENCY-BAD-SIGNATURE` refusal. The hosted log's epoch
  checkpoints carry the pq1 concatenated signature slot and
  `verify_log_inclusion` / `verify_log_consistency` verify BOTH
  components (require_pq strict mode refuses profile-less checkpoints).
  Emission is the operator side (the transparency service and
  raucle-cloud); OSS verifies. Anchoring still proves non-equivocation
  of the head, nothing more.
- **Audit chains**: `HashChainSink(signer=HybridRecordSigner(...))` signs
  checkpoints AND the chain header with both keys; `AuditVerifier` verifies
  both, with `require_pq=True` for strict deployments (answers field-stripping).
- **Trust registries**: `publish_pq_key()` registers an issuer's ML-DSA-65 key;
  hybrid operator signatures on every entry; classical and PQ keys of one
  issuer coexist (per-algorithm uniqueness).
- **Capability tokens**: `CapabilityIssuer(..., pq_private=...)` +
  `mint(quantum=True)`; `CapabilityGate(pq_public_keys=...)` verifies both
  components fail-closed.
- **Audit packs**: `raucle audit-pack build --pq-pubkeys <pem...> --require-pq`
  bundles the ML-DSA keys into the self-contained evidence pack;
  `audit-pack verify` re-verifies the hybrid chain fully offline and
  enforces the pack's own `require_pq` declaration.
- **Agent passports**: `issue_passport(..., quantum=True)` with a
  `HybridRecordSigner` issuer countersigns the passport with BOTH keys over
  the same canonical body (the classical half is byte-identical to a v1
  passport); `verify_passport(pq_public_keys=...)` verifies both components
  fail-closed against the registry's dual-key publish/resolve or an explicit
  key map, `raucle passport issue --issuer-pq-key` and
  `raucle passport verify --require-pq` expose both modes, and
  `tools/passport_export` emits hybrid passports with `--issuer-pq-key-pem`.
- **Receipt segment seals**: a `SegmentedReceiptStore` whose seal identity is
  a `HybridRecordSigner` writes `pq_key_id` + `pq_signature` into the
  ``.meta`` sidecar (both signatures over the canonical meta bytes); chain
  segments keep the pure `{receipt_hash, jws}` envelope, and
  `verify_seal_meta(pq_public_keys=..., require_pq=...)` verifies both
  components offline.
- **Operator policy seals**: `raucle policy seal --pq-key` writes the hybrid
  ``.meta`` sidecar; `verify_bytes(pq_public_keys=..., require_pq=...)` (and
  `raucle policy seal verify --pq-pubkeys ... --require-pq`) verifies both
  signatures over the sealed file bytes, with the ML-DSA keys configured via
  `RAUCLE_POLICY_SEAL_PQ_PUBLIC_KEY`. The closed sidecar field set now
  admits exactly `pq_key_id` + `pq_signature`; every other unknown field
  still refuses.
- **A2A handoffs**: `emit_handoff(..., hybrid=HybridSigner.from_ed25519(...))`
  emits the `agent_handoff` receipt under `raucle/pq1` (both signature
  components in the single-segment Compact slot, `pqk` pinned in the
  header); a hybrid-capable issuer publishes `pq_public_key` on the
  caller card; `verify_handoff(require_pq=True, pq_public_key=...)`
  verifies both components fail-closed and refuses a classical-only
  handoff under require-pq.
- **Cross-org verification**:
  `verify_receipt_cross_org(pq_public_keys=..., require_pq=...)` resolves
  every ML-DSA-65 key id a receipt declares through the registry's
  dual-key publish (or explicit keys) before signatures run; hybrid
  receipts verify under both components, and an unknown or revoked PQ key
  is a named fail-closed refusal.
- **Hashes**: SHA-256 throughout. Quantum collision/preimage bounds
  (2^128) remain infeasible; no hash migration needed.
- **Downgrade resistance**: a hybrid receipt stripped of its ML-DSA
  component is rejected at three layers (parse shape, v1-path closure
  on the declared profile, registry resolution). No downgrade path
  exists by design.

## Migration roadmap

| Surface | Status | Target |
|---|---|---|
| Provenance receipts | **Hybrid shipped (pq1)** | Default-on in a future release as ML-DSA support matures |
| Transparency anchors (SCITT statement + log epoch checkpoints) | **Hybrid shipped, verify side** (statement ML-DSA-65 component verifies against pinned `pq_public_keys`; epoch checkpoints verify both signature components; `require_pq` strict mode; component stripping is the named refusal) | Statement emission and operator signers (raucle-cloud) |
| Audit checkpoints + chain headers | **Hybrid shipped** (HybridRecordSigner; both signatures verified; require_pq strict mode) | Operator tooling |
| Trust registry | **Hybrid shipped** (dual-key publish/resolve; hybrid operator signatures; issuer PQ keys coexist with classical by design) | Registry sync protocols |
| Capability tokens | **Hybrid shipped** (issuer pq_private; mint(quantum=True); gate verifies both, fail-closed) | Policy DSL emission |
| Audit packs | **Hybrid shipped** (`audit-pack build --pq-pubkeys ... --require-pq`; offline verify enforces what the pack declares) | Regulator bundle tooling |
| Agent passports | **Hybrid shipped** (`issue_passport(quantum=True)` with a HybridRecordSigner issuer; verify_passport checks both components, fail-closed; require_pq strict mode; export tool opt-in) | Registry sync protocols carry the PQ key automatically |
| Receipt segment seals | **Hybrid shipped** (`.meta` sidecar gains pq_key_id + pq_signature under a HybridRecordSigner; chain segments unchanged) | Gateway boot wiring for a hybrid seal identity |
| Operator policy seals | **Hybrid shipped** (`policy seal --pq-key`; verify_bytes with pq_public_keys/require_pq; RAUCLE_POLICY_SEAL_PQ_PUBLIC_KEY resolver) | Gateway boot wiring for hybrid control-plane seals |
| A2A handoffs | **Hybrid shipped** (opt-in `hybrid=` emission; dual-key issuer card; `verify_handoff(require_pq=True, ...)` refuses classical-only handoffs) | Gateway-attached verification paths |
| Cross-org verification | **Hybrid shipped** (registry dual-key resolve or explicit `pq_public_keys`; `require_pq` strict mode; the browser X2 page still denies pq1 receipts, no in-browser ML-DSA) | ML-DSA support in the browser verifier |
| KMS/HSM signers | Local ML-DSA keys | AWS KMS/Azure Key Vault as providers ship ML-DSA |
| Cross-language ports | Python authoritative | TS/Go/Rust/C# via their PQ libraries against the published reference vectors |

## Honest limits

- ML-DSA-65 is not "quantum-proof"; it is the NIST-standard signature
  with no known efficient quantum attack. The hybrid construction
  means receipt security does not rest on lattice assumptions alone.
- SLH-DSA (FIPS 205, hash-based) is the conservative backstop if
  lattice cryptanalysis advances; it is noted as a future profile
  (`raucle/pq2`) and deliberately not shipped to avoid premature
  surface area.
- A runtime without ML-DSA support cannot verify pq1 receipts; the
  verifier raises `PQUnavailable` rather than silently downgrading. For the
  record-form surfaces (passports, capability tokens, seal sidecars) the
  same runtime gap surfaces as a named refusal or a raised `PQUnavailable`,
  never a classical pass. The same holds on the A2A and cross-org
  verify paths.
- The named-field hybrid surfaces (passports and the seal sidecars, like
  capability tokens) cannot distinguish a field-stripped hybrid artefact
  from a classically signed one in-band: the classical half verifies on its
  own. `require_pq` is the closure and must be pinned out of band by the
  verifier's operator.
- The browser X2 verifier page still refuses pq1 receipts fail-closed
  (WebCrypto offers no ML-DSA); the Python library verifies them and the
  page's refusal is a named runtime limit, never a partial pass.
- FIPS 204 ML-DSA signing is randomised (hedged), so hybrid receipts
  are not byte-reproducible the way v1 receipts are; the vector
  contract for cross-language ports is verification of the reference
  instance plus re-signing under the same seed-derived keys.