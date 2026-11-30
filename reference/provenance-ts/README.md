# @raucle/provenance — TypeScript reference implementation

A faithful TypeScript implementation of the
[Raucle Provenance Receipt v1 spec](https://raucle.com/spec/provenance/v1).
The classical receipt path uses only Node's built-in `webcrypto`;
`raucle/pq1` hybrid verification (below) adds one dependency, named in
the dependency statement at the bottom.

This is one of the cross-language reference implementations (alongside
the Python implementation in [`raucle`](https://github.com/epic28-ltd/raucle)).
It emits and verifies the same wire format and computes the same
content-addressed identifiers — a receipt emitted by the Python
library verifies here, and vice versa.

## Install

```bash
npm install @raucle/provenance
```

Requires Node ≥ 20.19 (uses the built-in `webcrypto` Ed25519 + SHA-256
on the classical path; `@noble/post-quantum`, the pq1 dependency below,
sets that floor).

## Use

```ts
import { webcrypto } from 'node:crypto'
import { emit, verify, buildChain } from '@raucle/provenance'

const { privateKey, publicKey } = (await webcrypto.subtle.generateKey(
  { name: 'Ed25519' },
  true,
  ['sign', 'verify'],
)) as webcrypto.CryptoKeyPair

const receipt = await emit(
  {
    iss: 'https://acme.example/raucle',
    iat: Math.floor(Date.now() / 1000),
    agent_id: 'agent:acme.scanner',
    agent_key_id: 'k_1',
    operation: 'guardrail_scan',
    parents: [/* parent receipt ids */],
    input_hash: '…64-hex-sha256…',
    output_hash: '…64-hex-sha256…',
    taint: ['untrusted_user'],
    ruleset_hash: '…64-hex-sha256…',
    guardrail_verdict: 'ALLOW',
  },
  privateKey,
)

console.log(receipt.id) // content-addressed identifier
const parsed = await verify(receipt.jws, publicKey)
```

For multi-receipt graphs, verify each receipt with `verify()` then
pass the topologically-ordered list to `buildChain()`, which enforces
DAG closure, acyclicity, and taint monotonicity (§7–§9):

```ts
const chain = buildChain([r1, r2, r3]) // throws ChainError on violation
```

## What it enforces

* **Envelope (§3):** EdDSA, `typ=provenance-receipt/v1`,
  `crit=["raucle/v1"]`, `kid === payload.agent_key_id`. The `crit`
  header is the JWT-confusion guard — generic JWT libraries reject it.
* **Payload (§4):** sorted taint, hash formats, operation-specific
  required descriptors, `x_`-prefixed extensions only.
* **Content addressing (§8):** id = hex SHA-256 of the Compact JWS
  ASCII bytes. Deterministic and cross-language stable.
* **Taint monotonicity (§7):** descendant taint ⊇ ∪(parent taint),
  except an explicit `sanitisation` receipt that declares removed tags
  in `x_removed_taint`.

## pq1 hybrid verification (verify-only)

`raucle/pq1` receipts are signed by BOTH an Ed25519 key AND an ML-DSA-65
key (FIPS 204, NIST category 3, RFC 9964 naming) and are valid only when
both component signatures verify over the same bytes: hybrid with AND
semantics, an attacker must break both constructions. This port verifies
such receipts and it does not sign them: FIPS 204 ML-DSA signing is
hedged (randomised), so reference receipts are not byte-reproducible and
the cross-language vector contract is verification-based. It derives the
same keys from the published seeds, byte-matches the deterministic
prefix, and verifies each committed reference signature (current
single-segment form and the legacy dot form, which stays acceptable for
verification only during its deprecation window).

```ts
import { verifyHybrid, type PQKeyRegistry } from '@raucle/provenance'

// pqKeys: ML-DSA-65 public keys resolved by key id (trust registry).
// Keys are raw FIPS 204 packed bytes (1952 for ML-DSA-65).
const pqKeys: PQKeyRegistry = new Map([[pqk, mldsa65PublicKeyBytes]])

const hr = await verifyHybrid(jws, ed25519PubKey, pqKeys)
// hr.signingInput is the exact bytes both components signed;
// hr.edSignature (64 B) and hr.mldsaSignature (3309 B) are the
// components. The Ed25519 public key may be a webcrypto CryptoKey or
// the raw 32 bytes. Refusals throw the typed Pq* error classes below.
```

Refusals fail closed, are typed (the base class `PqError` catches them
all), and the profile and trust checks run before any signature work:

- `PqUnknownProfileError`: the JWS names a profile this verifier does
  not implement (an unrecognised `crit` entry, a parameter set other
  than `ml-dsa-65`, or a declaration missing from `crit`). The `crit`
  pin is load-bearing (RFC 7515 4.1.11): a verifier that does not
  implement `raucle/pq1` must refuse the receipt, not guess.
- `PqUntrustedKeyError`: the header's `pqk` is missing, is not at its
  16-hex-char key-id shape, or does not resolve to a trustable 1952-byte
  ML-DSA-65 key in the supplied registry. Missing PQ trust never
  degrades to a classical pass.
- `PqMalformedSlotError`: the signature slot does not decode to the
  constant-length framing: one base64url segment of exactly 3373 bytes
  (Ed25519 64 || ML-DSA-65 3309; no length prefix, no delimiter), or the
  legacy two-segment dot form at the component lengths.
- `PqHybridInvalidError`: the slot frames correctly but at least one
  component fails verification. Either alone is invalid; there is no
  downgrade path, and the classical `verify()` keeps refusing any
  receipt whose header declares the pq1 profile.

Envelope strictness matches the classical verifier: canonical JSON
header and payload bytes (JCS), the `raucle/v1` profile literal, the
`typ` literal, and the `kid`/`agent_key_id` binding. The committed
vector file is the port coordination point
(`docs/spec/provenance/v1/pq1-test-vectors.json`; contract in
`docs/spec/provenance/v1/pq1-hybrid.md`): the tests re-derive both key
pairs from the published seeds, check every published pin, verify both
reference receipts, require each committed negative vector to reject
into its typed class, and build further tampered cases in-test
(byte-flip in each half, truncated slot, stripped ML-DSA segment,
missing PQ keys, tampered `pqk`, foreign profile pins).

## Dependencies

The classical receipt path uses only Node's built-in `webcrypto`
(`Ed25519`, SHA-256) plus `node:crypto` hashing. pq1 hybrid
verification additionally needs
[`@noble/post-quantum`](https://www.npmjs.com/package/@noble/post-quantum)
version 0.7.x (`@noble/post-quantum/ml-dsa.js`, FIPS 204 ML-DSA-65,
pure JavaScript, no native code), which is the package's one runtime
dependency; its `engines` floor of Node ≥ 20.19 is theirs. The test
suite uses `@noble/curves` (dev dependency) to re-derive the Ed25519
public key from the vector seed.

## Cross-language parity

The canonical-JSON encoder (`src/canonical.ts`) produces byte-identical
output to the Python implementation's encoder, which is what guarantees
the same signed bytes and the same receipt IDs across languages. This
is checked manually in CI; if you change the encoder, re-verify against
the Python impl.

## Develop

```bash
npm install
npm run typecheck   # tsc --noEmit
npm test            # node --test over test/**/*.test.ts
npm run build       # emit dist/
```

## License

MIT.
