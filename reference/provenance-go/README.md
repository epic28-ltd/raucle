# provenance-go — Go reference implementation

A Go implementation of the
[Raucle Provenance Receipt v1 spec](https://raucle.com/spec/provenance/v1).
The classical receipt path is standard library only; pq1 hybrid
verification adds `github.com/cloudflare/circl` (see Dependencies).

One of the cross-language reference implementations (Python, TypeScript,
Go, Rust). All four emit the same wire format and compute identical
content-addressed IDs — a receipt emitted by any verifies in the
others.

## Use

```go
import (
    "crypto/ed25519"
    prov "github.com/epic28-ltd/raucle/reference/provenance-go"
)

pub, priv, _ := ed25519.GenerateKey(nil)

r, err := prov.Emit(prov.Payload{
    Iss:              "https://acme.example/raucle",
    Iat:              time.Now().Unix(),
    AgentID:          "agent:acme.scanner",
    AgentKeyID:       "k_1",
    Operation:        "guardrail_scan",
    Parents:          []string{/* parent ids */},
    InputHash:        inputHashHex,
    OutputHash:       outputHashHex,
    Taint:            []string{"untrusted_user"},
    RulesetHash:      rulesetHashHex,
    GuardrailVerdict: "ALLOW",
}, priv)

parsed, err := prov.Verify(r.JWS, pub)
_ = r.ID // content-addressed identifier

// Multi-receipt graph:
chain, err := prov.BuildChain([]prov.Receipt{r1, r2, r3})
```

`BuildChain` enforces DAG closure, acyclicity, and taint monotonicity
(§7–§9); `Validate`/`Verify` enforce the envelope (§3) and payload
(§4) rules including the `crit=raucle/v1` JWT-confusion guard.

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

```go
import (
    "crypto/ed25519"
    "github.com/cloudflare/circl/sign/mldsa/mldsa65"
    prov "github.com/epic28-ltd/raucle/reference/provenance-go"
)

// pqKeys: ML-DSA-65 public keys resolved by key id (trust registry).
pqKeys := prov.PQKeyRegistry{pqk: &pqPub}
hr, err := prov.HybridVerify(jws, ed25519Pub, pqKeys)
// hr.SigningInput is the exact bytes both components signed;
// hr.EdSignature (64 B) + hr.MLDSASignature (3309 B) are the components.
```

Refusals fail closed and are typed (`errors.Is`), and the profile and
trust checks run before any signature work:

- `prov.ErrUnknownProfile`: the JWS names a profile this verifier does
  not implement (an unrecognised `crit` entry, a parameter set other
  than `ml-dsa-65`, or a declaration missing from `crit`). The `crit`
  pin is load-bearing (RFC 7515 4.1.11): a verifier that does not
  implement `raucle/pq1` must refuse the receipt, not guess.
- `prov.ErrUntrustedPQKey`: the header's `pqk` is missing, is not at its
  16-hex-char key-id shape, or does not resolve in the supplied trusted
  ML-DSA-65 key set. Missing PQ trust never degrades to a classical
  pass.
- `prov.ErrMalformedSlot`: the signature slot does not decode to the
  constant-length framing: one base64url segment of exactly 3373 bytes
  (Ed25519 64 || ML-DSA-65 3309; no length prefix, no delimiter), or the
  legacy two-segment dot form at the component lengths.
- `prov.ErrHybridInvalid`: the slot frames correctly but at least one
  component fails verification. Either alone is invalid; there is no
  downgrade path, and the classical `Verify` keeps refusing any receipt
  whose header declares the pq1 profile.

Envelope strictness matches the classical verifier: canonical JSON
header and payload bytes (JCS), the `raucle/v1` profile literal, the
`typ` literal, and the `kid`/`agent_key_id` binding. The committed
vector file is the port coordination point
(`docs/spec/provenance/v1/pq1-test-vectors.json`; contract in
`docs/spec/provenance/v1/pq1-hybrid.md`): the tests re-derive both key
pairs from the published seeds, check every published pin, verify both
reference receipts, require each committed negative vector to reject
into its typed class, and build further tampered cases in-test
(byte-flip, truncated slot, stripped ML-DSA segment, missing PQ keys).

## Dependencies

The classical receipt path is standard library only
(`crypto/ed25519`, `crypto/sha256`, `encoding/*`). pq1 hybrid
verification additionally needs
[`github.com/cloudflare/circl`](https://github.com/cloudflare/circl)
(`sign/mldsa/mldsa65`) for FIPS 204 ML-DSA-65.

## Develop

```bash
go vet ./...
go test ./...
```

`TestCanonicalParity` locks the canonical-JSON output to the exact
bytes the Python, TypeScript, and Rust encoders produce — that
byte-identity is what makes receipt IDs and signatures cross-language
compatible.

## License

MIT.
