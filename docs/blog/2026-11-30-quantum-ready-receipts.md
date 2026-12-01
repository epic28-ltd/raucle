# When the classical layer falls: receipts that survive a quantum break

*Draft for Craig's review (agent-authored, 30 November 2026). Not published
anywhere yet; Craig approves and posts.*

Every receipt in a raucle audit chain is signed with Ed25519. The signature
is what makes the records evidence instead of log lines: an auditor, a
regulator or the other party in a dispute takes the chain file and a public
key and verifies years of agent activity offline, allowed and denied calls
alike. No vendor service sits between them and the answer.

That signature is also the one component of the design with a known expiry
on a known clock. Ed25519 is elliptic-curve cryptography. Shor's
algorithm running on a cryptographically relevant quantum computer breaks it
outright.

The threat has a settled name: harvest now, forge later. Somebody copies your
receipt archives today and waits. A copy that is inert today becomes a
forgery factory the day the machine arrives, because nothing deployed
afterwards re-stamps the past: each receipt's protection was fixed at mint
time. A regulator who verifies a three-year-old chain in 2035 is verifying
2026-era cryptography.

So the receipt format gained a hybrid profile that ships today as an opt-in.
The rest of this note is what hybrid signing means, what it costs on named
hardware, what mainstream JOSE tooling can check on its own, and what we
deliberately left out of the release.

## What hybrid means here

The profile is `raucle/pq1`. A receipt minted under it carries two signatures
over the same canonical bytes: Ed25519, retained, and ML-DSA-65, the
NIST-standardised lattice signature from FIPS 204 (final since August 2024,
NIST security category 3). Validity is the AND of the two. An attacker must
break both constructions.

The classical half earns its place. It does not rest on lattice assumptions,
so cryptanalytic progress against ML-DSA, or a defect in an ML-DSA
implementation, does not take receipts down with it. The PQ half earns its
place: it covers the one attack that kills Ed25519 outright, the quantum
machine.
What the pairing does not cover is a common-mode defect in both
implementations at once. That residue is one reason the ML-DSA-65 code comes
from the audited cryptography library (AWS-LC backend) rather than being
hand-rolled.

There is no finished composite standard in JOSE yet, only drafts, so the
profile pins its own envelope and commits the framing as test vectors. The
header lists `raucle/pq1` in its `crit` entries, and the word critical has
teeth there: a verifier that does not know the profile must refuse the
receipt rather than ignore the unknown flag and process it anyway. The
signature slot holds a single base64url segment over the raw concatenation
of the two signatures, 64 bytes of Ed25519 followed by 3,309 bytes of
ML-DSA-65. Both lengths are constants, so the framing is deterministic and a
verifier splits at fixed offsets, with no length prefix and no delimiter.

Verification is fail-closed the whole way down. A receipt whose ML-DSA
component is missing or wrong is invalid wherever it turns up. A runtime
without an ML-DSA backend raises a distinct error instead of quietly
checking the classical half and passing. The hash layer needed no migration:
SHA-256's relevant quantum collision and preimage bounds sit at 2^128, still
out of reach, so the hash links that chain receipts together are untouched.

The same profile now covers more surfaces than receipts alone: audit chain
checkpoints and chain headers, trust registry entries, capability tokens,
transparency anchors and audit packs.

## What is measured

Cost claims in this area are usually adjectives, so I measured this one and
committed the raw results with them. The run: 13th-generation Intel Core
i7-1360P (12 cores, 16 threads), 32 GiB RAM, Linux, CPython 3.14, the
`cryptography` library at 50.0.2 on its AWS-LC backend, 1,500 iterations per
timed path, a single bench process on a working laptop with background load
as it was. I name the hardware in full because a factor without a
machine reads like decoration. No load shaping was applied, and the legs
that touch the filesystem are fsync-bound on this box, so those numbers
describe this run on this disk. Re-run the bench for your own numbers.

| Leg | classical p50 | hybrid p50 | factor | hybrid p99 |
|---|---|---|---|---|
| sign a fixed receipt | 138.0 µs | 1,496.7 µs | 10.8× | 6,578.8 µs |
| emit end to end (sign, chain append, flush) | 161.7 µs | 1,670.1 µs | 10.3× | 6,718.6 µs |
| verify a one-receipt chain | 595.3 µs | 1,035.0 µs | 1.74× | 1,537.8 µs |
| receipt store append (fsync-bound) | 11,150.4 µs | 10,714.3 µs | ~1 | 11,716.8 µs |

Signing costs about eleven times the classical path at the median (10.8× on
the isolated sign leg, 10.3× on full emission). Plan against the tail rather
than the median: hedged ML-DSA-65 signing is randomised, so the hybrid sign
p99 lands at about 4.4 times its own p50. Verification is the gentle line at
1.74× p50 and 1.87× at p99, and the delta is dominated by the dual
signature check because both legs share the same fixed pipeline overhead of
file read, parse and chain walk. Receipt signing sits off the gate's
decision path, so a gate decision stays in its sub-100-microsecond budget.

The store row looks like a non-event because it is one. Appends are
fsync-bound at around 11 ms per record on both legs; the two medians sit
within 4% of each other, which is noise rather than a speed-up. What hybrid
receipts do cost the store is capacity: the raw signature slot grows from 64
to 3,373 bytes (roughly 53×, before base64url), and a full store envelope
line grows from 726 to 5,222 bytes, 7.2×. Every store, anchor and transport
budget sized around classical receipts inherits the 7.2×.

One machine, one run. These numbers exist to inform the default-on decision
for emission, not to decide it. Emission stays opt-in
(`quantum_mode='strict'`) for now.

## What outside tooling can check

A standards claim is worth exactly what a stranger can test, so the
interoperability behaviour is pinned against an external, mainstream JOSE
library rather than our own suite. The relevant standard is RFC 7515: a JWS
header can mark entries as critical, and a verifier that does not understand
a critical entry MUST refuse to process the object. A real receipt minted by
the shipped emitter, fed to the external library with its bytes untouched
and its configuration unmodified, is refused with the library's own
unsupported-header error, which names both critical entries and fires before
any signature work happens. That is the header mechanism doing its job, not
a signature failure.

The instructive failure is the same receipt in PyJWT. PyJWT parses the
header without complaint and then accepts verification on the strength of
the Ed25519 half alone, because it implements no critical-header handling.
A library that fails the very check the proof exists to demonstrate is no
proof. That is why it was probed and then disqualified as the proof target.

Our side of the bargain is pinned the same way with the same untouched
receipt. Our verifier accepts it only when both components verify; with the
PQ key missing it fails closed; with a single flipped byte in the ML-DSA
half it fails. Mainstream tooling therefore does one of two things with a
hybrid receipt: verifies it knowingly, or refuses it loudly. Nothing
mistakes it for a classical receipt.

## What we deliberately did not ship

**No ML-KEM, and no encryption anywhere in this profile.** pq1 is signatures
only. The quantum threat to audit evidence is forgery, and receipts are
public artefacts by design: confidentiality belongs to the transport and
storage layers around the chain, where it already is. Sealed or encrypted
receipts would mean authorised readers, a different trust model with its own
decision document, so that work is out of scope rather than forgotten.

**SLH-DSA stays designed but unshipped.** FIPS 205, hash-based, a different
mathematical family from the lattice schemes, is documented as the
conservative backstop if lattice cryptanalysis advances. The design work
exists and the profile does not. Shipping cryptography nobody consumes yet
buys surface area now in exchange for nothing, and every shipped artefact
becomes a compatibility promise through later releases. It waits
until somebody needs it.

**Cross-language ports are catching up, verify-only.** A Go reference port
that verifies pq1 receipts against the published vectors has landed;
TypeScript, Rust and C# verify-only support follows. Signing stays
Python-only for now because FIPS 204 signing is randomised: hybrid receipts
are not byte-reproducible the way classical ones were, so the port contract
is verifying the reference instance and re-signing under the same
seed-derived keys, not byte-matching outputs.

Emission moved because the archive is the prize and the archive already
exists. Everything above follows from that one sentence. The full position,
the standards table and the honest limits are kept current in the quantum
readiness statement in the repository:
[docs/security/quantum-readiness.md](https://github.com/epic28-ltd/raucle/blob/main/docs/security/quantum-readiness.md).
