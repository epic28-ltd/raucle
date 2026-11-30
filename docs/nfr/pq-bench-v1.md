# NFR-PQ: pq1 (hybrid ML-DSA-65) receipt bench

**Status:** recorded 2026-11-30 on the development machine described below.
Numbers are from THIS machine and THIS run — never copied between runs or
machines. Re-run to reproduce; do not compare across hardware, and in
particular do not compare against the X5 table (`docs/nfr/x5-performance-bench.md`),
which was taken on different hardware.

## What is measured

`bench/run_bench.py --pq` exercises the pq1 hybrid receipt profile
(`raucle/pq1`, Ed25519 **AND** ML-DSA-65, FIPS 204; valid only if both
verify — no downgrade path) against the same provenance path signed
classically (quantum_mode off). No mocks on the measured leg:

| Leg | Module under measurement |
|---|---|
| `pq_sign_classical` / `pq_sign_hybrid` | `raucle.provenance.ProvenanceReceipt.sign` on a fixed receipt — Ed25519 alone vs the pq1 `HybridSigner` (isolates the crypto from all file I/O) |
| `pq_emit_classical` / `pq_emit_hybrid` | `raucle.provenance.ProvenanceLogger.record_user_input` end-to-end: sign + chain-file append + flush, `quantum_mode` off vs `'strict'` |
| `pq_verify_classical` / `pq_verify_hybrid` | `raucle.provenance.ProvenanceVerifier.verify_chain` on a one-receipt chain — classical vs fail-closed dual verify |
| `pq_store_append_classical` / `pq_store_append_hybrid` | `raucle.receipt_store.SegmentedReceiptStore.append_line` — prebuilt, pre-serialised envelopes; the legs differ only in receipt size |
| `pq_receipt_size` | byte sizes of one serialised receipt (not a timing leg) |

## Methodology (reproducible)

1. `PYTHONPATH=<repo>` `python bench/run_bench.py --pq --iter 1500 --json bench/results/<date>.json`
2. Availability gate: with ML-DSA unavailable (`raucle.pq.pq_available()` false —
   `cryptography` without an ML-DSA backend), the run prints a payload with a
   named `skipped` reason and exits 0. The default X5 hot-path bench and the
   k1 bench never depend on this; recorded classical legs keep their semantics.
3. Per timed leg: N single-shot calls timed with `time.perf_counter_ns`; stats
   are the same pipeline as the X5 bench (**p50**, **p99** interpolated,
   mean, ceiling throughput = 1/mean — an upper bound for a single-threaded
   loop, not a sustained-load figure).
4. Fixtures are verified before anything is timed: both one-receipt chains
   must produce `report.valid` before the verify legs run, and the emitted
   receipt headers are asserted to declare the expected profile (classical
   carries no `raucle/pq1`, hybrid pins `raucle/pq1: ml-dsa-65`).
5. Scope notes: the emit legs include the chain-file write + flush (identical
   shape on both sides); the verify legs run the full `verify_chain` pipeline
   on a one-receipt chain, so the shared fixed overhead (parse, DAG pass,
   file read) cancels in the delta; the store legs pass pre-serialised lines
   so only `append_line` is timed.
6. Environment is a fresh temp dir per run; every chain file and the receipt
   store are real files on the OS page cache.

## Machine (the run that produced the recorded numbers)

- 13th Gen Intel Core i7-1360P (12 cores / 16 threads, 0.4–5.0 GHz scaling,
  18 MiB L3), 32 GiB RAM, Linux 7.2.15-4-omarchy x86_64.
- CPython 3.14.7 (repo venv), cryptography 50.0.2 (AWS-LC backend,
  ML-DSA-65 available).
- Single-writer bench process on a working laptop: background load present
  (loadavg ~3 of 16 threads around the run), no load shaping. The store legs
  are fsync-bound, so disk state dominates those numbers; treat them as
  this-run-relative (legs compared within the run) rather than absolute.

## Recorded results (2026-11-30, --iter 1500)

Source of record: `bench/results/pq1-2026-11-30.json` (committed; re-check
against it rather than trusting this table).

| Leg | classical p50 (µs) | classical p99 (µs) | hybrid p50 (µs) | hybrid p99 (µs) | ceiling classical / hybrid (ops/s) |
|---|---|---|---|---|---|
| sign (fixed receipt) | 138.0 | 165.0 | 1,496.7 | 6,578.8 | 7,163 / 542 |
| emit (sign + chain append + flush) | 161.7 | 200.4 | 1,670.1 | 6,718.6 | 6,045 / 473 |
| verify (one-receipt chain) | 595.3 | 822.9 | 1,035.0 | 1,537.8 | 1,682 / 932 |
| store append (fsync-bound) | 11,150.4 | 12,542.7 | 10,714.3 | 11,716.8 | 89 / 112 |

Serialised receipt sizes (same run, same payload shape):

| Measure | classical (v1) | hybrid (pq1) | ratio |
|---|---|---|---|
| signature slot, raw bytes | 64 | 3,373 | 52.7× |
| signature slot, base64url chars | 86 | 4,498 | |
| JOSE header, decoded bytes | 116 | 179 | |
| compact JWS, bytes | 631 | 5,127 | 8.13× |
| store envelope line (`{receipt_hash, jws}`), bytes | 726 | 5,222 | 7.19× |

The slot is the wire constant: Ed25519 64 bytes vs the raw Ed25519 +
ML-DSA-65 concatenation (64 + 3309 = 3,373 bytes) — roughly 53× the
signature bytes, before the base64url expansion to the actual JWS.

## Reading the numbers honestly

- **Sign/emit latency:** the hybrid profile costs ~10× at p50 on both
  measured emission shapes (sign-only 138.0 → 1,496.7 µs, +1,358.7 µs;
  end-to-end emit 161.7 → 1,670.1 µs, +1,508.4 µs). The delta on the emit
  path is dominated by the ML-DSA-65 signing component (a small remainder is
  the larger pq1 header being canonicalised and encoded).
- **Sign tail:** hybrid sign p99 is 6,578.8 µs against p50 1,496.7 µs
  (~4.4×) — ML-DSA-65 signing is randomised (hedged) and its tail is longer.
  Capacity planning for emission should use p99 and ceiling, not p50 alone.
- **Verify latency:** a one-receipt chain verifies at p50 595.3 µs classical
  vs 1,035.0 µs hybrid (1.74×, +439.7 µs; p99 822.9 → 1,537.8 µs, 1.87×).
  The fixed pipeline overhead (file read, parse, DAG pass) is shared by both
  numbers, so the delta is dominated by the dual signature verification.
- **Store append:** fsync-bound (~11 ms per record on this run) and
  insensitive to the size difference within run-to-run noise (p50s are
  within 4% of each other, hybrid nominally the faster of the two — noise,
  not a speed-up). The honest size cost of hybrid receipts on the store path
  is CAPACITY, not append latency: ~5.2 KB per record vs ~0.7 KB (7.19×),
  which applies to every store, anchor and transport assumption sized for
  v1 receipts.
- **Not measured here:** concurrency shaping, sustained load, network
  transport of larger receipts, KMS/HSM-backed keys, and anything about
  encryption/KEM (out of scope by design — pq1 is signatures only).

## Default-on decision gate (informational, not a decision)

Emission remains opt-in (`quantum_mode='strict'`). These numbers exist to
inform the default-on decision gate laid out in the readiness material —
they do not decide it. For the gate, per THIS run: hybrid emission costs
~1.5–1.7 ms p50 (+ ~1.4 ms over classical) and ~6.7 ms p99 per receipt,
hybrid verification costs ~0.44 ms extra per receipt on a one-receipt
chain, and every hybrid receipt costs ~7.2× the envelope bytes (a ~53×
signature slot). All of it applies only where the `[pq]` extra (AWS-LC) is
actually available; fail-closed refusal otherwise. What a default would
mean in load and capacity terms must be modelled from these per-receipt
figures against the deployment's own receipt volume — not read off this
bench.
