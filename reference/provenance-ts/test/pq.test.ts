/**
 * pq1 hybrid verification tests against the COMMITTED vector file.
 *
 * The pq1 vectors are the cross-language coordination point
 * (docs/spec/provenance/v1/pq1-hybrid.md + pq1-test-vectors.json, pinned
 * by scripts/gen_pq1_test_vectors.py). FIPS 204 ML-DSA signing is hedged
 * (randomised), so the reference receipts are NOT byte-reproducible: the
 * contract is (a) derive the same keys from the seeds, (b) byte-match
 * the deterministic prefix, and (c) VERIFY each reference signature
 * under those keys. This port verifies only; it never signs.
 */

import { test } from 'node:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { webcrypto } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { dirname, join } from 'node:path'

import { ed25519 } from '@noble/curves/ed25519.js'
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js'

import {
  PQ1_PROFILE,
  PQ1_ALGORITHM,
  ED25519_SIG_LEN,
  ML_DSA_65_SIG_LEN,
  PQ1_CONCAT_LEN,
  ML_DSA_65_PUBLIC_KEY_LEN,
  PqUnknownProfileError,
  PqUntrustedKeyError,
  PqMalformedSlotError,
  PqHybridInvalidError,
  splitHybridSignature,
  verifyHybrid,
  pqKeyIdFromPublicKey,
  type PQKeyRegistry,
} from '../src/pq.js'
import { verify } from '../src/receipt.js'

const subtle = webcrypto.subtle
const here = dirname(fileURLToPath(import.meta.url))

// ── vector file shape ────────────────────────────────────────────

interface Pq1VectorFile {
  spec_version: string
  generator_version: string
  profile: string
  algorithm: string
  ed_seed_hex: string
  pq_seed_hex: string
  ed_public_key_hex: string
  pq_public_key_hex: string
  pq_key_id: string
  deterministic_prefix: string
  reference_jws: string
  reference_receipt_hash: string
  legacy_reference_jws: string
  legacy_reference_receipt_hash: string
  deprecation_window: string
  verification_contract: string
  vectors: Pq1Vector[]
  negative_vectors: Pq1NegativeVector[]
}

interface Pq1Vector {
  name: string
  expected_segments: number
  expected_signature_slot_segments?: number
  expected_concat_len?: number
  expected_ed_signature_len?: number
  expected_pq_signature_len?: number
  expected_kid: string
  expected_pqk: string
  expected_crit: string[]
  legacy_verify_only?: boolean
}

interface Pq1NegativeVector {
  name: string
  input_jws: string
  flip?: { segment: number | 'signature_slot'; byte: number; xor: number }
  must_reject: boolean
  /** "unflipped_declared" carries an applied-at-test-time flip; "pre_flipped" bytes are read as-is. */
  bytes_state?: string
  input_segments?: number
}

function loadVectors(): Pq1VectorFile {
  const path = join(here, '..', '..', '..', 'docs', 'spec', 'provenance', 'v1', 'pq1-test-vectors.json')
  const vf = JSON.parse(readFileSync(path, 'utf8')) as Pq1VectorFile
  if (vf.profile !== PQ1_PROFILE || vf.algorithm !== PQ1_ALGORITHM) {
    throw new Error(
      `vector file pins ${vf.profile} / ${vf.algorithm}, this port implements ${PQ1_PROFILE} / ${PQ1_ALGORITHM}`,
    )
  }
  if (vf.negative_vectors.length === 0 || vf.vectors.length !== 2) {
    throw new Error(
      `unexpected vector shape: ${vf.vectors.length} positive, ${vf.negative_vectors.length} negative`,
    )
  }
  return vf
}

/**
 * Derive both key pairs from the vector seeds and re-check the
 * public-key pins the vectors publish.
 */
async function vectorKeys(vf: Pq1VectorFile): Promise<{
  edPubRaw: Uint8Array
  edPubKey: webcrypto.CryptoKey
  pqPubRaw: Uint8Array
  registry: PQKeyRegistry
}> {
  const edSeed = Buffer.from(vf.ed_seed_hex, 'hex')
  const pqSeed = Buffer.from(vf.pq_seed_hex, 'hex')
  assert.equal(edSeed.length, 32)
  assert.equal(pqSeed.length, ml_dsa65.lengths.seed)

  const edPubRaw = ed25519.getPublicKey(edSeed)
  assert.equal(Buffer.from(edPubRaw).toString('hex'), vf.ed_public_key_hex)

  const pqKeys = ml_dsa65.keygen(pqSeed)
  const pqPubRaw = Buffer.from(pqKeys.publicKey)
  assert.equal(pqPubRaw.toString('hex'), vf.pq_public_key_hex)
  assert.equal(pqPubRaw.length, ML_DSA_65_PUBLIC_KEY_LEN)

  // pqk is the first 16 hex chars of sha256 over the raw public key,
  // the same construction the Python reference uses for both key types.
  assert.equal(pqKeyIdFromPublicKey(pqPubRaw), vf.pq_key_id)

  const edPubKey = await subtle.importKey(
    'raw',
    edPubRaw,
    { name: 'Ed25519' },
    false,
    ['verify'],
  )
  return {
    edPubRaw: new Uint8Array(edPubRaw),
    edPubKey,
    pqPubRaw: new Uint8Array(pqPubRaw),
    registry: new Map([[vf.pq_key_id, new Uint8Array(pqPubRaw)]]),
  }
}

function b64uEncode(bytes: Uint8Array): string {
  return Buffer.from(bytes)
    .toString('base64')
    .replaceAll('+', '-')
    .replaceAll('/', '_')
    .replaceAll('=', '')
}

/**
 * Byte-flip convention (documented in the vector file): legacy
 * verify-only vectors carry UNFLIPPED input_jws bytes plus a declared
 * flip the port applies before verification; current-form vectors carry
 * input_jws bytes ALREADY flipped (bytes_state pre_flipped, no flip
 * key), and unmarked bytes are read as-is.
 */
function applyVectorFlip(v: Pq1NegativeVector): string {
  if (v.flip === undefined) return v.input_jws
  assert.equal(
    v.bytes_state,
    'unflipped_declared',
    `negative vector ${v.name} declares a flip with bytes_state ${v.bytes_state}: ` +
      'only unflipped_declared carries a flip',
  )
  const segs = v.input_jws.split('.')
  const idx = v.flip.segment
  if (idx === 'signature_slot') {
    const b = Buffer.from(
      segs[segs.length - 1].replace(/-/g, '+').replace(/_/g, '/'),
      'base64',
    )
    assert.ok(v.flip.byte < b.length, 'flip byte out of range')
    b[v.flip.byte] ^= v.flip.xor
    segs[segs.length - 1] = b64uEncode(b)
  } else {
    assert.ok(idx >= 0 && idx < segs.length, 'flip segment out of range')
    const b = Buffer.from(
      segs[idx].replace(/-/g, '+').replace(/_/g, '/'),
      'base64',
    )
    assert.ok(v.flip.byte < b.length, 'flip byte out of range')
    b[v.flip.byte] ^= v.flip.xor
    segs[idx] = b64uEncode(b)
  }
  return segs.join('.')
}

function slotSegmentCount(slot: string): number {
  return slot.includes('.') ? slot.split('.').length : 1
}

/** Re-encode a JWS with a rewritten canonical header; other segments untouched. */
function rewriteHeader(jws: string, f: (hay: string) => string): string {
  const segs = jws.split('.')
  const headerBytes = Buffer.from(
    segs[0].replace(/-/g, '+').replace(/_/g, '/'),
    'base64',
  ).toString('utf8')
  const next = f(headerBytes)
  assert.notEqual(next, headerBytes, 'rewrite produced no change')
  const flipped = segs.slice(0)
  flipped[0] = b64uEncode(Buffer.from(next, 'utf8'))
  return flipped.join('.')
}

// ── core verify-only contract ────────────────────────────────────

test('pq1: derive vector keys from seeds and verify both reference receipts', async () => {
  const vf = loadVectors()
  const { edPubRaw, edPubKey, registry } = await vectorKeys(vf)

  assert.ok(
    vf.reference_jws.startsWith(vf.deterministic_prefix + '.'),
    'deterministic_prefix is not the reference JWS signing input',
  )
  assert.ok(
    vf.legacy_reference_jws.startsWith(vf.deterministic_prefix + '.'),
    'deterministic_prefix is not the legacy reference signing input',
  )
  // Published receipt hashes pin the exact JWS bytes.
  assert.equal(
    'sha256:' + createHash('sha256').update(vf.reference_jws, 'ascii').digest('hex'),
    vf.reference_receipt_hash,
  )
  assert.equal(
    'sha256:' + createHash('sha256').update(vf.legacy_reference_jws, 'ascii').digest('hex'),
    vf.legacy_reference_receipt_hash,
  )

  const hr = await verifyHybrid(vf.reference_jws, edPubKey, registry)
  assert.equal(hr.signingInput, vf.deterministic_prefix)
  assert.equal(hr.edSignature.length, ED25519_SIG_LEN)
  assert.equal(hr.mldsaSignature.length, ML_DSA_65_SIG_LEN)

  const hrLegacy = await verifyHybrid(vf.legacy_reference_jws, edPubRaw, registry)
  assert.equal(hrLegacy.signingInput, vf.deterministic_prefix)
  assert.equal(hrLegacy.edSignature.length, ED25519_SIG_LEN)
  assert.equal(hrLegacy.mldsaSignature.length, ML_DSA_65_SIG_LEN)
})

// ── envelope pins per positive vector ────────────────────────────

test('pq1: envelope checks per positive vector', async (t) => {
  const vf = loadVectors()
  const { edPubKey, registry } = await vectorKeys(vf)

  for (const v of vf.vectors) {
    await t.test(v.name, async () => {
      const jws = v.legacy_verify_only ? vf.legacy_reference_jws : vf.reference_jws
      const segs = jws.split('.')
      assert.equal(segs.length, v.expected_segments)
      // The generator always leaves expected_signature_slot_segments on
      // the current form; a legacy verify-only vector must carry a
      // two-segment slot.
      const wantSlotSegs = v.expected_signature_slot_segments ?? 2
      assert.equal(slotSegmentCount(segs.slice(2).join('.')), wantSlotSegs)

      const header = JSON.parse(
        Buffer.from(
          segs[0].replace(/-/g, '+').replace(/_/g, '/'),
          'base64',
        ).toString('utf8'),
      ) as Record<string, unknown>
      assert.equal(header[PQ1_PROFILE], PQ1_ALGORITHM)
      assert.deepEqual(header['crit'], v.expected_crit)
      assert.equal(header['pqk'], v.expected_pqk)
      assert.equal(header['kid'], v.expected_kid)

      // Verify against a registry holding a different key id only:
      // fail-closed, before any signature work.
      const other: PQKeyRegistry = new Map([['0000000000000000', Buffer.alloc(ML_DSA_65_PUBLIC_KEY_LEN)]])
      await assert.rejects(
        () => verifyHybrid(jws, edPubKey, other),
        PqUntrustedKeyError,
      )
    })
  }
})

// ── committed negative vectors ───────────────────────────────────

test('pq1: all committed negative vectors reject into their typed classes', async (t) => {
  const vf = loadVectors()
  const { edPubKey, registry } = await vectorKeys(vf)

  const wantClass: Record<string, ErrorConstructor> = {
    downgrade_strips_pq_segment: PqMalformedSlotError,
    downgrade_truncates_concat_slot: PqMalformedSlotError,
    ed_signature_flipped: PqHybridInvalidError,
    pq_signature_flipped: PqHybridInvalidError,
    component_order_swapped: PqHybridInvalidError,
    ed_component_flipped_concat: PqHybridInvalidError,
    pq_component_flipped_concat: PqHybridInvalidError,
  }
  assert.equal(
    Object.keys(wantClass).length,
    vf.negative_vectors.length,
    'committed negative vector set changed; classifications must cover every entry',
  )

  for (const v of vf.negative_vectors) {
    await t.test(v.name, async () => {
      assert.equal(v.must_reject, true)
      const want = wantClass[v.name]
      assert.ok(want, `no classification for negative vector ${v.name}`)
      const input = applyVectorFlip(v)
      const declared = v.input_segments
      if (typeof declared === 'number') {
        assert.equal(input.split('.').length, declared)
      }
      await assert.rejects(
        () => verifyHybrid(input, edPubKey, registry),
        (e: unknown) => {
          assert.ok(want.prototype instanceof Error)
          assert.ok(
            e instanceof want,
            `expected ${want.name}, got ${(e as Error)?.constructor?.name}: ${(e as Error)?.message}`,
          )
          return true
        },
      )
    })
  }
})

// ── in-test tampered cases ───────────────────────────────────────

test('pq1: tampered cases built in-test all refuse', async (t) => {
  const vf = loadVectors()
  const { edPubKey, registry } = await vectorKeys(vf)

  const segs = vf.reference_jws.split('.')
  const slotRaw = Buffer.from(
    segs[2].replace(/-/g, '+').replace(/_/g, '/'),
    'base64',
  )
  assert.equal(slotRaw.length, PQ1_CONCAT_LEN)

  const flipAndReencode = (at: number): string => {
    const buf = Buffer.from(slotRaw)
    buf[at] ^= 0xff
    return segs[0] + '.' + segs[1] + '.' + b64uEncode(buf)
  }

  const cases: { name: string; input: string; by: ErrorConstructor; keys?: PQKeyRegistry }[] = [
    { name: 'byte_flip_in_ed_half', input: flipAndReencode(10), by: PqHybridInvalidError },
    {
      name: 'byte_flip_in_pq_half',
      input: flipAndReencode(ED25519_SIG_LEN + 1500),
      by: PqHybridInvalidError,
    },
    {
      name: 'truncated_slot_drops_last_byte',
      input: segs[0] + '.' + segs[1] + '.' + b64uEncode(slotRaw.subarray(0, PQ1_CONCAT_LEN - 1)),
      by: PqMalformedSlotError,
    },
    {
      name: 'stripped_mldsa_segment_slot',
      input: segs[0] + '.' + segs[1] + '.' + b64uEncode(slotRaw.subarray(0, ED25519_SIG_LEN)),
      by: PqMalformedSlotError,
    },
    { name: 'missing_pq_keys', input: vf.reference_jws, by: PqUntrustedKeyError, keys: new Map() },
  ]
  for (const c of cases) {
    await t.test(c.name, async () => {
      const keys = c.keys ?? registry
      await assert.rejects(() => verifyHybrid(c.input, edPubKey, keys), c.by)
    })
  }

  // undefined registry: same missing-keys refusal, never a classical pass.
  await assert.rejects(() => verifyHybrid(vf.reference_jws, edPubKey), PqUntrustedKeyError)
})

// ── profile refusals happen BEFORE any signature work ────────────

test('pq1: any profile but the implemented pin refuses before signature work', async (t) => {
  const vf = loadVectors()
  const { edPubKey, registry } = await vectorKeys(vf)

  const cases: { name: string; jws: string }[] = [
    {
      name: 'declares_a_different_parameter_set',
      jws: rewriteHeader(vf.reference_jws, (h) =>
        h.replace('"ml-dsa-65"', '"ml-dsa-87"'),
      ),
    },
    {
      name: 'crit_lists_unknown_profile',
      jws: rewriteHeader(vf.reference_jws, (h) =>
        h.replace('"raucle/pq1"', '"raucle/pq9"'),
      ),
    },
    {
      name: 'profile_not_listed_in_crit',
      jws: rewriteHeader(vf.reference_jws, (h) =>
        h.replace('"raucle/v1","raucle/pq1"', '"raucle/v1"'),
      ),
    },
  ]
  for (const c of cases) {
    await t.test(c.name, async () => {
      await assert.rejects(() => verifyHybrid(c.jws, edPubKey, registry), PqUnknownProfileError)
    })
  }

  // The ordering proof: an unknown profile plus an UNDECODABLE slot
  // still refuses as a profile refusal, because the profile pin runs
  // before any slot work.
  const garbage = rewriteHeader(vf.reference_jws, (h) =>
    h.replace('"raucle/pq1"', '"raucle/pq9"'),
  )
    .split('.')
    .map((s, i) => (i === 2 ? '!!not-base64url' : s))
    .join('.')
  await assert.rejects(() => verifyHybrid(garbage, edPubKey, registry), PqUnknownProfileError)
})

test('pq1: a tampered pqk rejects as untrusted before any signature work', async () => {
  const vf = loadVectors()
  const { edPubKey, registry } = await vectorKeys(vf)
  const jws = rewriteHeader(vf.reference_jws, (h) =>
    h.replace(vf.pq_key_id, '0123456789abcdef'),
  )
  await assert.rejects(() => verifyHybrid(jws, edPubKey, registry), PqUntrustedKeyError)
})

// ── slot framing rules ───────────────────────────────────────────

test('pq1: splitHybridSignature framing rules', () => {
  const vf = loadVectors()
  const segs = vf.reference_jws.split('.')
  const { edSignature, mldsaSignature } = splitHybridSignature(segs[2])
  assert.equal(edSignature.length, ED25519_SIG_LEN)
  assert.equal(mldsaSignature.length, ML_DSA_65_SIG_LEN)

  // Legacy dot form: the same components re-framed with the dot.
  const legacy = b64uEncode(edSignature) + '.' + b64uEncode(mldsaSignature)
  const again = splitHybridSignature(legacy)
  assert.deepEqual(again.edSignature, edSignature)
  assert.deepEqual(again.mldsaSignature, mldsaSignature)

  for (const [name, slot] of <[string, string][]>[
    ['undecodable', 'not-base64url!!'],
    ['too_short', b64uEncode(new Uint8Array(PQ1_CONCAT_LEN - 1))],
    ['too_long', b64uEncode(new Uint8Array(PQ1_CONCAT_LEN + 1))],
    [
      'legacy_three_dots',
      [
        b64uEncode(edSignature),
        b64uEncode(mldsaSignature),
        b64uEncode(mldsaSignature),
      ].join('.'),
    ],
    [
      'legacy_wrong_lengths',
      b64uEncode(edSignature.subarray(0, 32)) + '.' + b64uEncode(mldsaSignature),
    ],
  ]) {
    assert.throws(
      () => splitHybridSignature(slot),
      (e: unknown) => {
        assert.ok(
          e instanceof PqMalformedSlotError,
          `${name}: expected PqMalformedSlotError, got ${(e as Error)?.constructor?.name}`,
        )
        return true
      },
    )
  }
})

// ── classical downgrade closure (unchanged implementation) ───────

test('classical verify still refuses pq1 receipts (downgrade closure)', async () => {
  const vf = loadVectors()
  const { edPubKey } = await vectorKeys(vf)
  // Current-form reference: refused through the crit guard BEFORE any
  // signature work (crit must be exactly ['raucle/v1']).
  await assert.rejects(
    () => verify(vf.reference_jws, edPubKey),
    /crit/,
    'classical verifier must not accept a pq1 hybrid receipt',
  )
  // Legacy four-segment reference: refused too (four segments fail the
  // classical verifier's three-segment check). Any refusal counts; a
  // classical pass would be a downgrade hole.
  await assert.rejects(
    () => verify(vf.legacy_reference_jws, edPubKey),
    Error,
    'classical verifier must not accept a legacy pq1 receipt',
  )
})
