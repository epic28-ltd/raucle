/**
 * Verify-only support for the raucle/pq1 hybrid signature profile.
 *
 * Spec: docs/spec/provenance/v1/pq1-hybrid.md
 * Vectors: docs/spec/provenance/v1/pq1-test-vectors.json (the port
 * coordination point).
 *
 * A receipt minted under the raucle/pq1 profile is signed by BOTH an
 * Ed25519 key and an ML-DSA-65 key (FIPS 204, category 3, RFC 9964
 * naming). The receipt is valid only if both signatures verify over the
 * same bytes: hybrid with AND semantics, an attacker must break both
 * constructions. The classical layer also protects the PQ side from
 * any implementation defect, and vice versa.
 *
 * This port VERIFIES and never signs: FIPS 204 ML-DSA signing is hedged
 * (randomised), so reference receipts are not byte-reproducible and the
 * cross-language vector contract is verification-based (the port derives
 * the same keys from the published seeds, byte-matches the deterministic
 * prefix, and verifies each reference signature under those keys).
 * Emission belongs to the Python reference.
 *
 * Wire format (single-segment concatenation form, RFC 7515 conformant):
 *
 *   <base64url(header)>.<base64url(payload)>.<base64url(slot)>
 *   slot = ed25519-sig (64 bytes) || mldsa-65-sig (3309 bytes)
 *
 * Constant component lengths make the framing deterministic: no length
 * prefix, no delimiter. A standard JOSE parser sees a valid three-segment
 * Compact JWS and must refuse the receipt on the crit-listed
 * "raucle/pq1" parameter it does not implement (RFC 7515 4.1.11); this
 * module implements the profile, so it splits the slot by constant
 * lengths instead. The legacy four-segment dot form
 * (<base64url(ed)>.<base64url(mldsa)> in the slot) is accepted for
 * verification only during the deprecation window; it is never an
 * emission target and removal is scheduled with the pq1 vector freeze.
 *
 * Refusals fail closed and are ordered before any signature work:
 * unknown/unsupported profiles and untrusted or missing pqk key ids
 * fail first, then slot shape, then the AND of both component
 * verifications. There is no downgrade path: a hybrid receipt with a
 * valid Ed25519 component but a missing or invalid ML-DSA component is
 * INVALID, never classically accepted.
 */

import { webcrypto } from 'node:crypto'
import { createHash } from 'node:crypto'
import { canonicalEncode } from './canonical.js'
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js'

const subtle = webcrypto.subtle

const JWS_TYP = 'provenance-receipt/v1'
const CRIT_LABEL = 'raucle/v1'

// ── profile constants ────────────────────────────────────────────

/** The PQ profile marker placed in the JOSE header + crit list. */
export const PQ1_PROFILE = 'raucle/pq1'

/** The PQ algorithm identifier of the profile (RFC 9964 JOSE name). */
export const PQ1_ALGORITHM = 'ml-dsa-65'

/** Ed25519 signature length in bytes (RFC 8032). */
export const ED25519_SIG_LEN = 64

/** ML-DSA-65 signature length in bytes (FIPS 204). */
export const ML_DSA_65_SIG_LEN = 3309

/**
 * Raw byte length of the current pq1 signature slot payload
 * (ED25519_SIG_LEN + ML_DSA_65_SIG_LEN). Both component lengths are
 * constants, so the framing is deterministic with no length prefix and
 * no delimiter.
 */
export const PQ1_CONCAT_LEN = ED25519_SIG_LEN + ML_DSA_65_SIG_LEN

/** Raw byte length of an ML-DSA-65 public key (FIPS 204). */
export const ML_DSA_65_PUBLIC_KEY_LEN = 1952

// ── typed error classes (fail-closed) ────────────────────────────

/** Base class of every pq1 refusal; catches all of them at once. */
export class PqError extends Error {}

/**
 * The JWS names a profile this verifier does not implement: an
 * unrecognised crit-listed parameter, a declared marker with an
 * unexpected parameter-set value, or a declaration that is not
 * crit-listed (RFC 7515 4.1.11 refuse-don't-guess).
 */
export class PqUnknownProfileError extends PqError {}

/**
 * The pq1 header does not pin a usable 'pqk' (missing or wrong shape)
 * or the pinned key id resolves to nothing usable in the supplied
 * trusted ML-DSA-65 key set. Missing ML-DSA trust never degrades to a
 * classical pass.
 */
export class PqUntrustedKeyError extends PqError {}

/**
 * The pq1 signature slot does not decode to the constant-length form:
 * exactly 64 || 3309 raw bytes for the single-segment concatenation, or
 * two constant-length segments for the legacy dot form.
 */
export class PqMalformedSlotError extends PqError {}

/**
 * The slot decodes and frames correctly but at least one component
 * signature fails. The AND rule: either component alone is invalid.
 */
export class PqHybridInvalidError extends PqError {}

/**
 * ML-DSA-65 public keys resolved by key id, mirroring the trust
 * registry's dual-key entries (each registry entry carries both keys
 * and both key ids per issuer). Keys are RAW FIPS 204 packed bytes
 * (1952 for ML-DSA-65), so a registry can be built straight from any
 * key source without a PEM layer.
 */
export type PQKeyRegistry = Map<string, Uint8Array>

/**
 * The result of a successful pq1 hybrid verification.
 */
export interface HybridReceipt {
  /**
   * The exact ASCII Compact JWS signing input
   * (base64url(header) + "." + base64url(payload)) that BOTH
   * components signed: the same bytes raucle/pq.py's verify_hybrid
   * verifies.
   */
  signingInput: string
  /** The verified Ed25519 component (64 bytes). */
  edSignature: Uint8Array<ArrayBuffer>
  /** The verified ML-DSA-65 component (3309 bytes). */
  mldsaSignature: Uint8Array<ArrayBuffer>
}

/** An Ed25519 public key: a webcrypto CryptoKey, or the raw 32 bytes. */
export type Ed25519PublicKey = webcrypto.CryptoKey | Uint8Array

// ── helpers ──────────────────────────────────────────────────────

/**
 * Strict base64url decode: rejects anything outside the URL-safe
 * alphabet, interior padding and impossible lengths, which Buffer's
 * forgiving 'base64' mode would otherwise silently mangle. Returns
 * null on any defect (the caller refuses fail-closed).
 */
function b64uDecodeStrict(s: string): Uint8Array<ArrayBuffer> | null {
  const stripped = s.indexOf('=')
  const core = stripped === -1 ? s : s.slice(0, stripped)
  const pad = s.length - core.length
  if (!/^[A-Za-z0-9_-]+$/.test(core)) return null
  if (core.length % 4 === 1 || pad > 2) return null
  const expected = Math.floor((core.length * 3) / 4)
  const padded = core + '='.repeat((4 - (core.length % 4)) % 4)
  const buf = Buffer.from(
    padded.replaceAll('-', '+').replaceAll('_', '/'),
    'base64',
  )
  if (buf.length !== expected) return null
  const out = new Uint8Array(buf.length)
  out.set(buf)
  return out
}

/**
 * Derive the ML-DSA key id: first 16 hex chars of sha256(raw pubkey).
 * The same construction the Python reference uses for both key types,
 * so registry entries look uniform.
 */
export function pqKeyIdFromPublicKey(raw: Uint8Array): string {
  return createHash('sha256').update(raw).digest('hex').slice(0, 16)
}

async function ed25519Verify(
  publicKey: Ed25519PublicKey,
  signature: Uint8Array,
  data: Uint8Array,
): Promise<boolean> {
  try {
    const key =
      publicKey instanceof Uint8Array
        ? await subtle.importKey(
            'raw',
            new Uint8Array(publicKey),
            { name: 'Ed25519' },
            false,
            ['verify'],
          )
        : publicKey
    return await subtle.verify(
      'Ed25519',
      key,
      new Uint8Array(signature),
      new Uint8Array(data),
    )
  } catch {
    // A malformed CryptoKey or unusable material fails the component;
    // never a crash path, never a pass.
    return false
  }
}

function mldsa65Verify(
  publicKey: Uint8Array,
  signature: Uint8Array,
  data: Uint8Array,
): boolean {
  try {
    // @noble/post-quantum 0.7.1 argument order: (signature, message,
    // publicKey). Returns false on any verification defect; a thrown
    // RangeError on malformed material counts as a failure too.
    return ml_dsa65.verify(signature, data, publicKey)
  } catch {
    return false
  }
}

// ── signature slot framing ───────────────────────────────────────

/**
 * Split a pq1 signature slot into its Ed25519 and ML-DSA-65
 * components. Both wire shapes are accepted:
 *
 * - current emission: ONE base64url segment decoding to exactly
 *   PQ1_CONCAT_LEN (3373) raw bytes; Ed25519 occupies the first
 *   ED25519_SIG_LEN (64) bytes, ML-DSA-65 the remaining
 *   ML_DSA_65_SIG_LEN (3309) bytes: constant lengths, no length
 *   prefix, no delimiter;
 * - legacy dot form (verify-only during the deprecation window): TWO
 *   base64url segments joined by a literal ".", each at its
 *   component's exact length.
 *
 * Fail-closed: wrong segment count, wrong length and undecodable
 * base64url all throw PqMalformedSlotError.
 */
export function splitHybridSignature(slot: string): {
  edSignature: Uint8Array<ArrayBuffer>
  mldsaSignature: Uint8Array<ArrayBuffer>
} {
  if (slot.includes('.')) {
    // Legacy dot form (verify-only deprecation window).
    const parts = slot.split('.')
    if (parts.length !== 2) {
      throw new PqMalformedSlotError(
        `legacy dot-form pq1 slot must hold exactly two dot-separated segments, got ${parts.length}`,
      )
    }
    const edSignature = b64uDecodeStrict(parts[0])
    if (edSignature === null) {
      throw new PqMalformedSlotError(
        'legacy Ed25519 segment is not valid base64url',
      )
    }
    const mldsaSignature = b64uDecodeStrict(parts[1])
    if (mldsaSignature === null) {
      throw new PqMalformedSlotError(
        'legacy ML-DSA segment is not valid base64url',
      )
    }
    if (edSignature.length !== ED25519_SIG_LEN) {
      throw new PqMalformedSlotError(
        `Ed25519 component must be ${ED25519_SIG_LEN} bytes, got ${edSignature.length}`,
      )
    }
    if (mldsaSignature.length !== ML_DSA_65_SIG_LEN) {
      throw new PqMalformedSlotError(
        `ML-DSA-65 component must be ${ML_DSA_65_SIG_LEN} bytes, got ${mldsaSignature.length}`,
      )
    }
    return { edSignature, mldsaSignature }
  }
  // Current emission: one segment over the raw concatenation.
  const raw = b64uDecodeStrict(slot)
  if (raw === null) {
    throw new PqMalformedSlotError('signature slot is not valid base64url')
  }
  if (raw.length !== PQ1_CONCAT_LEN) {
    throw new PqMalformedSlotError(
      `signature slot must decode to exactly ${PQ1_CONCAT_LEN} bytes ` +
        `(${ED25519_SIG_LEN} Ed25519 + ${ML_DSA_65_SIG_LEN} ML-DSA-65), got ${raw.length}`,
    )
  }
  return {
    edSignature: raw.slice(0, ED25519_SIG_LEN) as Uint8Array<ArrayBuffer>,
    mldsaSignature: raw.slice(ED25519_SIG_LEN) as Uint8Array<ArrayBuffer>,
  }
}

// ── envelope + profile pin (before any signature work) ───────────

/**
 * Enforce the pq1 envelope header and return the pinned 'pqk' key id.
 * Every check here runs before any signature work; profile refusals
 * are typed PqUnknownProfileError, key-id refusals are
 * PqUntrustedKeyError.
 */
function validatePq1Header(
  header: Record<string, unknown>,
  headerBytes: Uint8Array,
): string {
  if (header['alg'] !== 'EdDSA') {
    throw new Error(`unsupported alg: ${header['alg']}`)
  }

  // crit (RFC 7515 4.1.11): a list of unique strings, every entry a
  // parameter this verifier understands, every named parameter present
  // in the header.
  const critRaw = header['crit']
  if (!Array.isArray(critRaw)) {
    throw new Error('crit must be a list of strings')
  }
  const crit: string[] = []
  const seen = new Set<string>()
  for (const c of critRaw) {
    if (typeof c !== 'string') {
      throw new Error('crit must be a list of strings')
    }
    if (seen.has(c)) {
      throw new Error('crit must not contain duplicate parameters')
    }
    seen.add(c)
    crit.push(c)
  }
  if (!seen.has(CRIT_LABEL)) {
    throw new Error(`crit must include ${JSON.stringify(CRIT_LABEL)}`)
  }
  for (const c of crit) {
    if (c !== CRIT_LABEL && c !== PQ1_PROFILE) {
      throw new PqUnknownProfileError(
        `crit lists ${JSON.stringify(c)}, which this verifier does not ` +
          `implement (only ${JSON.stringify(CRIT_LABEL)} and ${JSON.stringify(PQ1_PROFILE)})`,
      )
    }
  }
  for (const c of crit) {
    if (!(c in header)) {
      throw new Error(`critical header parameter ${c} named in crit but absent`)
    }
  }

  // Profile pin: the declared parameter set must be exactly the one
  // this verifier implements, and the declaration must be crit-listed.
  const declared = header[PQ1_PROFILE]
  if (typeof declared !== 'string' || declared !== PQ1_ALGORITHM) {
    throw new PqUnknownProfileError(
      `header declares ${String(declared)}, only ${JSON.stringify(PQ1_ALGORITHM)} is implemented`,
    )
  }
  if (!seen.has(PQ1_PROFILE)) {
    throw new PqUnknownProfileError(
      `profile ${JSON.stringify(PQ1_PROFILE)} is declared but not listed in crit`,
    )
  }
  if (header[CRIT_LABEL] !== 'provenance') {
    throw new Error(`header ${CRIT_LABEL} must be 'provenance'`)
  }

  // The ML-DSA key id is part of the profile: 16-character key id shape.
  const pqk = header['pqk']
  if (typeof pqk !== 'string' || pqk.length !== 16) {
    throw new PqUntrustedKeyError(
      'pq1 receipts must pin a 16-hex-char pqk (ML-DSA-65 key id)',
    )
  }

  if (header['typ'] !== JWS_TYP) {
    throw new Error(`unexpected typ: ${header['typ']}`)
  }

  // Reject any header key outside the fixed set (a vendor extension is
  // only permitted if it is also crit-listed).
  const allowedHeaderKeys = new Set([
    'alg',
    'typ',
    'kid',
    'crit',
    CRIT_LABEL,
    PQ1_PROFILE,
    'pqk',
  ])
  for (const k of Object.keys(header)) {
    if (!allowedHeaderKeys.has(k) && !seen.has(k)) {
      throw new Error(`unexpected JOSE header key: ${k}`)
    }
  }

  // Canonical byte-equality (spec v1 §4.3): the signature binds the
  // on-wire bytes; without re-encoding and comparing, a non-canonical
  // header would still verify.
  if (!bytesEqual(canonicalEncode(header), headerBytes)) {
    throw new Error('JOSE header is not canonical JSON (JCS)')
  }

  return pqk
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false
  return true
}

// ── verification (fail-closed AND rule) ──────────────────────────

/**
 * Verify a pq1 hybrid receipt (verify-only: this port never signs). It
 * enforces, in order:
 *
 * 1. The profile pin: the header must declare "raucle/pq1":
 *    "ml-dsa-65" AND list it in crit. Anything else (an unrecognised
 *    crit-listed parameter, a different parameter set, a declaration
 *    missing from crit) refuses with PqUnknownProfileError before any
 *    signature work.
 * 2. The PQ key pin: 'pqk' must be present at its 16-character key-id
 *    shape and must resolve in the supplied trusted registry, else
 *    PqUntrustedKeyError before any signature work.
 * 3. The slot shape: the signature slot must split into
 *    constant-length components (see splitHybridSignature), else
 *    PqMalformedSlotError.
 * 4. The AND rule: the Ed25519 component AND the ML-DSA-65 component
 *    must both verify over the exact same signing input
 *    (base64url(header) + "." + base64url(payload), the bytes
 *    raucle/pq.py's verify_hybrid receives). One pass and one fail is
 *    PqHybridInvalidError: no downgrade path.
 *
 * Envelope strictness matches the classical verify: header and payload
 * bytes must be canonical JSON (JCS), payload 'typ' must be the v1
 * literal, and header 'kid' must equal payload 'agent_key_id'. The
 * payload semantic field rules (operation/parent constraints, §4) stay
 * with the payload layer: the published pq1 vectors pin a
 * representative canonical payload, not a fully field-valid receipt.
 */
export async function verifyHybrid(
  jws: string,
  ed25519PublicKey: Ed25519PublicKey,
  pqKeys?: PQKeyRegistry,
): Promise<HybridReceipt> {
  const parts = jws.split('.')
  if (parts.length !== 3 && parts.length !== 4) {
    throw new PqMalformedSlotError(
      `a pq1 receipt is a three-segment Compact JWS (or four segments in the ` +
        `legacy dot form), got ${parts.length} segments`,
    )
  }
  const headerBytes = b64uDecodeStrict(parts[0])
  if (headerBytes === null) {
    throw new Error('JWS header is not valid base64url')
  }
  let header: Record<string, unknown>
  try {
    header = JSON.parse(new TextDecoder().decode(headerBytes))
  } catch (e) {
    throw new Error(`JOSE header is not valid JSON: ${(e as Error).message}`)
  }
  if (header === null || typeof header !== 'object' || Array.isArray(header)) {
    throw new Error('JOSE header must be a JSON object')
  }

  const pqk = validatePq1Header(header, headerBytes)

  // Untrusted or missing PQ trust: refuse before any signature work.
  const pqKey = pqKeys?.get(pqk)
  if (pqKey === undefined) {
    throw new PqUntrustedKeyError(
      `pqk ${pqk} does not resolve in the supplied trusted ML-DSA-65 key set`,
    )
  }
  if (
    !(pqKey instanceof Uint8Array) ||
    pqKey.length !== ML_DSA_65_PUBLIC_KEY_LEN
  ) {
    throw new PqUntrustedKeyError(
      `trusted ML-DSA-65 key for pqk ${pqk} must be ${ML_DSA_65_PUBLIC_KEY_LEN} raw bytes, ` +
        `got ${pqKey instanceof Uint8Array ? pqKey.length : typeof pqKey}`,
    )
  }

  if (ed25519PublicKey instanceof Uint8Array && ed25519PublicKey.length !== 32) {
    throw new Error(
      `ed25519 public key must be 32 bytes, got ${ed25519PublicKey.length}`,
    )
  }

  // Payload: canonical byte-equality + the kid binding before trusting
  // anything downstream.
  const payloadBytes = b64uDecodeStrict(parts[1])
  if (payloadBytes === null) {
    throw new Error('JWS payload is not valid base64url')
  }
  let payload: Record<string, unknown>
  try {
    payload = JSON.parse(new TextDecoder().decode(payloadBytes))
  } catch (e) {
    throw new Error(`JWS payload is not valid JSON: ${(e as Error).message}`)
  }
  if (payload === null || typeof payload !== 'object' || Array.isArray(payload)) {
    throw new Error('JWS payload must be a JSON object')
  }
  if (!bytesEqual(canonicalEncode(payload), payloadBytes)) {
    throw new Error('JWS payload is not canonical JSON (JCS)')
  }
  if (header['kid'] !== payload['agent_key_id']) {
    throw new Error('header.kid != payload.agent_key_id (§3)')
  }

  // Slot shape before any signature work.
  let signatureSlot = parts[2]
  if (parts.length === 4) {
    // Legacy emission (verify-only deprecation window): the slot
    // itself carries the dot-separated two-segment form.
    signatureSlot = parts[2] + '.' + parts[3]
  }
  const { edSignature, mldsaSignature } = splitHybridSignature(signatureSlot)

  // The AND rule: both components over the exact same signing input.
  const signingInput = enc(parts[0] + '.' + parts[1])
  const edOk = await ed25519Verify(ed25519PublicKey, edSignature, signingInput)
  if (!edOk) {
    throw new PqHybridInvalidError('the Ed25519 component failed verification')
  }
  if (!mldsa65Verify(pqKey, mldsaSignature, signingInput)) {
    throw new PqHybridInvalidError('the ML-DSA-65 component failed verification')
  }
  return { signingInput: parts[0] + '.' + parts[1], edSignature, mldsaSignature }
}

function enc(s: string): Uint8Array<ArrayBuffer> {
  const u = new TextEncoder().encode(s)
  const out = new Uint8Array(u.length)
  out.set(u)
  return out
}
