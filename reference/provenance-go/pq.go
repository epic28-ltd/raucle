// pq.go implements verify-only support for the raucle/pq1 hybrid
// signature profile (docs/spec/provenance/v1/pq1-hybrid.md).
//
// A receipt minted under the raucle/pq1 profile is signed by BOTH an
// Ed25519 key and an ML-DSA-65 key (FIPS 204, category 3, RFC 9964
// naming). The receipt is valid only if both signatures verify over the
// same bytes: hybrid with AND semantics, an attacker must break both
// constructions. The classical layer also protects the PQ side from any
// implementation defect, and vice versa.
//
// This port VERIFIES and never signs: FIPS 204 ML-DSA signing is hedged
// (randomised), so reference receipts are not byte-reproducible and the
// cross-language vector contract is verification-based (the ports
// derive the same keys from the seeds, byte-match the deterministic
// prefix, and verify each reference signature under those keys).
//
// Wire format (single-segment concatenation form, RFC 7515 conformant):
//
//	<base64url(header)>.<base64url(payload)>.<base64url(slot)>
//	slot = ed25519-sig (64 bytes) || mldsa-65-sig (3309 bytes)
//
// Constant component lengths make the framing deterministic: no length
// prefix, no delimiter. A standard JOSE parser sees a valid three-segment
// Compact JWS and must refuse the receipt on the crit-listed
// "raucle/pq1" parameter it does not implement (RFC 7515 4.1.11); this
// package implements the profile, so it splits the slot by constant
// lengths instead. The legacy four-segment dot form
// (<base64url(ed)>.<base64url(mldsa)> in the slot) is accepted for
// verification only during the deprecation window; it is never an
// emission target and removal is scheduled with the pq1 vector freeze.
//
// Refusals are fail-closed and ordered before any signature work:
// unknown/unsupported profiles and untrusted or missing pqk key ids
// fail first, then slot shape, then the AND of both component
// verifications. There is no downgrade path: a hybrid receipt with a
// valid Ed25519 component but a missing or invalid ML-DSA component is
// INVALID, never classically accepted.
package provenance

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

// Wire-format constants for the raucle/pq1 hybrid profile.
const (
	// PQ1Profile is the JOSE profile marker. It must appear in the header
	// AND be listed in crit (RFC 7515 4.1.11: a verifier that does not
	// implement a crit-listed parameter must refuse the JWS).
	PQ1Profile = "raucle/pq1"

	// PQ1Algorithm is the ML-DSA parameter set of the profile (RFC 9964
	// JOSE name).
	PQ1Algorithm = "ml-dsa-65"

	// Ed25519SigLen is the Ed25519 signature length in bytes (RFC 8032).
	Ed25519SigLen = 64

	// MLDSA65SigLen is the ML-DSA-65 signature length in bytes (FIPS 204).
	MLDSA65SigLen = 3309

	// PQ1ConcatLen is the raw byte length of the current pq1 signature
	// slot payload (Ed25519SigLen + MLDSA65SigLen). Both component
	// lengths are constants, so the framing is deterministic with no
	// length prefix and no delimiter.
	PQ1ConcatLen = Ed25519SigLen + MLDSA65SigLen
)

// pq1 verification fails closed with distinct error classes
// (errors.Is distinguishes them). Envelope defects outside these classes
// surface as ordinary verification errors, matching the classical path.
var (
	// ErrUnknownProfile is returned before any signature work when a JWS
	// names a profile this verifier does not implement: an unrecognised
	// crit-listed parameter, a declared marker with an unexpected
	// parameter-set value, or a declaration that is not crit-listed
	// (RFC 7515 4.1.11 refuse-don't-guess).
	ErrUnknownProfile = errors.New(
		"provenance: unrecognised critical profile (RFC 7515 4.1.11 refuse before any signature work)")

	// ErrUntrustedPQKey is returned before any signature work when the
	// pq1 header does not pin a usable 'pqk' (missing or wrong shape) or
	// when the pinned key id resolves to nothing in the supplied trusted
	// ML-DSA-65 key set. Missing ML-DSA trust never degrades to a
	// classical pass.
	ErrUntrustedPQKey = errors.New(
		"provenance: untrusted or missing ML-DSA-65 'pqk' key id")

	// ErrMalformedSlot is returned when the pq1 signature slot does not
	// decode to the constant-length form: exactly 64 || 3309 raw bytes
	// for the single-segment concatenation, or two constant-length
	// segments for the legacy dot form.
	ErrMalformedSlot = errors.New(
		"provenance: malformed pq1 signature slot (constant lengths 64 + 3309)")

	// ErrHybridInvalid is returned when the slot decodes and frames
	// correctly but at least one component signature fails. The AND
	// rule: either component alone is invalid.
	ErrHybridInvalid = errors.New(
		"provenance: hybrid receipt invalid (Ed25519 AND ML-DSA-65 must both verify)")
)

// PQKeyRegistry resolves ML-DSA-65 public keys by key id for pq1
// verification, mirroring the trust registry's dual-key entries (a
// registry entry carries both keys and both key ids per issuer).
type PQKeyRegistry map[string]*mldsa65.PublicKey

// HybridReceipt is the result of a successful pq1 hybrid verification.
type HybridReceipt struct {
	// SigningInput is the exact ASCII Compact JWS signing input
	// (base64url(header) + "." + base64url(payload)) that BOTH
	// components signed: the same bytes raucle/pq.py's verify_hybrid
	// verifies.
	SigningInput string

	// EdSignature is the verified Ed25519 component (64 bytes).
	EdSignature []byte

	// MLDSASignature is the verified ML-DSA-65 component (3309 bytes).
	MLDSASignature []byte
}

// SplitHybridSignature splits a pq1 signature slot into its Ed25519 and
// ML-DSA-65 components. Both wire shapes are accepted:
//
//   - current emission: ONE base64url segment decoding to exactly
//     PQ1ConcatLen (3373) raw bytes; Ed25519 occupies the first
//     Ed25519SigLen (64) bytes, ML-DSA-65 the remaining MLDSA65SigLen
//     (3309) bytes: constant lengths, no length prefix, no delimiter;
//   - legacy dot form (verify-only during the deprecation window): TWO
//     base64url segments joined by a literal ".", each at its
//     component's exact length.
//
// Fail-closed: wrong segment count, wrong length and undecodable
// base64url all return ErrMalformedSlot.
func SplitHybridSignature(slot string) (edSig, pqSig []byte, err error) {
	if strings.Contains(slot, ".") {
		// Legacy dot form (verify-only deprecation window).
		parts := splitN(slot, '.')
		if len(parts) != 2 {
			return nil, nil, fmt.Errorf(
				"%w: legacy dot-form pq1 slot must hold exactly two dot-separated segments, got %d",
				ErrMalformedSlot, len(parts))
		}
		edSig, err = b64uDecode(parts[0])
		if err != nil {
			return nil, nil, fmt.Errorf("%w: legacy Ed25519 segment is not valid base64url: %v",
				ErrMalformedSlot, err)
		}
		pqSig, err = b64uDecode(parts[1])
		if err != nil {
			return nil, nil, fmt.Errorf("%w: legacy ML-DSA segment is not valid base64url: %v",
				ErrMalformedSlot, err)
		}
		if len(edSig) != Ed25519SigLen {
			return nil, nil, fmt.Errorf("%w: Ed25519 component must be %d bytes, got %d",
				ErrMalformedSlot, Ed25519SigLen, len(edSig))
		}
		if len(pqSig) != MLDSA65SigLen {
			return nil, nil, fmt.Errorf("%w: ML-DSA-65 component must be %d bytes, got %d",
				ErrMalformedSlot, MLDSA65SigLen, len(pqSig))
		}
		return edSig, pqSig, nil
	}
	// Current emission: one segment over the raw concatenation.
	raw, err := b64uDecode(slot)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: signature slot is not valid base64url: %v",
			ErrMalformedSlot, err)
	}
	if len(raw) != PQ1ConcatLen {
		return nil, nil, fmt.Errorf(
			"%w: signature slot must decode to exactly %d bytes (%d Ed25519 + %d ML-DSA-65), got %d",
			ErrMalformedSlot, PQ1ConcatLen, Ed25519SigLen, MLDSA65SigLen, len(raw))
	}
	return raw[:Ed25519SigLen], raw[Ed25519SigLen:], nil
}

// HybridVerify verifies a pq1 hybrid receipt (verify-only: this port
// never signs). It enforces, in order:
//
//  1. The profile pin: the header must declare "raucle/pq1":
//     "ml-dsa-65" AND list it in crit. Anything else (an unrecognised
//     crit-listed parameter, a different parameter set, a declaration
//     missing from crit) refuses with ErrUnknownProfile before any
//     signature work.
//  2. The PQ key pin: 'pqk' must be present at its 16-character key-id
//     shape and must resolve in the supplied trusted registry, else
//     ErrUntrustedPQKey before any signature work.
//  3. The slot shape: the signature slot must split into constant-length
//     components (see SplitHybridSignature), else ErrMalformedSlot.
//  4. The AND rule: the Ed25519 component AND the ML-DSA-65 component
//     must both verify over the exact same signing input
//     (base64url(header) + "." + base64url(payload), the bytes
//     raucle/pq.py's verify_hybrid receives). One pass and one fail is
//     ErrHybridInvalid: no downgrade path.
//
// Envelope strictness matches the classical Verify: header and payload
// bytes must be canonical JSON (JCS), payload 'typ' must be the v1
// literal, and header 'kid' must equal payload 'agent_key_id'. The
// payload semantic field rules (operation/parent constraints, 3) stay
// with the payload layer: the published pq1 vectors pin a representative
// canonical payload, not a fully field-valid receipt.
func HybridVerify(jws string, pub ed25519.PublicKey, pqKeys PQKeyRegistry) (HybridReceipt, error) {
	parts := splitN(jws, '.')
	if len(parts) != 3 && len(parts) != 4 {
		return HybridReceipt{}, fmt.Errorf(
			"%w: a pq1 receipt is a three-segment Compact JWS (or four segments in the legacy dot form), got %d segments",
			ErrMalformedSlot, len(parts))
	}
	headerBytes, err := b64uDecode(parts[0])
	if err != nil {
		return HybridReceipt{}, err
	}
	var header map[string]any
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return HybridReceipt{}, err
	}

	pqk, err := validatePQ1Header(header, headerBytes)
	if err != nil {
		return HybridReceipt{}, err
	}
	pqPub, ok := pqKeys[pqk]
	if !ok || pqPub == nil {
		return HybridReceipt{}, fmt.Errorf(
			"%w: pqk %q does not resolve in the supplied trusted ML-DSA-65 key set",
			ErrUntrustedPQKey, pqk)
	}
	if len(pub) != ed25519.PublicKeySize {
		return HybridReceipt{}, fmt.Errorf(
			"ed25519 public key must be %d bytes, got %d", ed25519.PublicKeySize, len(pub))
	}

	// Decode the payload and enforce the canonical bytes + the kid
	// binding before trusting anything downstream.
	payloadBytes, err := b64uDecode(parts[1])
	if err != nil {
		return HybridReceipt{}, err
	}
	var payload map[string]any
	if err := json.Unmarshal(payloadBytes, &payload); err != nil {
		return HybridReceipt{}, err
	}
	canonPayload, err := canonicalEncode(payload)
	if err != nil {
		return HybridReceipt{}, err
	}
	if !bytes.Equal(canonPayload, payloadBytes) {
		return HybridReceipt{}, fmt.Errorf("JWS payload is not canonical JSON (JCS)")
	}
	p, err := payloadFromMap(payload)
	if err != nil {
		return HybridReceipt{}, err
	}
	if header["kid"] != p.AgentKeyID {
		return HybridReceipt{}, fmt.Errorf("header.kid != payload.agent_key_id (spec v1 3)")
	}

	// Slot shape before any signature work.
	signatureSlot := parts[2]
	if len(parts) == 4 {
		// Legacy emission (verify-only deprecation window): the slot
		// itself carries the dot-separated two-segment form.
		signatureSlot = parts[2] + "." + parts[3]
	}
	edSig, pqSig, err := SplitHybridSignature(signatureSlot)
	if err != nil {
		return HybridReceipt{}, err
	}

	// The AND rule: both components over the exact same signing input.
	signingInput := parts[0] + "." + parts[1]
	if !ed25519.Verify(pub, []byte(signingInput), edSig) {
		return HybridReceipt{}, fmt.Errorf("%w: the Ed25519 component failed verification",
			ErrHybridInvalid)
	}
	if !mldsa65.Verify(pqPub, []byte(signingInput), nil, pqSig) {
		return HybridReceipt{}, fmt.Errorf("%w: the ML-DSA-65 component failed verification",
			ErrHybridInvalid)
	}
	return HybridReceipt{
		SigningInput:   signingInput,
		EdSignature:    edSig,
		MLDSASignature: pqSig,
	}, nil
}

// validatePQ1Header enforces the pq1 envelope header and returns the
// pinned 'pqk' key id. Every check here runs before any signature work;
// profile refusals are typed ErrUnknownProfile, key-id refusals are
// ErrUntrustedPQKey.
func validatePQ1Header(header map[string]any, headerBytes []byte) (string, error) {
	if header["alg"] != "EdDSA" {
		return "", fmt.Errorf("unsupported alg: %v", header["alg"])
	}

	// crit (RFC 7515 4.1.11): a list of unique strings, every entry a
	// parameter this verifier understands, every named parameter present
	// in the header.
	critAny, ok := header["crit"].([]any)
	if !ok {
		return "", fmt.Errorf("crit must be a list of strings")
	}
	crit := make([]string, 0, len(critAny))
	seen := map[string]bool{}
	for _, c := range critAny {
		s, isStr := c.(string)
		if !isStr {
			return "", fmt.Errorf("crit must be a list of strings")
		}
		if seen[s] {
			return "", fmt.Errorf("crit must not contain duplicate parameters")
		}
		seen[s] = true
		crit = append(crit, s)
	}
	if !seen[critLabel] {
		return "", fmt.Errorf("crit must include %q", critLabel)
	}
	for _, c := range crit {
		if c != critLabel && c != PQ1Profile {
			return "", fmt.Errorf(
				"%w: crit lists %q, which this verifier does not implement (only %q and %q)",
				ErrUnknownProfile, c, critLabel, PQ1Profile)
		}
	}
	for _, c := range crit {
		if _, present := header[c]; !present {
			return "", fmt.Errorf("critical header parameter %q named in crit but absent", c)
		}
	}

	// Profile pin: the declared parameter set must be exactly the one
	// this verifier implements, and the declaration must be crit-listed.
	if declared, present := header[PQ1Profile].(string); !present || declared != PQ1Algorithm {
		return "", fmt.Errorf(
			"%w: header declares %v, only %q is implemented", ErrUnknownProfile,
			header[PQ1Profile], PQ1Algorithm)
	}
	if !seen[PQ1Profile] {
		return "", fmt.Errorf(
			"%w: profile %q is declared but not listed in crit", ErrUnknownProfile, PQ1Profile)
	}
	if header[critLabel] != "provenance" {
		return "", fmt.Errorf("header %q must be %q", critLabel, "provenance")
	}

	// The ML-DSA key id is part of the profile: 16-character key id shape.
	pqk, ok := header["pqk"].(string)
	if !ok || len(pqk) != 16 {
		return "", fmt.Errorf(
			"%w: pq1 receipts must pin a 16-hex-char 'pqk' (ML-DSA-65 key id)",
			ErrUntrustedPQKey)
	}

	if header["typ"] != jwsTyp {
		return "", fmt.Errorf("unexpected typ: %v", header["typ"])
	}

	// Reject any header key outside the fixed set (a vendor extension is
	// only permitted if it is also crit-listed).
	allowedHeaderKeys := map[string]bool{
		"alg": true, "typ": true, "kid": true, "crit": true,
		critLabel: true, PQ1Profile: true, "pqk": true,
	}
	for k := range header {
		if !allowedHeaderKeys[k] && !seen[k] {
			return "", fmt.Errorf("unexpected JOSE header key: %s", k)
		}
	}

	// Canonical byte-equality (spec v1 4.3): the signature binds the
	// on-wire bytes; without re-encoding and comparing, a non-canonical
	// header would still verify.
	canonHeader, err := canonicalEncode(header)
	if err != nil {
		return "", err
	}
	if !bytes.Equal(canonHeader, headerBytes) {
		return "", fmt.Errorf("JOSE header is not canonical JSON (JCS)")
	}
	return pqk, nil
}
