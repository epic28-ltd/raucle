package provenance

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

// The pq1 vectors are the cross-language coordination point
// (docs/spec/provenance/v1/pq1-hybrid.md + pq1-test-vectors.json, pinned
// by scripts/gen_pq1_test_vectors.py). FIPS 204 ML-DSA signing is hedged
// (randomised), so the reference receipts are NOT byte-reproducible: the
// contract is (a) derive the same keys from the seeds, (b) byte-match
// the deterministic prefix, and (c) VERIFY each reference signature
// under those keys. This port verifies only; it never signs.
type pq1VectorFile struct {
	SpecVersion                string              `json:"spec_version"`
	GeneratorVersion           string              `json:"generator_version"`
	Profile                    string              `json:"profile"`
	Algorithm                  string              `json:"algorithm"`
	EdSeedHex                  string              `json:"ed_seed_hex"`
	PQSeedHex                  string              `json:"pq_seed_hex"`
	EdPublicKeyHex             string              `json:"ed_public_key_hex"`
	PQPublicKeyHex             string              `json:"pq_public_key_hex"`
	PQKeyID                    string              `json:"pq_key_id"`
	DeterministicPrefix        string              `json:"deterministic_prefix"`
	ReferenceJWS               string              `json:"reference_jws"`
	ReferenceReceiptHash       string              `json:"reference_receipt_hash"`
	LegacyReferenceJWS         string              `json:"legacy_reference_jws"`
	LegacyReferenceReceiptHash string              `json:"legacy_reference_receipt_hash"`
	DeprecationWindow          string              `json:"deprecation_window"`
	VerificationContract       string              `json:"verification_contract"`
	Vectors                    []pq1Vector         `json:"vectors"`
	NegativeVectors            []pq1NegativeVector `json:"negative_vectors"`
}

type pq1Vector struct {
	Name                          string   `json:"name"`
	Description                   string   `json:"description"`
	ExpectedSegments              int      `json:"expected_segments"`
	ExpectedSignatureSlotSegments int      `json:"expected_signature_slot_segments"`
	ExpectedConcatLen             int      `json:"expected_concat_len"`
	ExpectedEDSignatureLen        int      `json:"expected_ed_signature_len"`
	ExpectedPQSignatureLen        int      `json:"expected_pq_signature_len"`
	ExpectedKid                   string   `json:"expected_kid"`
	ExpectedPQK                   string   `json:"expected_pqk"`
	ExpectedCrit                  []string `json:"expected_crit"`
	LegacyVerifyOnly              bool     `json:"legacy_verify_only"`
}

type pq1NegativeVector struct {
	Name          string    `json:"name"`
	Description   string    `json:"description"`
	InputJWS      string    `json:"input_jws"`
	Flip          *flipSpec `json:"flip"`
	MustReject    bool      `json:"must_reject"`
	BytesState    string    `json:"bytes_state"`
	InputSegments int       `json:"input_segments"`
}

// Byte-flip convention (documented in the vector file): legacy
// verify-only vectors carry UNFLIPPED input_jws bytes plus a declared
// flip the port applies before verification; current-form vectors carry
// input_jws bytes ALREADY flipped (bytes_state pre_flipped, no flip
// key). Bytes are read as-is unless bytes_state says otherwise.
type flipSpec struct {
	Segment any `json:"segment"` // segment index (0-based), or "signature_slot"
	Byte    int `json:"byte"`
	Xor     int `json:"xor"`
}

func loadPQ1Vectors(t *testing.T) pq1VectorFile {
	t.Helper()
	path := filepath.Join("..", "..", "docs", "spec", "provenance", "v1", "pq1-test-vectors.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read pq1 vectors: %v", err)
	}
	var vf pq1VectorFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatalf("unmarshal pq1 vectors: %v", err)
	}
	if vf.Profile != PQ1Profile || vf.Algorithm != PQ1Algorithm {
		t.Fatalf("vector file pins %q / %q, this port implements %q / %q",
			vf.Profile, vf.Algorithm, PQ1Profile, PQ1Algorithm)
	}
	if len(vf.NegativeVectors) == 0 || len(vf.Vectors) != 2 {
		t.Fatalf("unexpected vector shape: %d positive, %d negative", len(vf.Vectors), len(vf.NegativeVectors))
	}
	return vf
}

// pq1VectorKeys derives both key pairs from the vector seeds and
// re-checks the public-key pins the vectors publish.
func pq1VectorKeys(t *testing.T, vf pq1VectorFile) (ed25519.PublicKey, *mldsa65.PublicKey) {
	t.Helper()
	edSeed, err := hex.DecodeString(vf.EdSeedHex)
	if err != nil || len(edSeed) != ed25519.SeedSize {
		t.Fatalf("bad ed_seed_hex: %v", err)
	}
	pqSeed, err := hex.DecodeString(vf.PQSeedHex)
	if err != nil || len(pqSeed) != mldsa65.SeedSize {
		t.Fatalf("bad pq_seed_hex: %v", err)
	}
	edPriv := ed25519.NewKeyFromSeed(edSeed)
	edPub, ok := edPriv.Public().(ed25519.PublicKey)
	if !ok {
		t.Fatal("seed-derived key is not an Ed25519 public key")
	}
	if got := hex.EncodeToString(edPub); got != vf.EdPublicKeyHex {
		t.Fatalf("Ed25519 public key does not match the vector pin:\n got=%s\nwant=%s",
			got, vf.EdPublicKeyHex)
	}
	var pqSeed32 [mldsa65.SeedSize]byte
	copy(pqSeed32[:], pqSeed)
	pqPub, _ := mldsa65.NewKeyFromSeed(&pqSeed32)
	if got := hex.EncodeToString(pqPub.Bytes()); got != vf.PQPublicKeyHex {
		t.Fatalf("ML-DSA-65 public key does not match the vector pin:\n got=%s\nwant=%s",
			got, vf.PQPublicKeyHex)
	}
	// pqk is the first 16 hex chars of sha256 over the raw public key,
	// the same construction the Python reference uses for both key types.
	if got := keyIDFromPublic(pqPub.Bytes()); got != vf.PQKeyID {
		t.Fatalf("derived pqk mismatch: got=%s want=%s", got, vf.PQKeyID)
	}
	return edPub, pqPub
}

func keyIDFromPublic(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])[:16]
}

func isHex(s string) bool {
	_, err := hex.DecodeString(s)
	return err == nil
}

// TestPQ1VerifyReferenceVectors is the core verify-only contract: both
// reference receipts (current single-segment form and legacy dot form)
// verify under the seed-derived keys, and the deterministic prefix is
// byte-identical to the JWS signing input.
func TestPQ1VerifyReferenceVectors(t *testing.T) {
	vf := loadPQ1Vectors(t)
	edPub, pqPub := pq1VectorKeys(t, vf)
	registry := PQKeyRegistry{vf.PQKeyID: pqPub}

	if !strings.HasPrefix(vf.ReferenceJWS, vf.DeterministicPrefix+".") {
		t.Fatal("deterministic_prefix is not the reference JWS signing input")
	}
	if !strings.HasPrefix(vf.LegacyReferenceJWS, vf.DeterministicPrefix+".") {
		t.Fatal("deterministic_prefix is not the legacy reference signing input")
	}

	hr, err := HybridVerify(vf.ReferenceJWS, edPub, registry)
	if err != nil {
		t.Fatalf("verify reference_jws: %v", err)
	}
	if hr.SigningInput != vf.DeterministicPrefix {
		t.Fatal("verified signing input != deterministic_prefix")
	}
	if len(hr.EdSignature) != Ed25519SigLen || len(hr.MLDSASignature) != MLDSA65SigLen {
		t.Fatalf("component lengths: %d / %d", len(hr.EdSignature), len(hr.MLDSASignature))
	}

	hrLegacy, err := HybridVerify(vf.LegacyReferenceJWS, edPub, registry)
	if err != nil {
		t.Fatalf("verify legacy_reference_jws: %v", err)
	}
	if hrLegacy.SigningInput != vf.DeterministicPrefix {
		t.Fatal("legacy signing input != deterministic_prefix")
	}
}

// TestPQ1EnvelopeChecks asserts the envelope pins the vectors declare:
// profile/algorithm names, crit contents, key-id pins, segment counts,
// and the constant component lengths, plus the fail-closed refusal when
// the pinned pqk is not the key the verifier holds.
func TestPQ1EnvelopeChecks(t *testing.T) {
	vf := loadPQ1Vectors(t)
	edPub, pqPub := pq1VectorKeys(t, vf)

	for _, v := range vf.Vectors {
		t.Run(v.Name, func(t *testing.T) {
			jws := vf.ReferenceJWS
			if v.LegacyVerifyOnly {
				jws = vf.LegacyReferenceJWS
			}
			segs := strings.Split(jws, ".")
			if len(segs) != v.ExpectedSegments {
				t.Fatalf("segments = %d, vector expects %d", len(segs), v.ExpectedSegments)
			}
			if v.ExpectedSignatureSlotSegments != 0 {
				if n, _ := slotSegmentCount(strings.Join(segs[2:], ".")); n != v.ExpectedSignatureSlotSegments {
					t.Fatalf("signature slot segments = %d, vector expects %d", n, v.ExpectedSignatureSlotSegments)
				}
			} else if v.LegacyVerifyOnly {
				if n, _ := slotSegmentCount(strings.Join(segs[2:], ".")); n != 2 {
					t.Fatalf("legacy verify-only vector must have a two-segment slot, got %d segments", n)
				}
			}
			// Decode the header without verifying and assert its pins.
			var header map[string]any
			hb, _ := b64uDecode(segs[0])
			if err := json.Unmarshal(hb, &header); err != nil {
				t.Fatal(err)
			}
			if header[PQ1Profile] != PQ1Algorithm {
				t.Fatalf("header %s = %v, want %q", PQ1Profile, header[PQ1Profile], PQ1Algorithm)
			}
			critAny, _ := header["crit"].([]any)
			if len(critAny) != len(v.ExpectedCrit) {
				t.Fatalf("crit = %v, want %v", critAny, v.ExpectedCrit)
			}
			for i, want := range v.ExpectedCrit {
				if critAny[i] != want {
					t.Fatalf("crit[%d] = %v, want %q", i, critAny[i], want)
				}
			}
			if header["pqk"] != v.ExpectedPQK {
				t.Fatalf("header pqk = %v, want %q", header["pqk"], v.ExpectedPQK)
			}
			if header["kid"] != v.ExpectedKid {
				t.Fatalf("header kid = %v, want %q", header["kid"], v.ExpectedKid)
			}
			if len(v.ExpectedCrit) > 0 && vf.PQKeyID == v.ExpectedPQK && !isHex(vf.PQKeyID) {
				t.Fatal("pqk pin must be hex")
			}
			// Verify against a registry holding a different key id only:
			// fail-closed, before any signature work.
			other := PQKeyRegistry{"0000000000000000": pqPub}
			if _, err := HybridVerify(jws, edPub, other); !errors.Is(err, ErrUntrustedPQKey) {
				t.Fatalf("unknown pqk must be ErrUntrustedPQKey, got %v", err)
			}
		})
	}
}

// slotSegmentCount counts the dot-joined segments of a signature slot
// (1 for the concatenation form, 2 for the legacy dot form).
func slotSegmentCount(slot string) (int, error) {
	if strings.Contains(slot, ".") {
		return len(strings.Split(slot, ".")), nil
	}
	return 1, nil
}

// applyVectorFlip rewrites input bytes per the vector convention: the
// declared flip applies only when bytes_state is unflipped_declared;
// pre_flipped and unmarked bytes are read as-is.
func applyVectorFlip(t *testing.T, v pq1NegativeVector) string {
	t.Helper()
	if v.Flip == nil {
		return v.InputJWS
	}
	if v.BytesState != "unflipped_declared" {
		t.Fatalf(
			"negative vector %s declares a flip with bytes_state %q: only unflipped_declared carries a flip",
			v.Name, v.BytesState)
	}
	segs := strings.Split(v.InputJWS, ".")
	flipAt := func(b []byte) {
		if v.Flip.Byte >= len(b) {
			t.Fatalf("flip byte %d out of range for a %d-byte segment", v.Flip.Byte, len(b))
		}
		b[v.Flip.Byte] ^= byte(v.Flip.Xor)
	}
	switch idx := v.Flip.Segment.(type) {
	case string:
		if idx != "signature_slot" {
			t.Fatalf("unknown flip segment %q", idx)
		}
		b, err := b64uDecode(segs[len(segs)-1])
		if err != nil {
			t.Fatal(err)
		}
		flipAt(b)
		segs[len(segs)-1] = b64u(b)
	case float64:
		i := int(idx)
		if i < 0 || i >= len(segs) {
			t.Fatalf("flip segment %d out of range", i)
		}
		b, err := b64uDecode(segs[i])
		if err != nil {
			t.Fatal(err)
		}
		flipAt(b)
		segs[i] = b64u(b)
	default:
		t.Fatalf("flip segment %v is neither an index nor signature_slot", v.Flip.Segment)
	}
	return strings.Join(segs, ".")
}

// TestPQ1NegativeVectors proves the fail-closed behaviour on the
// committed negative vectors, with the typed error classes the port
// declares: malformed slot for downgrade/truncation, ErrHybridInvalid
// when the AND rule fails (any tamper where the slot still frames).
func TestPQ1NegativeVectors(t *testing.T) {
	vf := loadPQ1Vectors(t)
	edPub, pqPub := pq1VectorKeys(t, vf)
	registry := PQKeyRegistry{vf.PQKeyID: pqPub}

	wantClass := map[string]error{
		"downgrade_strips_pq_segment":     ErrMalformedSlot, // 64-byte single-segment slot for a pq1 header
		"downgrade_truncates_concat_slot": ErrMalformedSlot, // 64-byte single-segment slot for a pq1 header
		"ed_signature_flipped":            ErrHybridInvalid, // AND rule: PQ half passes, classical fails
		"pq_signature_flipped":            ErrHybridInvalid, // AND rule: classical half passes, PQ fails
		"component_order_swapped":         ErrHybridInvalid, // framing-valid, Ed25519 over wrong bytes
		"ed_component_flipped_concat":     ErrHybridInvalid, // AND rule
		"pq_component_flipped_concat":     ErrHybridInvalid, // AND rule
	}
	if len(wantClass) != len(vf.NegativeVectors) {
		t.Fatalf("committed negative vector set changed: %d entries, classifications cover %d",
			len(vf.NegativeVectors), len(wantClass))
	}

	for _, v := range vf.NegativeVectors {
		t.Run(v.Name, func(t *testing.T) {
			if !v.MustReject {
				t.Fatal("negative vector must set must_reject")
			}
			input := applyVectorFlip(t, v)
			want, ok := wantClass[v.Name]
			if !ok {
				t.Fatalf("no classification for negative vector %s", v.Name)
			}
			if _, err := HybridVerify(input, edPub, registry); !errors.Is(err, want) {
				t.Fatalf("expected error class %v, got: %v", want, err)
			}
		})
	}
}

// TestPQ1RejectsTamperedCases builds the tampered cases in-test from the
// reference instance: byte-flip, truncated slot, stripped ML-DSA
// segment, missing PQ keys. All refuse.
func TestPQ1RejectsTamperedCases(t *testing.T) {
	vf := loadPQ1Vectors(t)
	edPub, pqPub := pq1VectorKeys(t, vf)
	registry := PQKeyRegistry{vf.PQKeyID: pqPub}

	segs := strings.Split(vf.ReferenceJWS, ".")
	slotBytes, err := b64uDecode(segs[2])
	if err != nil || len(slotBytes) != PQ1ConcatLen {
		t.Fatalf("reference slot decode: %v (len %d)", err, len(slotBytes))
	}

	flipAndReencode := func(b []byte, at int) string {
		buf := append([]byte(nil), b...)
		buf[at] ^= 0xff
		return segs[0] + "." + segs[1] + "." + b64u(buf)
	}

	cases := []struct {
		name  string
		input string
		by    error
	}{
		{"byte_flip_in_ed_half",
			flipAndReencode(slotBytes, 10), ErrHybridInvalid},
		{"byte_flip_in_pq_half",
			flipAndReencode(slotBytes, Ed25519SigLen+1500), ErrHybridInvalid},
		{"truncated_slot_drops_last_byte",
			segs[0] + "." + segs[1] + "." + b64u(slotBytes[:PQ1ConcatLen-1]), ErrMalformedSlot},
		{"stripped_mldsa_segment_slot",
			segs[0] + "." + segs[1] + "." + b64u(slotBytes[:Ed25519SigLen]), ErrMalformedSlot},
		{"missing_pq_keys",
			vf.ReferenceJWS, ErrUntrustedPQKey},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			keys := registry
			if tc.name == "missing_pq_keys" {
				keys = PQKeyRegistry{} // verifier holds no ML-DSA keys at all
			}
			if _, err := HybridVerify(tc.input, edPub, keys); !errors.Is(err, tc.by) {
				t.Fatalf("expected %v, got: %v", tc.by, err)
			}
		})
	}

	// nil registry: same missing-keys refusal, never a classical pass.
	if _, err := HybridVerify(vf.ReferenceJWS, edPub, nil); !errors.Is(err, ErrUntrustedPQKey) {
		t.Fatalf("nil PQ registry must be ErrUntrustedPQKey, got %v", err)
	}
}

// TestPQ1ProfileRefusals: any profile that is not exactly this port's
// implementation refuses BEFORE any signature work.
func TestPQ1ProfileRefusals(t *testing.T) {
	vf := loadPQ1Vectors(t)
	edPub, pqPub := pq1VectorKeys(t, vf)
	registry := PQKeyRegistry{vf.PQKeyID: pqPub}

	rewriteHeader := func(jws string, f func(hay string) string) string {
		segs := strings.Split(jws, ".")
		hb, err := b64uDecode(segs[0])
		if err != nil {
			t.Fatal(err)
		}
		nb := f(string(hb))
		if nb == string(hb) {
			t.Fatal("rewrite produced no change")
		}
		return b64u([]byte(nb)) + "." + segs[1] + "." + segs[2]
	}

	cases := []struct {
		name string
		jws  string
	}{
		{"declares_a_different_parameter_set",
			rewriteHeader(vf.ReferenceJWS, func(h string) string {
				return strings.Replace(h, `"ml-dsa-65"`, `"ml-dsa-87"`, 1)
			})},
		{"crit_lists_unknown_profile",
			rewriteHeader(vf.ReferenceJWS, func(h string) string {
				return strings.Replace(h, `"raucle/pq1"`, `"raucle/pq9"`, 1)
			})},
		{"profile_not_listed_in_crit",
			rewriteHeader(vf.ReferenceJWS, func(h string) string {
				return strings.Replace(h, `"raucle/v1","raucle/pq1"`, `"raucle/v1"`, 1)
			})},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := HybridVerify(tc.jws, edPub, registry)
			if !errors.Is(err, ErrUnknownProfile) {
				t.Fatalf("expected ErrUnknownProfile, got: %v", err)
			}
		})
	}
}

// TestPQ1RejectsTamperedPQK: a receipt whose header pins a key id not
// held by the verifier refuses before any signature work.
func TestPQ1RejectsTamperedPQK(t *testing.T) {
	vf := loadPQ1Vectors(t)
	edPub, pqPub := pq1VectorKeys(t, vf)
	registry := PQKeyRegistry{vf.PQKeyID: pqPub}

	segs := strings.Split(vf.ReferenceJWS, ".")
	hb, err := b64uDecode(segs[0])
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(hb), vf.PQKeyID) {
		t.Fatalf("header does not carry the expected pqk")
	}
	tampered := strings.Replace(string(hb), vf.PQKeyID, "0123456789abcdef", 1)
	if tampered == string(hb) {
		t.Fatal("pqk rewrite produced no change")
	}
	jws := b64u([]byte(tampered)) + "." + segs[1] + "." + segs[2]
	if _, err := HybridVerify(jws, edPub, registry); !errors.Is(err, ErrUntrustedPQKey) {
		t.Fatalf("expected ErrUntrustedPQKey, got: %v", err)
	}
}

// TestSplitHybridSignature pins the framing rules of the slot split.
func TestSplitHybridSignature(t *testing.T) {
	vf := loadPQ1Vectors(t)
	segs := strings.Split(vf.ReferenceJWS, ".")
	edSig, pqSig, err := SplitHybridSignature(segs[2])
	if err != nil {
		t.Fatalf("current form: %v", err)
	}
	if len(edSig) != Ed25519SigLen || len(pqSig) != MLDSA65SigLen {
		t.Fatalf("component lengths %d / %d", len(edSig), len(pqSig))
	}
	// Legacy dot form: the same components re-framed with the dot.
	legacy := b64u(edSig) + "." + b64u(pqSig)
	edSig2, pqSig2, err := SplitHybridSignature(legacy)
	if err != nil {
		t.Fatalf("legacy form: %v", err)
	}
	if string(edSig2) != string(edSig) || string(pqSig2) != string(pqSig) {
		t.Fatal("legacy form must split into the same components")
	}

	bad := []struct {
		name string
		slot string
	}{
		{"undecodable", "not-base64url!!"},
		{"too_short", b64u(make([]byte, PQ1ConcatLen-1))},
		{"too_long", b64u(make([]byte, PQ1ConcatLen+1))},
		{"legacy_three_dots", strings.Join([]string{b64u(edSig), b64u(pqSig), b64u(pqSig)}, ".")},
		{"legacy_wrong_lengths", b64u(edSig[:32]) + "." + b64u(pqSig)},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := SplitHybridSignature(tc.slot); !errors.Is(err, ErrMalformedSlot) {
				t.Fatalf("expected ErrMalformedSlot, got %v", err)
			}
		})
	}
}

// TestClassicalVerifyStillRefusesPQ1 pins the downgrade closure from the
// other side: the classical (v1) path must keep refusing a receipt whose
// header declares the pq1 profile, however valid its Ed25519 component
// on its own. The classical implementation is unchanged; this test is
// the guardrail.
func TestClassicalVerifyStillRefusesPQ1(t *testing.T) {
	vf := loadPQ1Vectors(t)
	edPub, _ := pq1VectorKeys(t, vf)
	if _, err := Verify(vf.ReferenceJWS, edPub); err == nil {
		t.Fatal("classical verifier must not accept a pq1 hybrid receipt")
	}
	if _, err := Verify(vf.LegacyReferenceJWS, edPub); err == nil {
		t.Fatal("classical verifier must not accept a legacy pq1 receipt")
	}
}
