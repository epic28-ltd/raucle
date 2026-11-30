"""Tests for the pq1 hybrid passport, receipt-seal and policy-seal surfaces.

Additive hybrid ML-DSA-65 (raucle/pq1, FIPS 204) support for three surfaces:

- passport exports: ``issue_passport(quantum=True)`` with a
  ``HybridRecordSigner`` issuer, ``verify_passport`` fail-closed with the
  named migration knobs (``pq_public_keys``, ``require_pq``),
- the receipt sidecar seal path: ``SegmentedReceiptStore`` under a hybrid
  seal signer writes ``pq_key_id`` + ``pq_signature`` into the ``.meta``
  sidecar (never into a chain segment; the strict envelope contract), and
  ``verify_seal_meta`` enforces the AND of both signatures,
- operator policy seal sidecars: ``seal_file`` under a hybrid signer, and
  ``verify_bytes``/``verify_file_seal`` verifying both components while
  the closed sidecar field set keeps refusing unknown fields.

Every surface gets the same regressions: happy path, tamper, the three
no-downgrade cases (a classical artefact refused by ``require_pq``, a
field-stripped hybrid artefact refused by ``require_pq``, a hybrid
artefact refused when no PQ keys can verify it), backward compatibility
for classical artefacts, and round-trip serialisation. Component sizes
are pinned: an ML-DSA-65 signature is exactly 3309 bytes (FIPS 204), and
anything else fails closed.

Skipped automatically when the runtime's cryptography build has no ML-DSA
support (the same gate as tests/test_pq.py).
"""

import base64
import copy
import json
import os

import pytest

pytest.importorskip("cryptography")

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

from raucle.audit import Ed25519Signer  # noqa: E402
from raucle.passport import (  # noqa: E402
    AgentPassport,
    issue_passport,
    verify_passport,
)
from raucle.policy_seal import (  # noqa: E402
    seal_file,
    seal_path,
    seal_pq_public_keys_from_env,
    verify_bytes,
    verify_file_seal,
)
from raucle.pq import (  # noqa: E402
    ML_DSA_65_SIG_LEN,
    HybridRecordSigner,
    PQUnavailable,
    pq_available,
    pq_generate,
    pq_private_key_pem,
    pq_public_key_hex,
    pq_public_key_pem,
)
from raucle.provenance import AgentIdentity  # noqa: E402
from raucle.receipt_store import (  # noqa: E402
    SegmentedReceiptStore,
    _seal_meta_canonical_bytes,
    verify_seal_meta,
)
from raucle.trust_registry import TrustRegistry  # noqa: E402

pytestmark = pytest.mark.skipif(
    not pq_available(), reason="ML-DSA-65 unavailable in this cryptography build"
)

ISSUER = "Epic28 Assurance Office"
RECEIPT = {"receipt_hash": "sha256:" + "a" * 64, "jws": "h.p.s"}


def _hybrid_issuer():
    org = Ed25519Signer.generate()
    pq_private, pq_public, pq_kid = pq_generate()
    return org, pq_private, pq_public, pq_kid, HybridRecordSigner(org, pq_private)


def _registry_with(org, pq_public, tmp_path):
    reg = TrustRegistry(tmp_path / "reg.jsonl", operator_signer=Ed25519Signer.generate())
    reg.publish(org.public_key_pem().decode(), issuer=ISSUER)
    reg.publish_pq_key(pq_public_key_pem(pq_public), issuer=ISSUER, created_at=1_700_000_000)
    return reg


def _agent():
    return AgentIdentity.generate("agent:billing.bot", allowed_tools=["lookup_invoice"])


class TestPassportHybrid:
    """issue_passport(quantum=True) + verify_passport fail-closed semantics."""

    @pytest.fixture
    def hybrid_env(self, tmp_path, monkeypatch):
        """A fixed-clock org (hybrid issuer) that published both key halves,
        with the classical passport issued from the same canonical body."""
        monkeypatch.setattr("raucle.passport._now", lambda: 1_800_000_000)
        org, pq_private, pq_public, pq_kid, hybrid_signer = _hybrid_issuer()
        reg = _registry_with(org, pq_public, tmp_path)
        agent = _agent()
        hybrid_passport = issue_passport(
            agent.statement,
            issuer_signer=hybrid_signer,
            issuer=ISSUER,
            ttl_seconds=3600,
            quantum=True,
        )
        # The classical passport for the SAME canonical body: issued_at is
        # pinned by the clock patch, so the Ed25519 halves must be identical.
        classical_passport = issue_passport(
            agent.statement, issuer_signer=org, issuer=ISSUER, ttl_seconds=3600
        )
        return {
            "org": org,
            "pq_kid": pq_kid,
            "pq_public": pq_public,
            "reg": reg,
            "agent": agent,
            "hybrid": hybrid_passport,
            "classical": classical_passport,
        }

    def test_happy_path_verifies_via_registry(self, hybrid_env):
        h = hybrid_env
        verdict = verify_passport(h["hybrid"].to_dict(), registry=h["reg"])
        assert verdict.valid, verdict.reason
        assert verdict.agent_id == "agent:billing.bot"
        assert h["hybrid"].issuer_pq_key_id == h["pq_kid"]
        assert h["hybrid"].issuer_pq_signature  # non-empty base64 ML-DSA-65 sig

    def test_classical_issuer_signature_is_byte_identical(self, hybrid_env):
        """Migration pin: the pq1 passport's Ed25519 half is exactly what a
        v1 issuer would have produced over the same canonical body."""
        h = hybrid_env
        assert h["classical"].issued_at == h["hybrid"].issued_at
        assert h["classical"].issuer_signature == h["hybrid"].issuer_signature

    def test_verify_with_explicit_pq_key_map(self, hybrid_env, tmp_path):
        """Out-of-band verification: an empty registry plus a pq_public_keys
        map still verifies the hybrid passport."""
        h = hybrid_env
        empty = TrustRegistry(tmp_path / "empty.jsonl", operator_signer=Ed25519Signer.generate())
        empty.publish(h["org"].public_key_pem().decode(), issuer=ISSUER)
        verdict = verify_passport(
            h["hybrid"].to_dict(),
            registry=empty,
            pq_public_keys={h["pq_kid"]: pq_public_key_pem(h["pq_public"])},
        )
        assert verdict.valid, verdict.reason
        # An ML-DSA public-key OBJECT works too.
        verdict2 = verify_passport(
            h["hybrid"].to_dict(), registry=empty, pq_public_keys={h["pq_kid"]: h["pq_public"]}
        )
        assert verdict2.valid, verdict2.reason

    # -- the three no-downgrade regressions --------------------------------

    def test_require_pq_refuses_classical_passport(self, hybrid_env):
        verdict = verify_passport(
            hybrid_env["classical"].to_dict(), registry=hybrid_env["reg"], require_pq=True
        )
        assert not verdict.valid
        assert "require_pq" in verdict.reason
        assert "no ML-DSA-65 issuer component" in verdict.reason

    def test_require_pq_refuses_field_stripped_hybrid(self, hybrid_env):
        """Stripping the PQ fields turns the passport classical-only; the
        classical half still verifies, but a quantum-strict verifier must
        refuse it by name."""
        h = hybrid_env
        stripped = copy.deepcopy(h["hybrid"].to_dict())
        assert "issuer_pq_key_id" in stripped  # sanity: the passport was hybrid
        assert "issuer_pq_signature" in stripped
        stripped.pop("issuer_pq_key_id")
        stripped.pop("issuer_pq_signature")
        assert verify_passport(stripped, registry=h["reg"]).valid  # migration window
        refused = verify_passport(stripped, registry=h["reg"], require_pq=True)
        assert not refused.valid
        assert "require_pq" in refused.reason

    def test_hybrid_refused_without_any_pq_keys(self, hybrid_env, tmp_path):
        """A hybrid passport is invalid when the verifier has no ML-DSA-65
        key for the declared id (registry without the PQ half)."""
        h = hybrid_env
        ed_only = TrustRegistry(
            tmp_path / "ed-only.jsonl", operator_signer=Ed25519Signer.generate()
        )
        ed_only.publish(h["org"].public_key_pem().decode(), issuer=ISSUER)
        refused = verify_passport(h["hybrid"].to_dict(), registry=ed_only)
        assert not refused.valid
        assert "no ML-DSA-65 public key" in refused.reason

    # -- tamper and shape gates -------------------------------------------

    def test_tampered_pq_component_refused(self, hybrid_env):
        h = hybrid_env
        tampered = copy.deepcopy(h["hybrid"].to_dict())
        tampered["issuer_pq_signature"] = base64.b64encode(os.urandom(ML_DSA_65_SIG_LEN)).decode()
        verdict = verify_passport(tampered, registry=h["reg"])
        assert not verdict.valid
        assert "ML-DSA-65 issuer component" in verdict.reason

    def test_oversized_pq_component_refused(self, hybrid_env):
        h = hybrid_env
        for length in (ML_DSA_65_SIG_LEN + 1, ML_DSA_65_SIG_LEN - 1):
            oversized = copy.deepcopy(h["hybrid"].to_dict())
            oversized["issuer_pq_signature"] = base64.b64encode(b"q" * length).decode()
            verdict = verify_passport(oversized, registry=h["reg"])
            assert not verdict.valid
            assert f"must be {ML_DSA_65_SIG_LEN} bytes, got {length}" in verdict.reason

    def test_bad_base64_pq_component_refused(self, hybrid_env):
        h = hybrid_env
        bad = copy.deepcopy(h["hybrid"].to_dict())
        bad["issuer_pq_signature"] = "!!not base64!!"
        verdict = verify_passport(bad, registry=h["reg"])
        assert not verdict.valid
        assert "base64" in verdict.reason

    def test_tampered_body_fails_the_classical_half(self, hybrid_env):
        h = hybrid_env
        bad = copy.deepcopy(h["hybrid"].to_dict())
        bad["statement"]["allowed_tools"].append("transfer_funds")
        verdict = verify_passport(bad, registry=h["reg"])
        assert not verdict.valid
        assert "issuer signature did not verify" in verdict.reason

    def test_unknown_pq_key_id_refused(self, hybrid_env):
        h = hybrid_env
        swapped = copy.deepcopy(h["hybrid"].to_dict())
        swapped["issuer_pq_key_id"] = "0" * 16
        verdict = verify_passport(swapped, registry=h["reg"])
        assert not verdict.valid
        assert "no ML-DSA-65 public key" in verdict.reason

    def test_revoked_pq_key_refused(self, hybrid_env):
        h = hybrid_env
        h["reg"].revoke(h["pq_kid"], reason="rotated")
        verdict = verify_passport(h["hybrid"].to_dict(), registry=h["reg"])
        assert not verdict.valid
        assert "no ML-DSA-65 public key" in verdict.reason

    def test_half_pq_pair_refused(self, hybrid_env):
        h = hybrid_env
        half = copy.deepcopy(h["hybrid"].to_dict())
        half.pop("issuer_pq_signature")
        verdict = verify_passport(half, registry=h["reg"])
        assert not verdict.valid
        assert "must be set together" in verdict.reason

    def test_malformed_pq_field_type_refused(self, hybrid_env):
        h = hybrid_env
        bad = copy.deepcopy(h["hybrid"].to_dict())
        bad["issuer_pq_key_id"] = 123
        bad["issuer_pq_signature"] = 123  # both wrong types: parse refuses
        verdict = verify_passport(bad, registry=h["reg"])
        assert not verdict.valid
        assert "must be a non-empty string" in verdict.reason

    def test_unloadable_pq_key_named(self, hybrid_env):
        h = hybrid_env
        verdict = verify_passport(
            h["hybrid"].to_dict(),
            registry=h["reg"],
            pq_public_keys={h["pq_kid"]: "not a pem"},
        )
        assert not verdict.valid
        assert "could not be loaded" in verdict.reason

    def test_malformed_pq_signature_type_refused(self, hybrid_env):
        """A valid key id with a malformed signature field is malformed too."""
        h = hybrid_env
        bad = copy.deepcopy(h["hybrid"].to_dict())
        bad["issuer_pq_signature"] = 123  # not a string
        verdict = verify_passport(bad, registry=h["reg"])
        assert not verdict.valid
        assert "must be a non-empty string" in verdict.reason

    # -- emission gates ----------------------------------------------------

    def test_quantum_requires_hybrid_signer(self):
        with pytest.raises(ValueError) as exc_info:
            issue_passport(
                _agent().statement,
                issuer_signer=Ed25519Signer.generate(),
                issuer=ISSUER,
                quantum=True,
            )
        assert "HybridRecordSigner" in str(exc_info.value)

    def test_pq_unavailable_is_distinct_from_bad_artefact(self, hybrid_env, monkeypatch):
        """On a runtime without ML-DSA, checking a PRESENT hybrid component
        is a PQUnavailable, never a bad-passport verdict and never a
        classical pass. A structural require_pq refusal needs no backend."""
        h = hybrid_env
        monkeypatch.setattr("raucle.pq._HAS_MLDSA", False)
        monkeypatch.setattr("raucle.pq.mldsa", None)
        with pytest.raises(PQUnavailable):
            verify_passport(h["hybrid"].to_dict(), registry=h["reg"])
        verdict = verify_passport(h["classical"].to_dict(), registry=h["reg"], require_pq=True)
        assert not verdict.valid
        assert "require_pq" in verdict.reason

    # -- round-trip serialisation ------------------------------------------

    def test_hybrid_round_trip_serialisation(self, hybrid_env, tmp_path):
        h = hybrid_env
        path = tmp_path / "agent.passport.json"
        h["hybrid"].save(path)
        reloaded = AgentPassport.load(path)
        assert reloaded.to_dict() == h["hybrid"].to_dict()
        verdict = verify_passport(reloaded.to_dict(), registry=h["reg"])
        assert verdict.valid, verdict.reason

    def test_classical_dict_shape_is_unchanged(self, hybrid_env):
        """A classical passport's serialised dict carries no PQ keys
        (byte-shape backward compatibility)."""
        h = hybrid_env
        d = h["classical"].to_dict()
        assert set(d) == {
            "version",
            "statement",
            "issuer",
            "issuer_key_id",
            "issued_at",
            "expires_at",
            "issuer_signature",
        }


class TestReceiptSealHybrid:
    """The receipt sidecar seal path under a HybridRecordSigner."""

    @pytest.fixture
    def sealed(self, tmp_path):
        org, pq_private, pq_public, pq_kid, hybrid_signer = _hybrid_issuer()
        store_dir = tmp_path / "store"
        store = SegmentedReceiptStore(store_dir, seal_signer=hybrid_signer)
        store.append_line(json.dumps(RECEIPT))
        store.append_line(json.dumps(RECEIPT))
        name = store.seal_now()
        meta = json.loads((store_dir / (name + ".meta")).read_text())
        return {
            "store_dir": store_dir,
            "name": name,
            "meta": meta,
            "pq_kid": pq_kid,
            "pq_public": pq_public,
            "org": org,
        }

    def test_happy_path_hybrid_seal(self, sealed):
        s = sealed
        assert s["meta"]["pq_key_id"] == s["pq_kid"]
        pq_sig = base64.b64decode(s["meta"]["pq_signature"])
        assert len(pq_sig) == ML_DSA_65_SIG_LEN
        verdict = verify_seal_meta(
            s["meta"],
            s["org"].public_key_pem(),
            pq_public_keys={s["pq_kid"]: pq_public_key_pem(s["pq_public"])},
        )
        assert verdict.verified, verdict.reason

    def test_segment_files_stay_pure_envelopes(self, sealed):
        """Strict envelope contract: the chain segment carries ONLY the
        {receipt_hash, jws} envelope lines; seal metadata never enters it."""
        s = sealed
        segment = s["store_dir"] / s["name"]
        lines = [ln for ln in segment.read_text().splitlines() if ln]
        assert lines == [json.dumps(RECEIPT, ensure_ascii=False)] * 2
        assert "pq" not in segment.read_text()

    def test_meta_round_trip_serialisation(self, sealed, tmp_path):
        s = sealed
        path = tmp_path / "seal.meta"
        path.write_text(json.dumps(s["meta"], ensure_ascii=False) + "\n")
        reloaded = json.loads(path.read_text())
        verdict = verify_seal_meta(
            reloaded,
            s["org"].public_key_pem(),
            pq_public_keys={s["pq_kid"]: s["pq_public"]},  # a loaded key object
        )
        assert verdict.verified, verdict.reason

    # -- the three no-downgrade regressions --------------------------------

    def test_require_pq_refuses_classical_seal_meta(self, sealed):
        s = sealed
        core = {
            k: v
            for k, v in s["meta"].items()
            if k not in ("signature", "pq_key_id", "pq_signature")
        }
        classical_meta = {
            **core,
            "signature": base64.b64encode(s["org"].sign(_seal_meta_canonical_bytes(core))).decode(),
        }
        ok = verify_seal_meta(classical_meta, s["org"].public_key_pem())
        assert ok.verified  # classical verifier keeps working
        refused = verify_seal_meta(classical_meta, s["org"].public_key_pem(), require_pq=True)
        assert not refused.verified
        assert "require_pq" in refused.reason

    def test_require_pq_refuses_field_stripped_hybrid_seal(self, sealed):
        s = sealed
        stripped = {k: v for k, v in s["meta"].items() if k not in ("pq_key_id", "pq_signature")}
        assert verify_seal_meta(stripped, s["org"].public_key_pem()).verified
        refused = verify_seal_meta(stripped, s["org"].public_key_pem(), require_pq=True)
        assert not refused.verified
        assert "require_pq" in refused.reason

    def test_hybrid_seal_refused_without_pq_keys(self, sealed):
        s = sealed
        refused = verify_seal_meta(s["meta"], s["org"].public_key_pem())
        assert not refused.verified
        assert "no ML-DSA-65 public keys" in refused.reason

    def test_require_pq_accepts_hybrid_seal(self, sealed):
        s = sealed
        verdict = verify_seal_meta(
            s["meta"],
            s["org"].public_key_pem(),
            pq_public_keys={s["pq_kid"]: s["pq_public"]},
            require_pq=True,
        )
        assert verdict.verified, verdict.reason

    # -- tamper and shape gates --------------------------------------------

    def test_tampered_receipt_count_refused(self, sealed):
        s = sealed
        tampered = {**s["meta"], "receipt_count": s["meta"]["receipt_count"] + 1}
        verdict = verify_seal_meta(
            tampered, s["org"].public_key_pem(), {s["pq_kid"]: s["pq_public"]}
        )
        assert not verdict.verified
        assert "does not verify" in verdict.reason

    def test_wrong_pq_key_refused(self, sealed):
        s = sealed
        _, _, other_pq, other_kid, _ = _hybrid_issuer()
        verdict = verify_seal_meta(s["meta"], s["org"].public_key_pem(), {other_kid: other_pq})
        assert not verdict.verified
        assert "no ML-DSA-65 public keys" in verdict.reason

    def test_tampered_pq_signature_refused(self, sealed):
        s = sealed
        tampered = {
            **s["meta"],
            "pq_signature": base64.b64encode(
                bytes(b ^ 0xFF for b in base64.b64decode(s["meta"]["pq_signature"]))
            ).decode(),
        }
        verdict = verify_seal_meta(
            tampered, s["org"].public_key_pem(), {s["pq_kid"]: s["pq_public"]}
        )
        assert not verdict.verified

    def test_oversized_pq_signature_refused(self, sealed):
        s = sealed
        for length in (ML_DSA_65_SIG_LEN + 1, ML_DSA_65_SIG_LEN - 1):
            bad = {**s["meta"], "pq_signature": base64.b64encode(b"q" * length).decode()}
            verdict = verify_seal_meta(
                bad, s["org"].public_key_pem(), {s["pq_kid"]: s["pq_public"]}
            )
            assert not verdict.verified
            assert f"must be {ML_DSA_65_SIG_LEN} bytes, got {length}" in verdict.reason

    def test_pq_unavailable_named_verdict(self, sealed, monkeypatch):
        """A runtime without ML-DSA gives a named verdict that names
        PQUnavailable, distinct from tamper refusals (and from a pass)."""
        s = sealed
        monkeypatch.setattr("raucle.pq._HAS_MLDSA", False)
        monkeypatch.setattr("raucle.pq.mldsa", None)
        verdict = verify_seal_meta(
            s["meta"], s["org"].public_key_pem(), {s["pq_kid"]: pq_public_key_pem(s["pq_public"])}
        )
        assert not verdict.verified
        assert "PQUnavailable" in verdict.reason

    def test_malformed_pq_key_id_type_refused(self, sealed):
        s = sealed
        verdict = verify_seal_meta(
            {**s["meta"], "pq_key_id": 123}, s["org"].public_key_pem(), {123: s["pq_public"]}
        )
        assert not verdict.verified
        assert "malformed (must be a string)" in verdict.reason

    def test_missing_pq_signature_refused(self, sealed):
        s = sealed
        bad = {k: v for k, v in s["meta"].items() if k != "pq_signature"}
        verdict = verify_seal_meta(bad, s["org"].public_key_pem(), {s["pq_kid"]: s["pq_public"]})
        assert not verdict.verified
        assert "carries no 'pq_signature'" in verdict.reason

    def test_bad_base64_pq_signature_refused(self, sealed):
        s = sealed
        verdict = verify_seal_meta(
            {**s["meta"], "pq_signature": "!!not base64!!"},
            s["org"].public_key_pem(),
            {s["pq_kid"]: s["pq_public"]},
        )
        assert not verdict.verified
        assert "not valid base64" in verdict.reason

    def test_unloadable_pq_key_named(self, sealed):
        s = sealed
        verdict = verify_seal_meta(s["meta"], s["org"].public_key_pem(), {s["pq_kid"]: "not a pem"})
        assert not verdict.verified
        assert "could not be loaded" in verdict.reason

    def test_pq_verify_unexpected_error_is_named(self, sealed, monkeypatch):
        """A non-InvalidSignature error inside ML-DSA verification still
        surfaces as a NAMED refusal (fail-closed), never a pass."""
        import raucle.pq as pq_mod

        class _BoomKey:
            def verify(self, sig, data):
                raise TypeError("synthetic verify crash")

        monkeypatch.setattr(pq_mod, "pq_public_key_from_pem", lambda pem: _BoomKey())
        s = sealed
        verdict = verify_seal_meta(
            s["meta"], s["org"].public_key_pem(), {s["pq_kid"]: "garbage-pem"}
        )
        assert not verdict.verified
        assert "ML-DSA-65 verification failed" in verdict.reason

    # -- backward compatibility --------------------------------------------

    def test_classical_seal_signer_unchanged(self, tmp_path):
        org = Ed25519Signer.generate()
        store_dir = tmp_path / "classical-store"
        store = SegmentedReceiptStore(store_dir, seal_signer=org)
        store.append_line(json.dumps(RECEIPT))
        name = store.seal_now()
        meta = json.loads((store_dir / (name + ".meta")).read_text())
        assert "pq_key_id" not in meta
        verdict = verify_seal_meta(meta, org.public_key_pem())
        assert verdict.verified
        refused = verify_seal_meta(meta, org.public_key_pem(), require_pq=True)
        assert refused.verified is False
        assert "require_pq" in refused.reason


class TestPolicySealHybrid:
    """Operator policy seal sidecars under a HybridRecordSigner."""

    POLICY_BYTES = b"version: 1\nrules: []\n"

    @pytest.fixture
    def hybrid_seal(self, tmp_path):
        org, pq_private, pq_public, pq_kid, hybrid_signer = _hybrid_issuer()
        policy = tmp_path / "policy.yaml"
        policy.write_bytes(self.POLICY_BYTES)
        record = seal_file(policy, hybrid_signer)
        keys = {org.key_id(): org.public_key_pem()}
        pq_keys = {pq_kid: pq_public}
        return {
            "org": org,
            "pq_kid": pq_kid,
            "pq_public": pq_public,
            "policy": policy,
            "record": record,
            "keys": keys,
            "pq_keys": pq_keys,
            "sidecar": seal_path(policy),
        }

    def _read_meta(self, sidecar):
        return json.loads(sidecar.read_text())

    def _rewrite_meta(self, sidecar, meta):
        sidecar.write_text(json.dumps(meta, sort_keys=True, indent=2))

    def test_happy_path_hybrid_policy_seal(self, hybrid_seal):
        h = hybrid_seal
        meta = self._read_meta(h["sidecar"])
        assert sorted(meta) == [
            "content_sha256",
            "key_id",
            "pq_key_id",
            "pq_signature",
            "sealed_at",
            "signature",
        ]
        assert meta["pq_key_id"] == h["pq_kid"]
        assert h["record"].pq_key_id == h["pq_kid"]
        verdict = verify_bytes(
            h["policy"], h["policy"].read_bytes(), h["keys"], pq_public_keys=h["pq_keys"]
        )
        assert verdict.state == "verified", verdict.reason
        strict = verify_file_seal(
            h["policy"], h["keys"], pq_public_keys=h["pq_keys"], require_pq=True
        )
        assert strict.state == "verified", strict.reason

    def test_sidecar_round_trip_serialisation(self, hybrid_seal):
        h = hybrid_seal
        reloaded = json.loads(h["sidecar"].read_text())
        assert reloaded == self._read_meta(h["sidecar"])
        verdict = verify_bytes(
            h["policy"], h["policy"].read_bytes(), h["keys"], pq_public_keys=h["pq_keys"]
        )
        assert verdict.state == "verified", verdict.reason

    # -- the three no-downgrade regressions --------------------------------

    def test_require_pq_refuses_classical_policy_seal(self, hybrid_seal, tmp_path):
        h = hybrid_seal
        classical_policy = tmp_path / "classical.yaml"
        classical_policy.write_bytes(self.POLICY_BYTES)
        seal_file(classical_policy, h["org"])
        verdict = verify_bytes(
            classical_policy,
            classical_policy.read_bytes(),
            h["keys"],
            require_pq=True,
        )
        assert verdict.state == "refused"
        assert "require_pq" in verdict.reason
        plain = verify_bytes(classical_policy, classical_policy.read_bytes(), h["keys"])
        assert plain.state == "verified"  # classical verifier keeps working

    def test_require_pq_refuses_field_stripped_hybrid(self, hybrid_seal):
        h = hybrid_seal
        stripped = {
            k: v
            for k, v in self._read_meta(h["sidecar"]).items()
            if k not in ("pq_key_id", "pq_signature")
        }
        self._rewrite_meta(h["sidecar"], stripped)
        assert verify_bytes(h["policy"], h["policy"].read_bytes(), h["keys"]).state == "verified"
        refused = verify_bytes(h["policy"], h["policy"].read_bytes(), h["keys"], require_pq=True)
        assert refused.state == "refused"
        assert "require_pq" in refused.reason

    def test_hybrid_refused_without_pq_keys(self, hybrid_seal):
        h = hybrid_seal
        verdict = verify_bytes(h["policy"], h["policy"].read_bytes(), h["keys"])
        assert verdict.state == "refused"
        assert "not among the configured ML-DSA-65 verification keys" in verdict.reason

    # -- tamper, size and closed-set gates ----------------------------------

    def test_tampered_file_bytes_refused(self, hybrid_seal):
        h = hybrid_seal
        h["policy"].write_bytes(self.POLICY_BYTES + b"# edited\n")
        verdict = verify_bytes(
            h["policy"], h["policy"].read_bytes(), h["keys"], pq_public_keys=h["pq_keys"]
        )
        assert verdict.state == "refused"
        assert "sealed content diverges" in verdict.reason

    def test_tampered_pq_signature_refused(self, hybrid_seal):
        h = hybrid_seal
        meta = self._read_meta(h["sidecar"])
        raw = base64.b64decode(meta["pq_signature"])
        meta["pq_signature"] = base64.b64encode(bytes(b ^ 0xFF for b in raw)).decode()
        self._rewrite_meta(h["sidecar"], meta)
        verdict = verify_bytes(
            h["policy"], h["policy"].read_bytes(), h["keys"], pq_public_keys=h["pq_keys"]
        )
        assert verdict.state == "refused"
        assert "ML-DSA-65 signature does not verify" in verdict.reason

    def test_wrong_pq_key_refused(self, hybrid_seal):
        h = hybrid_seal
        verdict = verify_bytes(
            h["policy"],
            h["policy"].read_bytes(),
            h["keys"],
            pq_public_keys={h["pq_kid"]: pq_public_key_hex(pq_generate()[1])},
        )
        assert verdict.state == "refused"

    def test_oversized_pq_signature_refused(self, hybrid_seal):
        h = hybrid_seal
        for length in (ML_DSA_65_SIG_LEN + 1, ML_DSA_65_SIG_LEN - 1):
            meta = self._read_meta(h["sidecar"])
            meta["pq_signature"] = base64.b64encode(b"q" * length).decode()
            self._rewrite_meta(h["sidecar"], meta)
            verdict = verify_bytes(
                h["policy"], h["policy"].read_bytes(), h["keys"], pq_public_keys=h["pq_keys"]
            )
            assert verdict.state == "refused"
            assert f"must be {ML_DSA_65_SIG_LEN} bytes, got {length}" in verdict.reason

    def test_half_present_pq_fields_refused(self, hybrid_seal):
        h = hybrid_seal
        meta = self._read_meta(h["sidecar"])
        meta.pop("pq_signature")
        self._rewrite_meta(h["sidecar"], meta)
        verdict = verify_bytes(
            h["policy"], h["policy"].read_bytes(), h["keys"], pq_public_keys=h["pq_keys"]
        )
        assert verdict.state == "refused"
        assert "must be set together" in verdict.reason

    def test_unknown_field_still_refused(self, hybrid_seal):
        """The closed sidecar field set keeps its strictness: the pq1 fields
        are the ONLY new members, everything else is still a refusal."""
        h = hybrid_seal
        meta = self._read_meta(h["sidecar"])
        meta["rotation_chain"] = "attacker-controlled"
        self._rewrite_meta(h["sidecar"], meta)
        verdict = verify_bytes(
            h["policy"], h["policy"].read_bytes(), h["keys"], pq_public_keys=h["pq_keys"]
        )
        assert verdict.state == "refused"
        assert "unknown field(s) rotation_chain" in verdict.reason

    def test_classical_seal_sidecar_shake_unchanged(self, tmp_path):
        """Backward compatibility: a classical seal sidecar carries exactly
        the four classical fields and verifies with no new arguments."""
        org = Ed25519Signer.generate()
        policy = tmp_path / "classical.yaml"
        policy.write_bytes(self.POLICY_BYTES)
        record = seal_file(policy, org)
        assert record.pq_key_id is None
        meta = json.loads(seal_path(policy).read_text())
        assert set(meta) == {"content_sha256", "key_id", "sealed_at", "signature"}
        verdict = verify_bytes(policy, policy.read_bytes(), {org.key_id(): org.public_key_pem()})
        assert verdict.state == "verified", verdict.reason

    def test_pq_unavailable_named_refusal(self, hybrid_seal, monkeypatch):
        h = hybrid_seal
        monkeypatch.setattr("raucle.pq._HAS_MLDSA", False)
        monkeypatch.setattr("raucle.pq.mldsa", None)
        # The PEM-STRING key exercises the load path, which is where a
        # backend-less runtime first refuses (an object needs no loader).
        verdict = verify_bytes(
            h["policy"],
            h["policy"].read_bytes(),
            h["keys"],
            pq_public_keys={h["pq_kid"]: pq_public_key_pem(h["pq_public"])},
        )
        assert verdict.state == "refused"
        assert "PQUnavailable" in verdict.reason

    def test_malformed_pq_field_type_refused(self, hybrid_seal):
        h = hybrid_seal
        meta = self._read_meta(h["sidecar"])
        meta["pq_key_id"] = 123  # not a string: malformed, fail-closed
        self._rewrite_meta(h["sidecar"], meta)
        verdict = verify_bytes(
            h["policy"], h["policy"].read_bytes(), h["keys"], pq_public_keys=h["pq_keys"]
        )
        assert verdict.state == "refused"
        assert "field 'pq_key_id' is malformed" in verdict.reason

    def test_bad_base64_pq_signature_refused(self, hybrid_seal):
        h = hybrid_seal
        meta = self._read_meta(h["sidecar"])
        meta["pq_signature"] = "!!not base64!!"
        self._rewrite_meta(h["sidecar"], meta)
        verdict = verify_bytes(
            h["policy"], h["policy"].read_bytes(), h["keys"], pq_public_keys=h["pq_keys"]
        )
        assert verdict.state == "refused"
        assert "not valid base64" in verdict.reason

    def test_empty_pq_signature_with_known_kid_refused(self, hybrid_seal):
        """A KNOWN pq_key_id with an empty signature field is malformed."""
        h = hybrid_seal
        meta = self._read_meta(h["sidecar"])
        meta["pq_signature"] = ""
        self._rewrite_meta(h["sidecar"], meta)
        verdict = verify_bytes(
            h["policy"], h["policy"].read_bytes(), h["keys"], pq_public_keys=h["pq_keys"]
        )
        assert verdict.state == "refused"
        assert "field 'pq_signature' is malformed" in verdict.reason

    def test_pq_verify_unexpected_error_is_named(self, hybrid_seal, monkeypatch):
        """A non-InvalidSignature error inside ML-DSA verification still
        surfaces as a NAMED refusal (fail-closed), never a pass."""
        import raucle.pq as pq_mod

        class _BoomKey:
            def verify(self, sig, data):
                raise TypeError("synthetic verify crash")

        monkeypatch.setattr(pq_mod, "pq_public_key_from_pem", lambda pem: _BoomKey())
        h = hybrid_seal
        verdict = verify_bytes(
            h["policy"],
            h["policy"].read_bytes(),
            h["keys"],
            pq_public_keys={h["pq_kid"]: "garbage-pem"},
        )
        assert verdict.state == "refused"
        assert "ML-DSA-65 verification failed" in verdict.reason

    def test_pq_key_env_unreadable_path_refused_at_load(self, monkeypatch):
        from raucle.errors import ConfigurationError

        monkeypatch.setenv("RAUCLE_POLICY_SEAL_PQ_PUBLIC_KEY", "/nonexistent/pq.pub.pem")
        with pytest.raises(ConfigurationError) as exc_info:
            seal_pq_public_keys_from_env()
        assert "cannot be read" in str(exc_info.value)


class TestPolicySealPqKeyEnv:
    def test_unset_env_is_empty(self, monkeypatch):
        monkeypatch.delenv("RAUCLE_POLICY_SEAL_PQ_PUBLIC_KEY", raising=False)
        assert seal_pq_public_keys_from_env() == {}

    def test_env_paths_resolve_to_the_house_pq_key_id(self, tmp_path, monkeypatch):
        _, _, pq_public, pq_kid, _ = _hybrid_issuer()
        path = tmp_path / "pq.pub.pem"
        path.write_text(pq_public_key_pem(pq_public))
        monkeypatch.setenv("RAUCLE_POLICY_SEAL_PQ_PUBLIC_KEY", str(path))
        resolved = seal_pq_public_keys_from_env()
        assert list(resolved) == [pq_kid]
        assert isinstance(resolved[pq_kid], type(pq_public))

    def test_foreign_pem_type_refused_at_load(self, tmp_path, monkeypatch):
        org = Ed25519Signer.generate()
        path = tmp_path / "ed.pub.pem"
        path.write_text(org.public_key_pem().decode())
        monkeypatch.setenv("RAUCLE_POLICY_SEAL_PQ_PUBLIC_KEY", str(path))
        from raucle.errors import ConfigurationError

        with pytest.raises(ConfigurationError) as exc_info:
            seal_pq_public_keys_from_env()
        assert "not an ML-DSA-65 public key" in str(exc_info.value)


class TestCLIHybrid:
    """The raucle CLI hybrid flags end to end (issue/verify/seal legs)."""

    def _keys_on_disk(self, tmp_path):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        _, pq_private, pq_public, pq_kid, _signer = _hybrid_issuer()
        k = Ed25519PrivateKey.generate()
        org_key_path = tmp_path / "org.key.pem"
        org_key_path.write_text(
            k.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            ).decode()
        )
        org_pub_path = tmp_path / "org.pub.pem"
        org_pub_path.write_text(
            k.public_key()
            .public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            .decode()
        )
        pq_key_path = tmp_path / "org.mldsa.key.pem"
        pq_key_path.write_text(pq_private_key_pem(pq_private))
        pq_pub_path = tmp_path / "org.mldsa.pub.pem"
        pq_pub_path.write_text(pq_public_key_pem(pq_public))
        return {
            "pq_kid": pq_kid,
            "pq_public": pq_public,
            "org_key": org_key_path,
            "org_pub": org_pub_path,
            "pq_key": pq_key_path,
            "pq_pub": pq_pub_path,
        }

    def test_passport_issue_and_verify_hybrid_flags(self, tmp_path, capsys):
        import json

        from raucle.cli import main
        from raucle.trust_registry import TrustRegistry

        keys = self._keys_on_disk(tmp_path)
        agent = AgentIdentity.generate("agent:cli.bot", allowed_tools=["t1"])
        stmt = tmp_path / "stmt.json"
        stmt.write_text(json.dumps(agent.statement.to_dict()))
        reg_path = tmp_path / "reg.jsonl"
        reg = TrustRegistry(reg_path, operator_signer=Ed25519Signer.generate())
        reg.publish(keys["org_pub"].read_text(), issuer=ISSUER)
        reg.publish_pq_key(keys["pq_pub"].read_text(), issuer=ISSUER, created_at=1)

        out = tmp_path / "agent.passport.json"
        rc = main(
            [
                "passport",
                "issue",
                str(stmt),
                "--issuer-key",
                str(keys["org_key"]),
                "--issuer-pq-key",
                str(keys["pq_key"]),
                "--issuer",
                ISSUER,
                "--ttl",
                "3600",
                "--out",
                str(out),
            ]
        )
        assert rc == 0, capsys.readouterr().err
        saved = json.loads(out.read_text())
        assert saved["issuer_pq_key_id"] == keys["pq_kid"]

        rc2 = main(
            ["passport", "verify", str(out), "--registry", str(reg_path)],
        )
        assert rc2 == 0, capsys.readouterr().out

        rc3 = main(["passport", "verify", str(out), "--registry", str(reg_path), "--require-pq"])
        assert rc3 == 0

        captured = capsys.readouterr().out
        assert keys["pq_kid"] in captured  # the hybrid passport announces its PQ half

    def test_passport_verify_require_pq_refuses_classical(self, tmp_path, capsys):
        import json

        from raucle.cli import main
        from raucle.trust_registry import TrustRegistry

        keys = self._keys_on_disk(tmp_path)
        agent = AgentIdentity.generate("agent:cli.classic")
        stmt = tmp_path / "stmt.json"
        stmt.write_text(json.dumps(agent.statement.to_dict()))
        reg_path = tmp_path / "reg.jsonl"
        reg = TrustRegistry(reg_path, operator_signer=Ed25519Signer.generate())
        reg.publish(keys["org_pub"].read_text(), issuer=ISSUER)
        out = tmp_path / "classic.passport.json"
        rc = main(
            [
                "passport",
                "issue",
                str(stmt),
                "--issuer-key",
                str(keys["org_key"]),
                "--issuer",
                ISSUER,
                "--out",
                str(out),
            ]
        )
        assert rc == 0
        rc2 = main(["passport", "verify", str(out), "--registry", str(reg_path), "--require-pq"])
        assert rc2 == 1
        assert "require_pq" in capsys.readouterr().err

    def test_passport_issue_pq_unavailable_refuses(self, tmp_path, monkeypatch, capsys):
        import json

        from raucle.cli import main

        keys = self._keys_on_disk(tmp_path)
        agent = AgentIdentity.generate("agent:cli.nopq")
        stmt = tmp_path / "stmt.json"
        stmt.write_text(json.dumps(agent.statement.to_dict()))
        monkeypatch.setattr("raucle.pq.pq_available", lambda: False)
        rc = main(
            [
                "passport",
                "issue",
                str(stmt),
                "--issuer-key",
                str(keys["org_key"]),
                "--issuer-pq-key",
                str(keys["pq_key"]),
                "--issuer",
                ISSUER,
                "--out",
                str(tmp_path / "nope.json"),
            ]
        )
        assert rc == 1
        assert "ML-DSA is unavailable" in capsys.readouterr().err

    def test_policy_seal_hybrid_flags(self, tmp_path, capsys):
        from raucle.cli import main

        keys = self._keys_on_disk(tmp_path)
        policy = tmp_path / "policy.yaml"
        policy.write_bytes(b"version: 1\n")
        rc = main(
            [
                "policy",
                "seal",
                str(policy),
                "--key",
                str(keys["org_key"]),
                "--pq-key",
                str(keys["pq_key"]),
            ]
        )
        assert rc == 0, capsys.readouterr().err
        assert keys["pq_kid"] in capsys.readouterr().out  # the seal announces its PQ half

        rc2 = main(
            [
                "policy",
                "verify",
                str(policy),
                "--pubkey",
                str(keys["org_pub"]),
                "--pq-pubkeys",
                str(keys["pq_pub"]),
                "--require-pq",
            ]
        )
        assert rc2 == 0, capsys.readouterr().out

    def test_policy_seal_verify_require_pq_refuses_classical(self, tmp_path, capsys):
        from raucle.cli import main

        keys = self._keys_on_disk(tmp_path)
        policy = tmp_path / "classical.yaml"
        policy.write_bytes(b"version: 1\n")
        rc = main(["policy", "seal", str(policy), "--key", str(keys["org_key"])])
        assert rc == 0
        rc2 = main(
            [
                "policy",
                "verify",
                str(policy),
                "--pubkey",
                str(keys["org_pub"]),
                "--require-pq",
            ]
        )
        assert rc2 == 2
        assert "require_pq" in capsys.readouterr().out

    def test_policy_seal_verify_foreign_pq_key_refused(self, tmp_path, capsys):
        from raucle.cli import main

        keys = self._keys_on_disk(tmp_path)
        policy = tmp_path / "policy.yaml"
        policy.write_bytes(b"version: 1\n")
        rc = main(
            [
                "policy",
                "seal",
                str(policy),
                "--key",
                str(keys["org_key"]),
                "--pq-key",
                str(keys["pq_key"]),
            ]
        )
        assert rc == 0
        rc2 = main(
            [
                "policy",
                "verify",
                str(policy),
                "--pubkey",
                str(keys["org_pub"]),
                # the Ed25519 public key is not an ML-DSA-65 key: named refusal
                "--pq-pubkeys",
                str(keys["org_pub"]),
            ]
        )
        assert rc2 == 1
        assert "ML-DSA-65" in capsys.readouterr().err

    def test_policy_seal_pq_unavailable_named(self, tmp_path, monkeypatch, capsys):
        from raucle.cli import main

        keys = self._keys_on_disk(tmp_path)
        policy = tmp_path / "policy.yaml"
        policy.write_bytes(b"version: 1\n")
        monkeypatch.setattr("raucle.pq.pq_available", lambda: False)
        rc = main(
            [
                "policy",
                "seal",
                str(policy),
                "--key",
                str(keys["org_key"]),
                "--pq-key",
                str(keys["pq_key"]),
            ]
        )
        assert rc == 1
        assert "ML-DSA is unavailable" in capsys.readouterr().err

    def test_passport_issue_bad_pq_key_refused(self, tmp_path, capsys):
        import json

        from raucle.cli import main

        keys = self._keys_on_disk(tmp_path)
        agent = AgentIdentity.generate("agent:cli.badpq")
        stmt = tmp_path / "stmt.json"
        stmt.write_text(json.dumps(agent.statement.to_dict()))
        bad_pq = tmp_path / "not-mldsa.pem"
        bad_pq.write_text(keys["org_key"].read_text())  # an Ed25519 PEM, not ML-DSA
        rc = main(
            [
                "passport",
                "issue",
                str(stmt),
                "--issuer-key",
                str(keys["org_key"]),
                "--issuer-pq-key",
                str(bad_pq),
                "--issuer",
                ISSUER,
                "--out",
                str(tmp_path / "nope.json"),
            ]
        )
        assert rc == 1
        assert "ML-DSA-65" in capsys.readouterr().err

    def test_passport_verify_pq_unavailable_named(self, tmp_path, monkeypatch, capsys):
        import json

        from raucle.cli import main
        from raucle.trust_registry import TrustRegistry

        keys = self._keys_on_disk(tmp_path)
        agent = AgentIdentity.generate("agent:cli.unavail")
        stmt = tmp_path / "stmt.json"
        stmt.write_text(json.dumps(agent.statement.to_dict()))
        reg_path = tmp_path / "reg.jsonl"
        reg = TrustRegistry(reg_path, operator_signer=Ed25519Signer.generate())
        reg.publish(keys["org_pub"].read_text(), issuer=ISSUER)
        reg.publish_pq_key(keys["pq_pub"].read_text(), issuer=ISSUER, created_at=1)
        out = tmp_path / "agent.passport.json"
        rc = main(
            [
                "passport",
                "issue",
                str(stmt),
                "--issuer-key",
                str(keys["org_key"]),
                "--issuer-pq-key",
                str(keys["pq_key"]),
                "--issuer",
                ISSUER,
                "--out",
                str(out),
            ]
        )
        assert rc == 0
        # Now the runtime loses its backend: a hybrid passport cannot be
        # PQ-verified and the CLI names it (distinct from INVALID).
        monkeypatch.setattr("raucle.pq._HAS_MLDSA", False)
        monkeypatch.setattr("raucle.pq.mldsa", None)
        rc2 = main(["passport", "verify", str(out), "--registry", str(reg_path)])
        assert rc2 == 1
        err = capsys.readouterr().err
        assert "PQUnavailable" in err

    def test_passport_verify_bad_registry_path_named(self, tmp_path, capsys):
        from raucle.cli import main

        keys = self._keys_on_disk(tmp_path)
        agent = AgentIdentity.generate("agent:cli.badreg")
        stmt = tmp_path / "stmt.json"
        stmt.write_text(json.dumps(agent.statement.to_dict()))
        out = tmp_path / "agent.passport.json"
        rc = main(
            [
                "passport",
                "issue",
                str(stmt),
                "--issuer-key",
                str(keys["org_key"]),
                "--issuer",
                ISSUER,
                "--out",
                str(out),
            ]
        )
        assert rc == 0
        rc2 = main(["passport", "verify", str(out), "--registry", str(tmp_path)])  # a directory
        assert rc2 == 1
        assert "error" in capsys.readouterr().err

    def test_passport_verify_corrupt_file_named(self, tmp_path, capsys):
        import json

        from raucle.cli import main
        from raucle.trust_registry import TrustRegistry

        self._keys_on_disk(tmp_path)
        agent = AgentIdentity.generate("agent:cli.corrupt")
        stmt = tmp_path / "stmt.json"
        stmt.write_text(json.dumps(agent.statement.to_dict()))
        TrustRegistry(tmp_path / "reg.jsonl", operator_signer=Ed25519Signer.generate())
        corrupt = tmp_path / "corrupt.passport.json"
        corrupt.write_text("definitely not json")
        rc = main(["passport", "verify", str(corrupt), "--registry", str(tmp_path / "reg.jsonl")])
        assert rc == 1
        assert "cannot load passport" in capsys.readouterr().err


class TestPassportExportHybrid:
    """The OV-23 export tool emits hybrid passports on the opt-in."""

    def _pack(self, tmp_path, ident):
        from cryptography.hazmat.primitives import serialization

        from raucle.audit_pack import build_pack

        chain = tmp_path / "src-chain.jsonl"
        chain.write_text("", encoding="utf-8")
        out = tmp_path / "pack"
        build_pack(
            chain_path=chain,
            public_keys={ident.key_id: ident.public_key_pem()},
            audit_key_pem=Ed25519PrivateKey.generate().private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            ),
            out_dir=out,
            generated_at=1_700_000_000,
            capability_statements={ident.key_id: ident.statement},
        )
        return out

    def test_export_hybrid_and_verify(self, tmp_path):
        from tools.passport_export.export import export_passports

        org, _, pq_public, pq_kid, hybrid_signer = _hybrid_issuer()
        ident = AgentIdentity.generate("agent:ov23-worker", allowed_tools=["search"])
        reg = TrustRegistry(tmp_path / "reg.jsonl", operator_signer=Ed25519Signer.generate())
        reg.publish(org.public_key_pem().decode(), issuer=ISSUER)
        reg.publish_pq_key(pq_public_key_pem(pq_public), issuer=ISSUER, created_at=1)

        out_dir = tmp_path / "passports"
        written = export_passports(
            self._pack(tmp_path, ident),
            issuer_signer=hybrid_signer,
            issuer=ISSUER,
            out_dir=out_dir,
            ttl_seconds=3600,
            quantum=True,
        )
        assert len(written) == 1
        saved = json.loads((out_dir / f"passport-{ident.key_id}.json").read_text())
        assert saved["issuer_pq_key_id"] == pq_kid
        verdict = verify_passport(saved, registry=reg)
        assert verdict.valid is True, verdict.reason

    def test_export_classical_stays_classical(self, tmp_path):
        from tools.passport_export.export import export_passports

        org = Ed25519Signer.generate()
        ident = AgentIdentity.generate("agent:ov23-classic", allowed_tools=["search"])
        out_dir = tmp_path / "passports"
        written = export_passports(
            self._pack(tmp_path, ident),
            issuer_signer=org,
            issuer=ISSUER,
            out_dir=out_dir,
        )
        saved = json.loads((out_dir / f"passport-{ident.key_id}.json").read_text())
        assert "issuer_pq_key_id" not in saved
        assert written[0]["issuer_signature"] == saved["issuer_signature"]

    def test_export_cli_hybrid_smoke(self, tmp_path):
        """The tool CLI accepts --issuer-pq-key-pem and writes hybrid passports."""
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        from tools.passport_export.export import main

        key = Ed25519PrivateKey.generate()
        issuer_pem = tmp_path / "issuer.key.pem"
        issuer_pem.write_text(
            key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            ).decode()
        )
        _, pq_private, _, _, _ = _hybrid_issuer()
        pq_pem = tmp_path / "issuer.pq.key.pem"
        pq_pem.write_text(pq_private_key_pem(pq_private))
        rc = main(
            [
                str(self._pack(tmp_path, AgentIdentity.generate("agent:ov23-cli"))),
                str(tmp_path / "out"),
                "--issuer",
                ISSUER,
                "--issuer-key-pem",
                str(issuer_pem),
                "--issuer-pq-key-pem",
                str(pq_pem),
            ]
        )
        assert rc == 0
        saved = json.loads((tmp_path / "out" / "passport_export.json").read_text())
        assert saved["issuer"] == ISSUER
        assert len(saved["passports"]) == 1

    def test_export_cli_pq_unavailable_refuses(self, tmp_path, monkeypatch, capsys):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        from tools.passport_export.export import main

        monkeypatch.setattr("raucle.pq.pq_available", lambda: False)
        key = Ed25519PrivateKey.generate()
        issuer_pem = tmp_path / "issuer.key.pem"
        issuer_pem.write_text(
            key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            ).decode()
        )
        _, pq_private, _, _, _ = _hybrid_issuer()
        pq_pem = tmp_path / "issuer.pq.key.pem"
        pq_pem.write_text(pq_private_key_pem(pq_private))
        rc = main(
            [
                str(self._pack(tmp_path, AgentIdentity.generate("agent:ov23-nopq"))),
                str(tmp_path / "out"),
                "--issuer",
                ISSUER,
                "--issuer-key-pem",
                str(issuer_pem),
                "--issuer-pq-key-pem",
                str(pq_pem),
            ]
        )
        assert rc == 2
        assert "ML-DSA is unavailable" in capsys.readouterr().err

    def test_export_cli_bad_pack_refused(self, tmp_path, capsys):

        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        from tools.passport_export.export import main

        key = Ed25519PrivateKey.generate()
        issuer_pem = tmp_path / "issuer.key.pem"
        issuer_pem.write_text(
            key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            ).decode()
        )
        rc = main(
            [
                str(tmp_path / "not-a-pack"),
                str(tmp_path / "out"),
                "--issuer",
                ISSUER,
                "--issuer-key-pem",
                str(issuer_pem),
            ]
        )
        assert rc == 2
        assert "not a raucle audit pack" in capsys.readouterr().err
