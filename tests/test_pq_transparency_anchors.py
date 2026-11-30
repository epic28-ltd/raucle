"""Hybrid (Ed25519 + ML-DSA-65) transparency anchors (raucle/pq1).

Adds the no-downgrade hybrid behaviour to the transparency surface and
pins it: the SCITT signed statement (``verify_transparency_anchor``)
and the hosted log's epoch checkpoints (``verify_log_inclusion`` /
``verify_log_consistency``). The regressions mirror the other pq1
surfaces: a classical-only anchor refused under require-pq mode, a
hybrid anchor whose ML-DSA component is stripped or invalid refused, a
hybrid anchor whose PQ keys were not supplied refused, and a runtime
without ML-DSA raising PQUnavailable instead of passing classically.

Skipped automatically when the runtime's cryptography build has no
ML-DSA support (pre-47 cryptography or non-AWS-LC backends).
"""

from __future__ import annotations

import base64
import json
import time

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from raucle.audit import HashChainSink
from raucle.pq import (
    HybridRecordSigner,
    HybridSigner,
    PQUnavailable,
    _b64url,
    pq_available,
    pq_generate,
    pq_public_key_pem,
)
from raucle.provenance import _b64url_encode
from raucle.transparency import (
    _LOG_MAX_CHECKPOINT_BYTES,
    LOG_GENESIS_PREV_HASH,
    STATUS_ANCHORED,
    STATUS_BAD_SIGNATURE,
    STATUS_DIGEST_MISMATCH,
    STATUS_LOG_BAD_SIGNATURE,
    STATUS_LOG_CONSISTENT,
    STATUS_LOG_HEAD_MISMATCH,
    STATUS_LOG_INCLUDED,
    STATUS_SELF_SIGNED_ONLY,
    compute_chain_head,
    compute_log_entry_hash,
    verify_log_consistency,
    verify_log_inclusion,
    verify_transparency_anchor,
)

pytestmark = pytest.mark.skipif(
    not pq_available(), reason="ML-DSA-65 unavailable in this cryptography build"
)


# ---------------------------------------------------------------------------
# Fixtures: chain, keys, statements, log entries and checkpoints
# ---------------------------------------------------------------------------


@pytest.fixture
def chain_path(tmp_path):
    """A small three-event hash chain written by the real HashChainSink."""
    path = tmp_path / "chain.jsonl"
    sink = HashChainSink(path)
    try:
        for i in range(3):
            sink.append({"tool": f"tool-{i}", "verdict": "ALLOWED"})
    finally:
        sink.close()
    return path


def _ed_pair():
    from raucle.audit import Ed25519Signer

    private = Ed25519PrivateKey.generate()
    pem = private.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    signer = Ed25519Signer.from_pem(pem)
    public_pem = (
        private.public_key()
        .public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode("ascii")
    )
    return private, signer, public_pem


def _canonical(obj) -> bytes:
    from raucle.audit import _canonical_json

    return _canonical_json(obj)


class _HybridOperator:
    """The two keys a hybrid transparency operator signs with."""

    def __init__(self):
        self.ed_private, self.ed_signer, self.ed_public_pem = _ed_pair()
        self.pq_private, self.pq_public, self.pq_kid = pq_generate()
        self.pq_public_keys: dict[str, bytes | str] = {
            self.pq_kid: pq_public_key_pem(self.pq_public)
        }
        self.hybrid_signer = HybridSigner(
            ed25519_private=self.ed_private,
            pq_private=self.pq_private,
            pq_key_id=self.pq_kid,
        )


def _statement_body(chain_path, *, chain_id="chain-a"):
    head = compute_chain_head(chain_path)
    return {
        "entry_profile": "urn:raucle:scitt:receipt-chain-head:v1",
        "chain_id": chain_id,
        "chain_head": {"index": head.index, "hash": head.hash},
    }


def _classical_statement(chain_path):
    return {
        "statement": _statement_body(chain_path),
        "signature": "c2lnLXRlc3Q=",
    }


def _hybrid_statement(chain_path, operator: _HybridOperator, *, chain_id="chain-a"):
    """The named-field hybrid statement form, signed as the audit
    checkpoint/trust-registry records sign: both components over the
    canonical statement bytes (emission via HybridRecordSigner)."""
    body = _statement_body(chain_path, chain_id=chain_id)
    sigs = HybridRecordSigner(operator.ed_signer, operator.pq_private).sign_record(_canonical(body))
    return {"statement": body, **sigs}


def _flat_hybrid_statement(chain_path, operator: _HybridOperator):
    """The flat hybrid shape: the statement object and its signature
    fields share one level."""
    body = _statement_body(chain_path)
    sigs = HybridRecordSigner(operator.ed_signer, operator.pq_private).sign_record(_canonical(body))
    return {**body, **sigs}


def _log_entries(org, count=3):
    entries = []
    prev = LOG_GENESIS_PREV_HASH
    for i in range(1, count + 1):
        entry = {
            "org": org,
            "sequence": i,
            "prev_hash": prev,
            "receipt_digest": _entry_digest(f"seed-{i}"),
            "payload_digest": None,
            "registered_at": 1_700_000_000 + i,
            "entry_hash": "",
        }
        entry["entry_hash"] = compute_log_entry_hash(entry)
        entries.append(entry)
        prev = entry["entry_hash"]
    return entries


def _entry_digest(seed: str) -> str:
    import hashlib

    return "sha256:" + hashlib.sha256(seed.encode("utf-8")).hexdigest()


def _hybrid_checkpoint(operator: _HybridOperator, *, org, size, head_hash, pq_kid=None):
    """One hybrid epoch checkpoint in the documented wire shape: the
    closed header gains the raucle/pq1 profile entry, pqk, and the
    extended crit list; the single signature slot is the operator's
    constant-length Ed25519 + ML-DSA-65 concatenation (HybridSigner)."""
    header = {
        "alg": "EdDSA",
        "typ": "transparency-epoch/v1",
        "kid": "raucle-portal-test",
        "crit": ["raucle/v1", "raucle/pq1"],
        "raucle/v1": "transparency",
        "raucle/pq1": "ml-dsa-65",
        "pqk": pq_kid or operator.pq_kid,
    }
    payload = {
        "iss": "raucle-portal",
        "org": org,
        "epoch": size,
        "size": size,
        "head_hash": head_hash,
        "iat": int(time.time()),
        "nonce": "0" * 32,
    }
    signing_input = (
        _b64url_encode(_canonical(header)) + "." + _b64url_encode(_canonical(payload))
    ).encode("ascii")
    slot = operator.hybrid_signer.sign_both(signing_input)
    return signing_input.decode("ascii") + "." + slot


def _classical_checkpoint(ed_private, *, org, size, head_hash):
    header = {
        "alg": "EdDSA",
        "typ": "transparency-epoch/v1",
        "kid": "raucle-portal-test",
        "crit": ["raucle/v1"],
        "raucle/v1": "transparency",
    }
    payload = {
        "iss": "raucle-portal",
        "org": org,
        "epoch": size,
        "size": size,
        "head_hash": head_hash,
        "iat": int(time.time()),
        "nonce": "0" * 32,
    }
    signing_input = (
        _b64url_encode(_canonical(header)) + "." + _b64url_encode(_canonical(payload))
    ).encode("ascii")
    return signing_input.decode("ascii") + "." + _b64url(ed_private.sign(signing_input))


def _inclusion_proof(operator: _HybridOperator, entries, org, target=1):
    head = entries[-1]
    return {
        "org": org,
        "sequence": entries[target - 1]["sequence"],
        "entries": entries[target - 1 :],
        "size": head["sequence"],
        "head_hash": head["entry_hash"],
        "checkpoint_jws": _hybrid_checkpoint(
            operator,
            org=org,
            size=head["sequence"],
            head_hash=head["entry_hash"],
        ),
    }


def _consistency_proof(operator: _HybridOperator, entries, org, from_size=1):
    from_head = entries[from_size - 1]
    to_head = entries[-1]
    return {
        "org": org,
        "from_size": from_size,
        "to_size": to_head["sequence"],
        "entries": entries[from_size:],
        "from_checkpoint_jws": _hybrid_checkpoint(
            operator,
            org=org,
            size=from_head["sequence"],
            head_hash=from_head["entry_hash"],
        ),
        "to_checkpoint_jws": _hybrid_checkpoint(
            operator,
            org=org,
            size=to_head["sequence"],
            head_hash=to_head["entry_hash"],
        ),
    }


def _flip_byte_in_slot(checkpoint_jws: str, offset: int) -> str:
    header_b64, payload_b64, slot = checkpoint_jws.split(".")
    raw = bytearray(base64.urlsafe_b64decode(slot + "=" * (-len(slot) % 4)))
    raw[offset] ^= 0x01
    return f"{header_b64}.{payload_b64}.{_b64url(bytes(raw))}"


# ---------------------------------------------------------------------------
# The SCITT statement path (verify_transparency_anchor)
# ---------------------------------------------------------------------------


def test_hybrid_statement_anchor_happy_path(chain_path):
    operator = _HybridOperator()
    check = verify_transparency_anchor(
        chain_path,
        _hybrid_statement(chain_path, operator),
        pq_public_keys=operator.pq_public_keys,
    )
    assert check.status == STATUS_ANCHORED, check.reasons
    assert any("ML-DSA-65" in r for r in check.reasons)


def test_hybrid_statement_is_opt_in_and_classical_still_verifies(chain_path):
    # Backward compatibility: a pre-existing classical statement, no PQ
    # parameters, verifies exactly as before.
    check = verify_transparency_anchor(chain_path, _classical_statement(chain_path))
    assert check.status == STATUS_ANCHORED, check.reasons
    # A hybrid statement verifies without require_pq: the declared
    # component is checked whenever keys can check it.
    operator = _HybridOperator()
    check = verify_transparency_anchor(
        chain_path,
        _hybrid_statement(chain_path, operator),
        pq_public_keys=operator.pq_public_keys,
        require_pq=False,
    )
    assert check.status == STATUS_ANCHORED, check.reasons
    # Strict mode accepts a fully verifying hybrid statement.
    check = verify_transparency_anchor(
        chain_path,
        _hybrid_statement(chain_path, operator),
        pq_public_keys=operator.pq_public_keys,
        require_pq=True,
    )
    assert check.status == STATUS_ANCHORED, check.reasons


def test_require_pq_refuses_a_classical_only_statement(chain_path):
    check = verify_transparency_anchor(
        chain_path,
        _classical_statement(chain_path),
        require_pq=True,
    )
    assert check.status == STATUS_BAD_SIGNATURE
    assert any("require_pq" in r and "no ML-DSA-65 component" in r for r in check.reasons)


def test_require_pq_with_no_statement_stays_self_signed_only(chain_path):
    check = verify_transparency_anchor(chain_path, None, require_pq=True)
    assert check.status == STATUS_SELF_SIGNED_ONLY


@pytest.mark.parametrize(
    "mutate",
    [
        pytest.param("strip_signature", id="stripped-mldsa-component"),
        pytest.param("tamper_signature", id="tampered-mldsa-component"),
        pytest.param("no_keys", id="pq-keys-not-supplied"),
        pytest.param("unknown_kid", id="unknown-pq-key"),
        pytest.param("short_signature", id="wrong-length"),
    ],
)
def test_hybrid_statement_fail_closed_regressions(chain_path, mutate):
    operator = _HybridOperator()
    statement = _hybrid_statement(chain_path, operator)
    if mutate == "strip_signature":
        # The ML-DSA component stripped but its key id left behind: the
        # stripped half is a refusal, never a classical acceptance.
        statement = {k: v for k, v in statement.items() if k != "pq_signature"}
    elif mutate == "tamper_signature":
        sig = bytearray(base64.b64decode(statement["pq_signature"]))
        sig[-1] ^= 0x01
        statement["pq_signature"] = base64.b64encode(bytes(sig)).decode("ascii")
    elif mutate == "no_keys":
        pass
    elif mutate == "unknown_kid":
        statement["pq_key_id"] = "f" * 16
    elif mutate == "short_signature":
        statement["pq_signature"] = base64.b64encode(b"x" * 64).decode("ascii")
    check = verify_transparency_anchor(
        chain_path,
        statement,
        pq_public_keys=None if mutate == "no_keys" else operator.pq_public_keys,
    )
    assert check.status == STATUS_BAD_SIGNATURE, check.reasons
    if mutate == "no_keys":
        assert any("no PQ keys were supplied" in r for r in check.reasons)
    if mutate in ("unknown_kid",):
        assert any("not among the supplied" in r for r in check.reasons)


def test_tampered_statement_digest_is_digest_mismatch(chain_path):
    operator = _HybridOperator()
    statement = _hybrid_statement(chain_path, operator)
    statement["statement"]["chain_head"] = {"index": 99, "hash": "f" * 64}
    check = verify_transparency_anchor(
        chain_path, statement, pq_public_keys=operator.pq_public_keys
    )
    assert check.status == STATUS_DIGEST_MISMATCH
    assert check.reasons


def test_flat_hybrid_statement_shape(chain_path):
    operator = _HybridOperator()
    check = verify_transparency_anchor(
        chain_path,
        _flat_hybrid_statement(chain_path, operator),
        pq_public_keys=operator.pq_public_keys,
    )
    assert check.status == STATUS_ANCHORED, check.reasons


def test_hybrid_statement_round_trip_serialisation(chain_path):
    operator = _HybridOperator()
    statement = json.loads(json.dumps(_hybrid_statement(chain_path, operator)))
    check = verify_transparency_anchor(
        chain_path, statement, pq_public_keys=operator.pq_public_keys
    )
    assert check.status == STATUS_ANCHORED, check.reasons


def test_statement_pqunavailable_never_classical_pass(chain_path, monkeypatch):
    operator = _HybridOperator()
    monkeypatch.setattr("raucle.pq._HAS_MLDSA", False)
    with pytest.raises(PQUnavailable):
        verify_transparency_anchor(
            chain_path,
            _hybrid_statement(chain_path, operator),
            pq_public_keys=operator.pq_public_keys,
        )


# ---------------------------------------------------------------------------
# The hosted log's epoch checkpoints (verify_log_inclusion / consistency)
# ---------------------------------------------------------------------------

ORG = "anchorco"


def test_hybrid_log_inclusion_round_trip():
    operator = _HybridOperator()
    entries = _log_entries(ORG)
    proof = _inclusion_proof(operator, entries, ORG)
    assert len(proof["checkpoint_jws"]) < _LOG_MAX_CHECKPOINT_BYTES
    result = verify_log_inclusion(
        proof,
        operator_public_key_pem=operator.ed_public_pem,
        pq_public_keys=operator.pq_public_keys,
    )
    assert result.status == STATUS_LOG_INCLUDED, result.reasons
    assert result.head_hash == entries[-1]["entry_hash"]


def test_hybrid_log_consistency_round_trip():
    operator = _HybridOperator()
    entries = _log_entries(ORG)
    proof = _consistency_proof(operator, entries, ORG)
    result = verify_log_consistency(
        proof,
        operator_public_key_pem=operator.ed_public_pem,
        pq_public_keys=operator.pq_public_keys,
    )
    assert result.status == STATUS_LOG_CONSISTENT, result.reasons


def test_require_pq_accepts_hybrid_and_refuses_classical():
    operator = _HybridOperator()
    entries = _log_entries(ORG)
    hybrid_proof = _inclusion_proof(operator, entries, ORG)
    result = verify_log_inclusion(
        hybrid_proof,
        operator_public_key_pem=operator.ed_public_pem,
        pq_public_keys=operator.pq_public_keys,
        require_pq=True,
    )
    assert result.status == STATUS_LOG_INCLUDED, result.reasons

    # A classical (profile-less) checkpoint presented to a quantum-strict
    # verifier: named refusal, never a classical pass.
    classical_ed, _, classed_pem = _ed_pair_classical()
    classical_proof = {
        "org": ORG,
        "sequence": 1,
        "entries": entries[0:],
        "size": entries[-1]["sequence"],
        "head_hash": entries[-1]["entry_hash"],
        "checkpoint_jws": _classical_checkpoint(
            classical_ed,
            org=ORG,
            size=entries[-1]["sequence"],
            head_hash=entries[-1]["entry_hash"],
        ),
    }
    result = verify_log_inclusion(
        classical_proof,
        operator_public_key_pem=classed_pem,
        require_pq=True,
    )
    assert result.status == STATUS_LOG_BAD_SIGNATURE
    assert any("require_pq" in r and "no ML-DSA-65 component" in r for r in result.reasons)

    # A hybrid from-checkpoint with a classical to-one under require_pq:
    # every checkpoint of a strict proof must be hybrid.
    proof = _consistency_proof(operator, entries, ORG)
    proof["to_checkpoint_jws"] = _classical_checkpoint(
        Ed25519PrivateKey.generate(),
        org=ORG,
        size=entries[-1]["sequence"],
        head_hash=entries[-1]["entry_hash"],
    )
    result = verify_log_consistency(
        proof,
        operator_public_key_pem=operator.ed_public_pem,
        pq_public_keys=operator.pq_public_keys,
        require_pq=True,
    )
    assert result.status == STATUS_LOG_BAD_SIGNATURE, result.reasons


def _ed_pair_classical():
    private = Ed25519PrivateKey.generate()
    public_pem = (
        private.public_key()
        .public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode("ascii")
    )
    return private, None, public_pem


@pytest.mark.parametrize(
    "mutate",
    [
        pytest.param("strip_mldsa_slot", id="stripped-mldsa-component"),
        pytest.param("flip_mldsa_byte", id="tampered-mldsa-component"),
        pytest.param("no_keys", id="pq-keys-not-supplied"),
        pytest.param("unknown_kid", id="unknown-pq-key"),
        pytest.param("mislabeled_key", id="key-id-not-of-key-material"),
        pytest.param("wrong_operators_key", id="classical-half-tampered"),
    ],
)
def test_hybrid_checkpoint_fail_closed_regressions(mutate):
    operator = _HybridOperator()
    entries = _log_entries(ORG)
    proof = _inclusion_proof(operator, entries, ORG)
    if mutate == "strip_mldsa_slot":
        header_b64, payload_b64, slot = proof["checkpoint_jws"].split(".")
        raw = base64.urlsafe_b64decode(slot + "=" * (-len(slot) % 4))
        proof["checkpoint_jws"] = f"{header_b64}.{payload_b64}.{_b64url(raw[:64])}"
    elif mutate == "flip_mldsa_byte":
        proof["checkpoint_jws"] = _flip_byte_in_slot(proof["checkpoint_jws"], 70)
    elif mutate == "unknown_kid":
        # An operator-pinned pqk the verifier has not pinned: a valid
        # checkpoint whose PQ key id is outside the pinned set.
        proof["checkpoint_jws"] = _hybrid_checkpoint(
            operator,
            org=proof["org"],
            size=proof["size"],
            head_hash=proof["head_hash"],
            pq_kid="f" * 16,
        )
    if mutate == "mislabeled_key":
        # The right kid label holding a DIFFERENT ML-DSA key: the derived
        # id refuses to match the header's pqk.
        other = pq_generate()
        keys: dict[str, bytes | str] | None = {
            operator.pq_kid: pq_public_key_pem(other[1])
        }
    else:
        keys = None if mutate == "no_keys" else operator.pq_public_keys
    if mutate == "wrong_operators_key":
        _, _, ed_pem = _ed_pair_classical()
    else:
        ed_pem = operator.ed_public_pem
    result = verify_log_inclusion(
        proof,
        operator_public_key_pem=ed_pem,
        pq_public_keys=keys,
    )
    assert result.status == STATUS_LOG_BAD_SIGNATURE, result.reasons
    if mutate == "strip_mldsa_slot":
        assert any("does not frame" in r for r in result.reasons)
    if mutate == "flip_mldsa_byte":
        assert any("ML-DSA-65 component does not verify" in r for r in result.reasons)
    if mutate == "no_keys":
        assert any("no PQ keys were supplied" in r for r in result.reasons)
    if mutate == "unknown_kid":
        assert any("not among the supplied" in r for r in result.reasons)
    if mutate == "mislabeled_key":
        assert any("does not match the supplied" in r for r in result.reasons)


def test_checkpoint_header_hybrid_shape_is_closed():
    operator = _HybridOperator()
    entries = _log_entries(ORG, count=1)
    head = entries[0]
    # pqk without the profile entry: refused (odd half of the hybrid shape).
    header = {
        "alg": "EdDSA",
        "typ": "transparency-epoch/v1",
        "kid": "raucle-portal-test",
        "crit": ["raucle/v1"],
        "raucle/v1": "transparency",
        "pqk": operator.pq_kid,
    }
    payload = {
        "iss": "raucle-portal",
        "org": ORG,
        "epoch": 1,
        "size": 1,
        "head_hash": head["entry_hash"],
        "iat": int(time.time()),
        "nonce": "0" * 32,
    }
    signing_input = (
        _b64url_encode(_canonical(header)) + "." + _b64url_encode(_canonical(payload))
    ).encode("ascii")
    jws = signing_input.decode("ascii") + "." + _b64url(operator.ed_private.sign(signing_input))
    proof = {
        "org": ORG,
        "sequence": 1,
        "entries": entries,
        "size": 1,
        "head_hash": head["entry_hash"],
        "checkpoint_jws": jws,
    }
    result = verify_log_inclusion(
        proof,
        operator_public_key_pem=operator.ed_public_pem,
        pq_public_keys=operator.pq_public_keys,
    )
    assert result.status == STATUS_LOG_BAD_SIGNATURE
    assert any("without declaring the pq1 profile" in r for r in result.reasons)
    # An unknown crit shape under the hybrid profile: refused.
    proof["checkpoint_jws"] = _hybrid_checkpoint(
        operator, org=ORG, size=1, head_hash=head["entry_hash"]
    )
    doctored = proof["checkpoint_jws"].split(".")
    header = json.loads(base64.urlsafe_b64decode(doctored[0] + "=" * (-len(doctored[0]) % 4)))
    header["crit"] = ["raucle/pq1", "raucle/v1"]
    doctored[0] = _b64url_encode(_canonical(header))
    resig = (doctored[0] + "." + doctored[1]).encode("ascii")
    doctored[2] = operator.hybrid_signer.sign_both(resig)
    proof["checkpoint_jws"] = ".".join(doctored)
    result = verify_log_inclusion(
        proof,
        operator_public_key_pem=operator.ed_public_pem,
        pq_public_keys=operator.pq_public_keys,
    )
    assert result.status == STATUS_LOG_BAD_SIGNATURE
    assert any("documented hybrid set" in r for r in result.reasons)


def test_oversized_checkpoint_fails_closed():
    operator = _HybridOperator()
    entries = _log_entries(ORG, count=1)
    head = entries[0]
    proof = {
        "org": ORG,
        "sequence": 1,
        "entries": entries,
        "size": 1,
        "head_hash": head["entry_hash"],
        "checkpoint_jws": _hybrid_checkpoint(
            operator, org=ORG, size=1, head_hash=head["entry_hash"]
        ),
    }
    # A hybrid checkpoint fits the bound; one padded beyond it refuses.
    padded = {**proof, "checkpoint_jws": proof["checkpoint_jws"] + "A" * 65536}
    result = verify_log_inclusion(
        padded,
        operator_public_key_pem=operator.ed_public_pem,
        pq_public_keys=operator.pq_public_keys,
    )
    assert result.status == STATUS_LOG_BAD_SIGNATURE
    assert any(f"exceeds the {_LOG_MAX_CHECKPOINT_BYTES}-byte bound" in r for r in result.reasons)


def test_checkpoint_pqunavailable_never_classical_pass(monkeypatch):
    operator = _HybridOperator()
    entries = _log_entries(ORG)
    proof = _inclusion_proof(operator, entries, ORG)
    monkeypatch.setattr("raucle.pq._HAS_MLDSA", False)
    with pytest.raises(PQUnavailable):
        verify_log_inclusion(
            proof,
            operator_public_key_pem=operator.ed_public_pem,
            pq_public_keys=operator.pq_public_keys,
        )


def test_retained_checkpoint_binding_holds_for_hybrid_proofs():
    operator = _HybridOperator()
    entries = _log_entries(ORG)
    proof = _consistency_proof(operator, entries, ORG, from_size=1)
    retained = proof["from_checkpoint_jws"]
    kwargs = {
        "operator_public_key_pem": operator.ed_public_pem,
        "pq_public_keys": operator.pq_public_keys,
    }
    assert (
        verify_log_consistency(proof, retained_checkpoint_jws=retained, **kwargs).status
        == STATUS_LOG_CONSISTENT
    )
    later = _consistency_proof(operator, entries, ORG, from_size=2)
    result = verify_log_consistency(later, retained_checkpoint_jws=retained, **kwargs)
    assert result.status == STATUS_LOG_HEAD_MISMATCH
    assert "does not match the retained checkpoint" in result.reasons[0]


def test_classical_log_path_still_verifies_without_pq_parameters():
    # Backward compatibility: a classical log and proof verify exactly
    # as before (no PQ parameters anywhere).
    ed_private, _, ed_public_pem = _ed_pair_classical()
    entries = _log_entries(ORG)
    head = entries[-1]
    proof = {
        "org": ORG,
        "sequence": 1,
        "entries": entries,
        "size": head["sequence"],
        "head_hash": head["entry_hash"],
        "checkpoint_jws": _classical_checkpoint(
            ed_private, org=ORG, size=head["sequence"], head_hash=head["entry_hash"]
        ),
    }
    result = verify_log_inclusion(proof, operator_public_key_pem=ed_public_pem)
    assert result.status == STATUS_LOG_INCLUDED, result.reasons
