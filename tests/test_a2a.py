"""Raucle ⇄ A2A binding: signed, offline-verifiable per-skill authorisation."""

from __future__ import annotations

import base64
import json
import subprocess
import sys
from pathlib import Path

import pytest

pytest.importorskip("cryptography")

from raucle import a2a
from raucle.pq import (
    HybridSigner,
    PQUnavailable,
    pq_available,
    pq_generate,
)
from raucle.provenance import AgentIdentity

requires_mldsa = pytest.mark.skipif(
    not pq_available(), reason="ML-DSA-65 unavailable in this cryptography build"
)

ISS = "https://acme.example/raucle"
CAP = "sha256:" + "ab" * 32
ROOT = "sha256:" + "00" * 32  # A's task-root receipt id (handoff is non-root)
INPUT = {"amount": 100}


def _cards(skill_caps=None):
    payments = AgentIdentity.generate(agent_id="agent:acme-payments")
    orch = AgentIdentity.generate(agent_id="agent:acme-orchestrator")
    callee = {
        "url": "https://agents.acme.example/pay",
        "skills": [{"id": "transfer"}],
        "metadata": a2a.card_metadata(
            iss=ISS,
            key_id=payments.key_id,
            public_key_b64=a2a.issuer_public_b64(payments.public_key_pem()),
            skill_capabilities=skill_caps,
        ),
    }
    caller = {
        "url": "https://agents.acme.example/orchestrator",
        "metadata": a2a.card_metadata(
            iss=ISS,
            key_id=orch.key_id,
            public_key_b64=a2a.issuer_public_b64(orch.public_key_pem()),
        ),
    }
    return orch, caller, callee


def _handoff(orch, callee, *, skill="transfer", cap=CAP, target=None, skill_input=INPUT):
    jws, rid = a2a.emit_handoff(
        orch,
        iss=ISS,
        skill=skill,
        target_url=target or callee["url"],
        skill_input=skill_input,
        parents=[ROOT],
        issued_at=1_700_000_000,
        capability_proof_hash=cap,
    )
    return jws


def test_valid_handoff_verifies_offline():
    orch, caller, callee = _cards(skill_caps={"transfer": CAP})
    jws = _handoff(orch, callee)
    v = a2a.verify_handoff(jws, caller, callee, expected_input=INPUT)
    assert v.ok, v.reason
    assert v.skill == "transfer"
    assert v.receipt_id.startswith("sha256:")
    assert v.payload["operation"] == "agent_handoff"


def test_handoff_requires_execution_input_before_reserving_receipt():
    orch, caller, callee = _cards(skill_caps={"transfer": CAP})
    jws = _handoff(orch, callee)
    seen: set[str] = set()
    verdict = a2a.verify_handoff(jws, caller, callee, seen_receipt_ids=seen)
    assert not verdict.ok
    assert "input is required" in verdict.reason
    assert not seen
    assert a2a.verify_handoff(jws, caller, callee, expected_input=INPUT, seen_receipt_ids=seen).ok


def test_attach_to_message_lists_extension_and_receipt():
    orch, _caller, callee = _cards()
    jws = _handoff(orch, callee)
    msg = a2a.attach_to_message({"messageId": "m", "parts": []}, jws)
    assert a2a.RAUCLE_A2A_EXTENSION_URI in msg["extensions"]
    assert msg["metadata"][a2a.RAUCLE_A2A_EXTENSION_URI]["receipt"] == jws


def test_rejects_unadvertised_skill():
    orch, caller, callee = _cards(skill_caps={"transfer": CAP})
    jws = _handoff(orch, callee, skill="drain_account")
    v = a2a.verify_handoff(jws, caller, callee)
    assert not v.ok
    assert "not advertised" in v.reason


def test_rejects_missing_capability_when_required():
    orch, caller, callee = _cards(skill_caps={"transfer": CAP})
    jws = _handoff(orch, callee, cap=None)  # required by the callee, not cited
    v = a2a.verify_handoff(jws, caller, callee)
    assert not v.ok
    assert "capability" in v.reason


def test_rejects_wrong_capability_hash():
    orch, caller, callee = _cards(skill_caps={"transfer": CAP})
    jws = _handoff(orch, callee, cap="sha256:" + "cd" * 32)
    v = a2a.verify_handoff(jws, caller, callee)
    assert not v.ok
    assert "capability" in v.reason


def test_rejects_wrong_target_agent():
    orch, caller, callee = _cards()
    jws = _handoff(orch, callee, target="https://evil.example/pay")
    v = a2a.verify_handoff(jws, caller, callee)
    assert not v.ok
    assert "target" in v.reason


def test_rejects_signature_from_key_not_in_caller_card():
    orch, caller, callee = _cards(skill_caps={"transfer": CAP})
    evil = AgentIdentity.generate(agent_id="agent:attacker")
    jws = _handoff(evil, callee)  # signed by a key NOT published in caller_card
    v = a2a.verify_handoff(jws, caller, callee)
    assert not v.ok
    assert "signature" in v.reason


def test_rejects_non_canonical_payload():
    """§6: a receipt whose payload is re-encoded non-canonically (here, a
    tampered but still base64url-decodable blob) must be rejected even if the
    signature were to match — the canonical byte-equality check catches it."""
    orch, caller, callee = _cards()
    jws = _handoff(orch, callee)
    header_b64, payload_b64, sig_b64 = jws.split(".")
    # Inject a non-canonical payload (leading space → not canonical JSON).
    bad_payload = base64.urlsafe_b64encode(b' {"operation":"agent_handoff"}').rstrip(b"=").decode()
    tampered = f"{header_b64}.{bad_payload}.{sig_b64}"
    v = a2a.verify_handoff(tampered, caller, callee)
    assert not v.ok  # fails on signature or canonical check — never accepts


def test_emit_requires_a_parent():
    """agent_handoff is non-root: a parentless receipt is not wire-valid."""
    orch, _caller, callee = _cards()
    with pytest.raises(ValueError, match="non-root"):
        a2a.emit_handoff(
            orch,
            iss=ISS,
            skill="transfer",
            target_url=callee["url"],
            skill_input=INPUT,
            parents=[],
            issued_at=1,
        )


def test_rejects_input_substitution():
    """High: a receipt signed for one input must not verify against another."""
    orch, caller, callee = _cards(skill_caps={"transfer": CAP})
    jws = _handoff(orch, callee, skill_input={"amount": 100})
    ok = a2a.verify_handoff(jws, caller, callee, expected_input={"amount": 100})
    assert ok.ok
    bad = a2a.verify_handoff(jws, caller, callee, expected_input={"amount": 999999})
    assert not bad.ok
    assert "input" in bad.reason


def test_rejects_replay_of_seen_receipt():
    """High: with a persisted seen-set, the same receipt verifies once, not twice."""
    orch, caller, callee = _cards(skill_caps={"transfer": CAP})
    jws = _handoff(orch, callee)
    seen: set[str] = set()
    assert a2a.verify_handoff(jws, caller, callee, expected_input=INPUT, seen_receipt_ids=seen).ok
    replay = a2a.verify_handoff(jws, caller, callee, expected_input=INPUT, seen_receipt_ids=seen)
    assert not replay.ok
    assert "replay" in replay.reason


def test_rejects_tampered_header_kid():
    """Medium: header.kid must bind payload.agent_key_id; a swapped (but
    re-signed) header with a different kid must be rejected."""
    import base64 as _b64
    import json as _json

    orch, caller, callee = _cards()
    jws = _handoff(orch, callee)
    header_b64, payload_b64, sig_b64 = jws.split(".")
    header = _json.loads(a2a._b64url_decode(header_b64))
    header["kid"] = "deadbeefdeadbeef"  # no longer == agent_key_id
    new_header_b64 = _b64.urlsafe_b64encode(a2a._canonical_json(header)).rstrip(b"=").decode()
    tampered = f"{new_header_b64}.{payload_b64}.{sig_b64}"
    v = a2a.verify_handoff(tampered, caller, callee)
    assert not v.ok  # fails on signature (header changed) or kid binding


def _sign_custom(identity, payload, *, extra_header=None):
    """Build a signed handoff JWS bypassing emit_handoff's guards, to test the
    verifier's own enforcement (parents, exact header)."""
    header = {
        "alg": "EdDSA",
        "typ": "provenance-receipt/v1",
        "kid": identity.key_id,
        "crit": ["raucle/v1"],
        "raucle/v1": "provenance",
        **(extra_header or {}),
    }
    si = (
        a2a._b64url_encode(a2a._canonical_json(header))
        + "."
        + a2a._b64url_encode(a2a._canonical_json(payload))
    ).encode("ascii")
    return si.decode("ascii") + "." + a2a._b64url_encode(identity.sign(si))


def _base_payload(orch, callee, **over):
    p = {
        "iss": ISS,
        "iat": 1,
        "agent_id": orch.agent_id,
        "agent_key_id": orch.key_id,
        "operation": "agent_handoff",
        "parents": [ROOT],
        "input_hash": a2a._sha256_hex(a2a._canonical_json(INPUT)),
        "output_hash": a2a._sha256_hex(a2a._canonical_json(INPUT)),
        "taint": ["untrusted_user"],
        "x_a2a_skill": "transfer",
        "x_a2a_target": callee["url"],
        "x_capability_proof_hash": CAP,
    }
    p.update(over)
    return p


def test_verifier_rejects_parentless_handoff(monkeypatch):
    """Codex Medium: a signed-but-parentless agent_handoff (crafted outside
    emit_handoff) must be rejected by the verifier, not only at emit."""
    orch, caller, callee = _cards(skill_caps={"transfer": CAP})
    # Re-key caller card to the orch we control here.
    jws = _sign_custom(orch, _base_payload(orch, callee, parents=[]))
    # Publish orch's key in the caller card so the signature verifies.
    caller["metadata"] = a2a.card_metadata(
        iss=ISS,
        key_id=orch.key_id,
        public_key_b64=a2a.issuer_public_b64(orch.public_key_pem()),
    )
    v = a2a.verify_handoff(jws, caller, callee)
    assert not v.ok
    assert "parent" in v.reason


def test_verifier_rejects_extra_header_member():
    """Codex Medium: header must be exactly the profile members; an extra
    protected header member (even with a valid signature) is rejected."""
    orch, _caller, callee = _cards(skill_caps={"transfer": CAP})
    caller = {
        "url": "https://agents.acme.example/orchestrator",
        "metadata": a2a.card_metadata(
            iss=ISS,
            key_id=orch.key_id,
            public_key_b64=a2a.issuer_public_b64(orch.public_key_pem()),
        ),
    }
    jws = _sign_custom(orch, _base_payload(orch, callee), extra_header={"x_extra": "smuggled"})
    v = a2a.verify_handoff(jws, caller, callee)
    assert not v.ok
    assert "header" in v.reason


def test_demo_runs_and_exits_zero(tmp_path):
    demo = Path(__file__).resolve().parent.parent / "examples" / "a2a_handoff" / "demo.py"
    repo = demo.parent.parent.parent
    proc = subprocess.run(
        [sys.executable, str(demo)],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        env={"PYTHONPATH": str(repo), "PATH": ""},
    )
    assert proc.returncode == 0, proc.stderr
    assert "RESULT: AUTHORISED" in proc.stdout
    assert proc.stdout.count("✗ REJECTED") == 5
    assert "AUTHZ BROKEN" not in proc.stdout


# ---------------------------------------------------------------------------
# pq1 hybrid hand-offs (additive; opt-in hybrid emission, fail-closed verify)
# ---------------------------------------------------------------------------


def _hybrid_cards(skill_caps=None):
    """A dual-key caller card (Ed25519 + ML-DSA-65 published) plus the hybrid
    signer wrapping the orchestrator's own Ed25519 key."""
    payments = AgentIdentity.generate(agent_id="agent:acme-payments")
    orch = AgentIdentity.generate(agent_id="agent:acme-orchestrator")
    hybrid = HybridSigner.from_ed25519(orch._private_key)
    callee = {
        "url": "https://agents.acme.example/pay",
        "skills": [{"id": "transfer"}],
        "metadata": a2a.card_metadata(
            iss=ISS,
            key_id=payments.key_id,
            public_key_b64=a2a.issuer_public_b64(payments.public_key_pem()),
            skill_capabilities=skill_caps,
        ),
    }
    caller = {
        "url": "https://agents.acme.example/orchestrator",
        "metadata": a2a.card_metadata(
            iss=ISS,
            key_id=orch.key_id,
            public_key_b64=a2a.issuer_public_b64(orch.public_key_pem()),
            pq_public_key_b64=a2a.issuer_pq_public_b64(hybrid.pq_private.public_key()),
        ),
    }
    return orch, hybrid, caller, callee


def _hybrid_handoff(orch, hybrid, callee, *, skill="transfer", cap=CAP):
    jws, _rid = a2a.emit_handoff(
        orch,
        iss=ISS,
        skill=skill,
        target_url=callee["url"],
        skill_input=INPUT,
        parents=[ROOT],
        issued_at=1_700_000_000,
        capability_proof_hash=cap,
        hybrid=hybrid,
    )
    return jws


def _classical_card_from(orch):
    """The caller card with the Ed25519 issuer key only (no PQ publication)."""
    return {
        "url": "https://agents.acme.example/orchestrator",
        "metadata": a2a.card_metadata(
            iss=ISS,
            key_id=orch.key_id,
            public_key_b64=a2a.issuer_public_b64(orch.public_key_pem()),
        ),
    }


def _slot_raw_bytes(jws: str) -> bytes:
    seg = jws.split(".")[2]
    return base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4))


@requires_mldsa
def test_hybrid_handoff_verifies_offline():
    """Happy path: a dual-key card plus a pq1 hand-off verifying both components."""
    orch, hybrid, caller, callee = _hybrid_cards(skill_caps={"transfer": CAP})
    jws = _hybrid_handoff(orch, hybrid, callee)
    # Wire shape unchanged for JOSE: still a three-segment Compact JWS whose
    # slot carries BOTH signatures at the constant framing (64 + 3309 bytes).
    assert len(jws.split(".")) == 3
    assert len(_slot_raw_bytes(jws)) == 64 + 3309
    v = a2a.verify_handoff(jws, caller, callee, expected_input=INPUT)
    assert v.ok, v.reason
    assert v.skill == "transfer"


@requires_mldsa
def test_hybrid_handoff_verifies_with_explicit_pq_key():
    """The explicit pq_public_key argument supplies the PQ leg when the card
    publishes only the classical key; raw bytes and key objects both resolve."""
    orch, hybrid, _caller, callee = _hybrid_cards(skill_caps={"transfer": CAP})
    jws = _hybrid_handoff(orch, hybrid, callee)
    card = _classical_card_from(orch)
    v = a2a.verify_handoff(
        jws, card, callee, expected_input=INPUT, pq_public_key=hybrid.pq_private.public_key()
    )
    assert v.ok, v.reason
    v2 = a2a.verify_handoff(
        jws,
        card,
        callee,
        expected_input=INPUT,
        pq_public_key=hybrid.pq_private.public_key().public_bytes_raw(),
    )
    assert v2.ok, v2.reason


@requires_mldsa
def test_hybrid_handoff_under_require_pq_stays_green():
    orch, hybrid, caller, callee = _hybrid_cards(skill_caps={"transfer": CAP})
    jws = _hybrid_handoff(orch, hybrid, callee)
    v = a2a.verify_handoff(jws, caller, callee, expected_input=INPUT, require_pq=True)
    assert v.ok, v.reason


@requires_mldsa
def test_classical_handoff_refused_under_require_pq():
    """No-downgrade regression 1: a classical-only hand-off is refused by name
    under require_pq, and still verifies without the flag (backward compat)."""
    orch, caller, callee = _cards(skill_caps={"transfer": CAP})
    jws = _handoff(orch, callee)
    v = a2a.verify_handoff(jws, caller, callee, require_pq=True)
    assert not v.ok
    assert "require_pq" in v.reason
    assert "raucle/pq1" in v.reason
    assert a2a.verify_handoff(jws, caller, callee, expected_input=INPUT).ok


@requires_mldsa
def test_hybrid_handoff_with_stripped_mldsa_refused():
    """No-downgrade regression 2a: the ML-DSA-65 component stripped, leaving an
    Ed25519-only slot under a pq1 header, is refused on the fixed 3373-byte
    framing BEFORE any crypto runs."""
    orch, hybrid, caller, callee = _hybrid_cards(skill_caps={"transfer": CAP})
    jws = _hybrid_handoff(orch, hybrid, callee)
    header_b64, payload_b64, _sig_b64 = jws.split(".")
    signing_input = (header_b64 + "." + payload_b64).encode("ascii")
    stripped = header_b64 + "." + payload_b64 + "." + a2a._b64url_encode(orch.sign(signing_input))
    v = a2a.verify_handoff(stripped, caller, callee)
    assert not v.ok
    assert "3373" in v.reason
    assert a2a.verify_handoff(stripped, caller, callee, require_pq=True).ok is False


@requires_mldsa
def test_hybrid_handoff_with_invalid_mldsa_component_refused():
    """No-downgrade regression 2b: a corrupt ML-DSA-65 component (the Ed25519
    half still valid) fails the receipt, and the reason names the component."""
    orch, hybrid, caller, callee = _hybrid_cards(skill_caps={"transfer": CAP})
    jws = _hybrid_handoff(orch, hybrid, callee)
    header_b64, payload_b64, sig_b64 = jws.split(".")
    raw = bytearray(_slot_raw_bytes(jws))
    raw[-1] ^= 0xFF  # the tamper lands inside the ML-DSA-65 (trailing) component
    tampered = header_b64 + "." + payload_b64 + "." + a2a._b64url_encode(bytes(raw))
    v = a2a.verify_handoff(tampered, caller, callee)
    assert not v.ok
    assert "ML-DSA-65" in v.reason


@requires_mldsa
def test_hybrid_handoff_refused_when_pq_key_not_supplied():
    """No-downgrade regression 3: a hybrid hand-off whose classical leg would
    verify is refused when no ML-DSA-65 key is resolvable - neither supplied
    nor published on the pinned card."""
    orch, hybrid, caller, callee = _hybrid_cards(skill_caps={"transfer": CAP})
    jws = _hybrid_handoff(orch, hybrid, callee)
    v = a2a.verify_handoff(jws, _classical_card_from(orch), callee)
    assert not v.ok
    assert "ML-DSA-65" in v.reason
    # And a card publishing a DIFFERENT PQ key is an unknown pqk: refused.
    other_hybrid = HybridSigner.from_ed25519(orch._private_key)
    decoy_card = _classical_card_from(orch)
    decoy_card["metadata"] = a2a.card_metadata(
        iss=ISS,
        key_id=orch.key_id,
        public_key_b64=a2a.issuer_public_b64(orch.public_key_pem()),
        pq_public_key_b64=a2a.issuer_pq_public_b64(other_hybrid.pq_private.public_key()),
    )
    v2 = a2a.verify_handoff(jws, decoy_card, callee)
    assert not v2.ok
    assert "does not name" in v2.reason


@requires_mldsa
def test_hybrid_slot_oversized_fails_closed():
    """Fail closed oversized: a slot one byte over the exact framing is refused
    on its length, before any signature is checked."""
    orch, hybrid, caller, callee = _hybrid_cards(skill_caps={"transfer": CAP})
    jws = _hybrid_handoff(orch, hybrid, callee)
    header_b64, payload_b64, _sig_b64 = jws.split(".")
    oversized = (
        header_b64 + "." + payload_b64 + "." + a2a._b64url_encode(_slot_raw_bytes(jws) + b"\x00")
    )
    v = a2a.verify_handoff(oversized, caller, callee)
    assert not v.ok
    assert "3374" in v.reason


@requires_mldsa
def test_hybrid_handoff_round_trips_serialisation():
    """The hybrid receipt survives a JSON round-trip of the message it is
    attached to, and still verifies from the carried bytes."""
    orch, hybrid, caller, callee = _hybrid_cards(skill_caps={"transfer": CAP})
    jws = _hybrid_handoff(orch, hybrid, callee)
    msg = a2a.attach_to_message({"messageId": "m", "parts": []}, jws)
    msg2 = json.loads(json.dumps(msg))
    carried = msg2["metadata"][a2a.RAUCLE_A2A_EXTENSION_URI]["receipt"]
    assert carried == jws
    v = a2a.verify_handoff(carried, caller, callee, expected_input=INPUT)
    assert v.ok, v.reason


@requires_mldsa
def test_pq1_header_with_bad_pqk_refused():
    """A pq1 hand-off whose header does not pin a proper 16-char ML-DSA key id
    is refused by name."""
    orch, hybrid, caller, callee = _hybrid_cards(skill_caps={"transfer": CAP})
    jws = _hybrid_handoff(orch, hybrid, callee)
    header_b64, payload_b64, sig_b64 = jws.split(".")
    header = json.loads(a2a._b64url_decode(header_b64))
    header["pqk"] = "zz"
    tampered = a2a._b64url_encode(a2a._canonical_json(header)) + "." + payload_b64 + "." + sig_b64
    v = a2a.verify_handoff(tampered, caller, callee)
    assert not v.ok
    assert "pqk" in v.reason


@requires_mldsa
def test_emit_handoff_rejects_non_hybrid_signer():
    """A hybrid argument that is not the wrapped-identity signer is a hard
    type error at emit: the classical component must stay bound to the
    identity key the header names."""
    orch, _hybrid, _caller, callee = _hybrid_cards()
    with pytest.raises(TypeError, match="HybridSigner"):
        a2a.emit_handoff(
            orch,
            iss=ISS,
            skill="transfer",
            target_url=callee["url"],
            skill_input=INPUT,
            parents=[ROOT],
            issued_at=1_700_000_000,
            hybrid="not-a-signer",
        )


@requires_mldsa
def test_hybrid_handoff_runtime_without_mldsa_raises_pq_unavailable(monkeypatch):
    """PQUnavailable stays distinct from a bad receipt: a runtime without
    ML-DSA support must surface the capability error, never a classical pass."""
    import raucle.pq as pq

    orch, hybrid, caller, callee = _hybrid_cards(skill_caps={"transfer": CAP})
    jws = _hybrid_handoff(orch, hybrid, callee)
    monkeypatch.setattr(pq, "_HAS_MLDSA", False)
    monkeypatch.setattr(pq, "mldsa", None)
    with pytest.raises(PQUnavailable):
        a2a.verify_handoff(jws, caller, callee)


@requires_mldsa
def test_pq_generate_keypair_wiring_unchanged():
    """The pq utility layer a2a relies on: key ids are the sha256-derived id and
    generation keeps returning the (private, public, id) triple."""
    pq_private, pq_public, pq_key_id = pq_generate()
    import hashlib

    raw = pq_public.public_bytes_raw()
    assert pq_key_id == hashlib.sha256(raw).hexdigest()[:16]
    assert len(raw) == 1952
