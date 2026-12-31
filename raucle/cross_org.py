"""X2 slice 3: cross-org receipt verification through the Trust Registry.

The acceptance this module serves (approved X2 programme): a third party
verifies ANOTHER organisation's receipt offline, holding no prior key
material from either organisation and trusting no organisation's operator.
The one trust anchor is the **registry operator key**, pinned out of band.

Given only two artefacts - the receipt and the registry artifact - the
verifier recomputes three legs, each named:

1. **The registry leg** - the artifact is a tamper-evident, operator-signed
   append-only log (:class:`~raucle.trust_registry.TrustRegistry`). The
   chain is re-hashed, every operator signature is verified against the
   PINNED anchor key (never a key riding the artifact), and the freshness
   pins (``min_index`` / ``expected_head_hash`` / ``max_age_seconds``)
   refuse a stale-snapshot rollback that would hide a later revocation.
2. **The receipt leg** - the receipt's ``agent_key_id`` is resolved through
   the registry (unknown or revoked keys are named refusals, fail-closed)
   and the signature is verified by the same
   :class:`~raucle.provenance.ProvenanceVerifier` an auditor runs over an
   exported chain - not a parallel reimplementation.
3. **The scope leg** - when the registry's record metadata carries the
   org's published capability statement, the receipt's claims are held to
   it: identity binding, statement signature, expiry, and tool/model
   conformance. Without a published statement the leg is honestly
   **unstated**, never green.

An optional **registration leg** pairs the verdict with the hosted
transparency log (X2 slice 2): the log's inclusion proof binds the receipt
digest to a signed epoch checkpoint, so "when was it registered" is
answered with an operator-independent timestamp. The proof is verified
with :func:`~raucle.transparency.verify_log_inclusion` against a PINNED
log operator key - the key riding the proof is convenience material,
never verification input.

Fail-closed throughout: every refusal is named, and nothing partially
verified is ever reported as verified.

The receipt leg is hybrid-aware (``raucle/pq1``, additive): the ML-DSA-65
key id a hybrid receipt declares (``pqk``) resolves through the registry's
dual-key publish (or explicit ``pq_public_keys``) exactly like the Ed25519
key, the receipt then verifies under BOTH components, and ``require_pq``
refuses a classical-only chain. An unknown or revoked PQ key is a named
fail-closed refusal; a runtime without ML-DSA raises ``PQUnavailable``
from the receipt leg, never a classical pass.
"""

from __future__ import annotations

import json
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from raucle.pq import PQ1_ALG, PQ1_PROFILE
from raucle.provenance import CapabilityStatement, ProvenanceVerifier, VerificationReport
from raucle.transparency import STATUS_LOG_INCLUDED
from raucle.trust_registry import RegistryIntegrityError, TrustRegistry

#: The envelope fields of a chain line (the x2 verifier page's contract).
_ENVELOPE_FIELDS = ("receipt_hash", "jws")


@dataclass
class CrossOrgVerdict:
    """The outcome of a cross-org verification. Every refusal reason is
    named; ``scope_verified`` is ``None`` when the registry publishes no
    capability statement for the key (the leg is unstated, not green)."""

    valid: bool = False
    reasons: list[str] = field(default_factory=list)
    registry_verified: bool = False
    issuer: str = ""
    key_id: str = ""
    revoked: bool = False
    receipt_verified: bool = False
    scope_verified: bool | None = None
    log_status: str | None = None
    registered_at: int | None = None
    checkpoint_iat: int | None = None
    head_index: int = -1
    head_hash: str = ""
    completeness_status: str | None = None
    overall_verdict: str | None = None


def _refuse(reasons: list[str], verdict: CrossOrgVerdict | None = None) -> CrossOrgVerdict:
    v = verdict or CrossOrgVerdict()
    v.valid = False
    v.reasons.extend(reasons)
    return v


def _parse_chain_envelopes(raw: str) -> tuple[list[dict[str, Any]] | None, str]:
    """Parse the brace form of the receipt input: chain envelope lines one
    per line, blank lines ignored. Every line must be exactly a
    {receipt_hash, jws} envelope - unknown envelope fields are malleability
    and are refused the same way the chain verifier refuses them. Returns
    ``(envelopes, refusal)`` - exactly one is set."""
    envelopes: list[dict[str, Any]] = []
    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            env = json.loads(line)
        except json.JSONDecodeError as exc:
            return None, f"chain line is not JSON: {exc}"
        if not isinstance(env, dict) or set(env) != set(_ENVELOPE_FIELDS):
            return None, (
                "chain line is not a {receipt_hash, jws} envelope "
                "(unknown or missing envelope fields)"
            )
        envelopes.append(env)
    if not envelopes:
        return None, "empty chain"
    return envelopes, ""
