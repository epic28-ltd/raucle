"""Agent passport (P3) — a portable, registry-anchored agent identity.

An agent's :class:`~raucle.provenance.CapabilityStatement` already binds
``agent_id -> public key -> allowed tools/models``. But it is *self-signed*: it
says what the agent claims about itself. A **passport** adds the missing vouch —
the **issuing organisation countersigns it** with its issuer key, and that issuer
is resolvable in the shared :mod:`~raucle.trust_registry`. So a verifier in
any org, in any framework, can check one portable artifact and learn:

    "Org X (an issuer known to the registry) vouches that agent:Y holds key K and
     may use tools/models Z, until time T."

That is the cross-framework identity primitive: one signed file an agent carries,
verifiable offline against the registry, that any integration (LangChain, CrewAI,
Agent Framework, MCP, A2A) can anchor on before enforcing the agent's scope.

Verification is **fail-closed**: an issuer whose key is unknown or revoked in the
registry, a bad signature, or an expired passport all yield an invalid verdict.

Hybrid emission (``raucle/pq1``, opt-in): an issuer whose signer is
:class:`raucle.pq.HybridRecordSigner` countersigns the passport with BOTH
Ed25519 AND ML-DSA-65 (FIPS 204) over the same canonical body bytes when
``issue_passport(..., quantum=True)`` runs. The ML-DSA-65 component travels
as two fields OUTSIDE the signed body (``issuer_pq_key_id`` +
``issuer_pq_signature``), so a v1 verifier still sees a byte-identical
classical passport. Verification is the AND of both signatures: a passport
declaring ``issuer_pq_key_id`` is invalid unless its ML-DSA-65 component
verifies against a key the verifier resolves (an explicit ``pq_public_keys``
map or the issuing organisation's key published via
``TrustRegistry.publish_pq_key``). ``verify_passport(..., require_pq=True)``
is the quantum-strict mode: a passport with no ML-DSA-65 issuer component
is refused by name, so a field-stripped hybrid passport cannot pass a
verifier that was promised quantum-strict passports.

Usage::

    from raucle.passport import issue_passport, verify_passport
    passport = issue_passport(identity.statement, issuer_signer=org_signer, issuer="Org X")
    verdict = verify_passport(passport.to_dict(), registry=shared_registry)
    if verdict.valid:
        # trust verdict.agent_id <-> verdict.key_id and verdict.allowed_tools

CLI: ``raucle passport issue|verify``.

Honest limitation (same model as capability tokens): a hybrid passport
whose PQ fields are stripped of everything else verifies as a classical
passport unless the verifier pins ``require_pq`` out of band; emission is
opt-in and a runtime without ML-DSA raises ``PQUnavailable`` when asked to
check a present hybrid component, which is distinct from a bad-passport
verdict.
"""

from __future__ import annotations

import base64 as _base64
import datetime as _dt
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from raucle._paths import validate_path
from raucle.audit import _canonical_json, _sha256_hex
from raucle.provenance import (
    TRUST_MODE_AUTHORITY_ISSUED,
    CapabilityStatement,
)
from raucle.trust_registry import _MAX_CLOCK_SKEW_SECONDS

#: Passport format identifier.
PASSPORT_VERSION = "agent-passport/v1"


def _now() -> int:
    return int(_dt.datetime.now(_dt.timezone.utc).timestamp())


def _b64(data: bytes) -> str:
    return _base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64d(data: str) -> bytes:
    padding = "=" * ((4 - len(data) % 4) % 4)
    return _base64.urlsafe_b64decode(data + padding)


def _issuer_key_id(public_pem: bytes) -> str:
    return _sha256_hex(public_pem)[:16]


@dataclass
class AgentPassport:
    """An issuer-countersigned, registry-anchorable agent identity document.

    Hybrid (pq1) fields: ``issuer_pq_key_id`` and ``issuer_pq_signature``
    are set ONLY on hybrid passports and travel OUTSIDE the signed body
    (:meth:`body`), so the canonical body the issuer signs, and therefore
    the classical ``issuer_signature`` bytes, are unchanged from v1. Both
    signatures cover the same canonical body bytes.
    """

    statement: dict[str, Any]  # the subject's CapabilityStatement (.to_dict())
    issuer: str
    issuer_key_id: str
    issued_at: int
    expires_at: int | None = None
    issuer_signature: str = ""
    version: str = PASSPORT_VERSION
    issuer_pq_key_id: str | None = None
    issuer_pq_signature: str | None = None

    def body(self) -> dict[str, Any]:
        """Canonical body the issuer signs (excludes the signature).

        ``version`` is part of the signed body (read from the field, not a
        constant), so a tampered version either fails the version check or
        breaks the signature. The hybrid PQ fields are NOT part of the
        body: both signatures cover these same body bytes.
        """
        return {
            "version": self.version,
            "statement": self.statement,
            "issuer": self.issuer,
            "issuer_key_id": self.issuer_key_id,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
        }

    def to_dict(self) -> dict[str, Any]:
        d = self.body()
        d["issuer_signature"] = self.issuer_signature
        # Hybrid fields are serialised only when set, so a classical
        # passport's dict (and its JSON on disk) is byte-shape identical
        # to v1 (backward compatibility).
        if self.issuer_pq_key_id is not None:
            d["issuer_pq_key_id"] = self.issuer_pq_key_id
        if self.issuer_pq_signature is not None:
            d["issuer_pq_signature"] = self.issuer_pq_signature
        return d

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> AgentPassport:
        return cls(
            statement=d["statement"],
            issuer=d["issuer"],
            issuer_key_id=d["issuer_key_id"],
            issued_at=int(d["issued_at"]),
            expires_at=d.get("expires_at"),
            issuer_signature=d.get("issuer_signature", ""),
            version=d.get("version", PASSPORT_VERSION),
            issuer_pq_key_id=d.get("issuer_pq_key_id"),
            issuer_pq_signature=d.get("issuer_pq_signature"),
        )

    def save(self, path: str | Path) -> None:
        validate_path(path, must_exist=False).write_text(
            json.dumps(self.to_dict(), indent=2), encoding="utf-8"
        )

    @classmethod
    def load(cls, path: str | Path) -> AgentPassport:
        return cls.from_dict(json.loads(validate_path(path).read_text(encoding="utf-8")))


@dataclass
class PassportVerdict:
    """Outcome of verifying a passport against the registry."""

    valid: bool
    reason: str = ""
    agent_id: str = ""
    key_id: str = ""
    issuer: str = ""
    allowed_tools: list[str] = field(default_factory=list)
    allowed_models: list[str] = field(default_factory=list)
    # Lane Q16, informational: how the resolved capability statement was
    # vouched. A verified passport is by construction authority-issued
    # (registry-anchored, issuer-countersigned), so a valid verdict names
    # that trust mode and a failure verdict resolves no trust at all.
    # The label never upgrades the verdict from a self-signature.
    trust_mode: str = ""


def issue_passport(
    statement: Any,
    *,
    issuer_signer: Any,  # an Ed25519Signer, or a pq1 HybridRecordSigner for quantum=True
    issuer: str,
    ttl_seconds: int | None = None,
    quantum: bool = False,
) -> AgentPassport:
    """Issue (countersign) a passport for an agent's capability statement.

    ``statement`` is a ``CapabilityStatement`` (or its ``.to_dict()``). The
    issuing org signs the passport body with ``issuer_signer``; that issuer key
    must be published to the trust registry for verifiers to resolve it.

    ``ttl_seconds`` must be a POSITIVE integer when given (Q10, a second
    external review of the main branch, P1): ``0`` never means "no expiry"
    (it is refused by name, because the old ``if ttl_seconds else None``
    shape silently turned it into a never-expiring passport) and a negative
    ttl is refused rather than minting an already-expired passport. ``None``
    is the documented no-expiry mode (the CLI's ``--ttl`` default) and keeps
    its meaning.

    ``quantum=True`` is the pq1 hybrid emission opt-in: the issuer signer
    MUST be a :class:`raucle.pq.HybridRecordSigner` (the same Ed25519 issuer
    wrapped with an ML-DSA-65 key) and the passport carries BOTH signatures
    over the same canonical body bytes. The classical ``issuer_signature``
    stays byte-identical to a classical issuance (Ed25519 is deterministic),
    so the migration is additive. Hybrid emission requires an ML-DSA-capable
    runtime and raises :class:`raucle.pq.PQUnavailable` on one without.
    """
    stmt = statement.to_dict() if hasattr(statement, "to_dict") else dict(statement)
    issued_at = _now()
    if ttl_seconds is not None and (
        isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int) or ttl_seconds <= 0
    ):
        raise ValueError(
            f"ttl_seconds must be a positive integer number of seconds, got "
            f"{ttl_seconds!r}; pass None for the documented no-expiry mode"
        )
    if quantum:
        # pq1 hybrid emission: the ML-DSA-65 key lives in the issuer signer.
        # Constructing a HybridRecordSigner on a runtime without ML-DSA
        # raises PQUnavailable (fail-closed, never a silent classical
        # downgrade of a requested hybrid passport).
        from raucle.pq import HybridRecordSigner

        if not isinstance(issuer_signer, HybridRecordSigner):
            raise ValueError(
                "quantum=True requires the issuer signer to be a "
                "raucle.pq.HybridRecordSigner (the Ed25519 issuer wrapped with "
                "an ML-DSA-65 key); pass quantum=False for classical emission"
            )
        hybrid_issuer: HybridRecordSigner | None = issuer_signer
    else:
        hybrid_issuer = None
    passport = AgentPassport(
        statement=stmt,
        issuer=issuer,
        issuer_key_id=_issuer_key_id(issuer_signer.public_key_pem()),
        issued_at=issued_at,
        expires_at=(issued_at + ttl_seconds) if ttl_seconds is not None else None,
    )
    signing_input = _canonical_json(passport.body())
    passport.issuer_signature = _b64(issuer_signer.sign(signing_input))
    if hybrid_issuer is not None:
        # The PQ component covers the SAME canonical body bytes and travels
        # OUTSIDE the signed body (the house named-field record form): the
        # classical half stays exactly what a v1 verifier checks.
        sigs = hybrid_issuer.sign_record(signing_input)
        passport.issuer_pq_key_id = sigs["pq_key_id"]
        passport.issuer_pq_signature = sigs["pq_signature"]
    return passport


def _parse_passport(passport: dict[str, Any] | AgentPassport) -> AgentPassport | PassportVerdict:
    """Parse and validate the passport shape, fail-closed (codex #7)."""
    try:
        p = passport if isinstance(passport, AgentPassport) else AgentPassport.from_dict(passport)
        if not isinstance(p.statement, dict) or not isinstance(p.issuer_key_id, str):
            return PassportVerdict(False, "malformed passport (bad statement/issuer_key_id)")
        # Strict expiry type: a numeric STRING would pass int() coercion and
        # signature verification, then crash the ts >= expires_at comparison —
        # a verifier DoS instead of fail-closed (codex r9). bool is an int
        # subclass, so exclude it explicitly.
        if p.expires_at is not None and (
            not isinstance(p.expires_at, int) or isinstance(p.expires_at, bool)
        ):
            return PassportVerdict(False, "malformed passport (expires_at must be an integer)")
        # Hybrid field shapes fail closed: the PQ component is either fully
        # absent (a classical passport) or a matching key id + signature
        # pair. A half-present pair is malformed, never verifiable.
        pq_kid = p.issuer_pq_key_id
        pq_sig = p.issuer_pq_signature
        if pq_kid is not None and (not isinstance(pq_kid, str) or not pq_kid):
            return PassportVerdict(
                False, "malformed passport (issuer_pq_key_id must be a non-empty string)"
            )
        if pq_sig is not None and (not isinstance(pq_sig, str) or not pq_sig):
            return PassportVerdict(
                False, "malformed passport (issuer_pq_signature must be a non-empty string)"
            )
        if (pq_kid is None) != (pq_sig is None):
            return PassportVerdict(
                False,
                "malformed passport (issuer_pq_key_id and issuer_pq_signature "
                "must be set together)",
            )
        return p
    except (KeyError, TypeError, ValueError, AttributeError) as exc:
        return PassportVerdict(False, f"malformed passport: {type(exc).__name__}")


def _verify_passport_signature(p: AgentPassport, pem: str) -> PassportVerdict | None:
    """Verify the issuer signature. Returns a failure verdict or None on success."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    try:
        loaded = serialization.load_pem_public_key(pem.encode())
        if not isinstance(loaded, Ed25519PublicKey):
            return PassportVerdict(False, "issuer key is not Ed25519")
        loaded.verify(_b64d(p.issuer_signature), _canonical_json(p.body()))
    except (InvalidSignature, ValueError, TypeError):
        return PassportVerdict(False, "issuer signature did not verify")
    return None


def _passport_structural_verdict(p: AgentPassport) -> PassportVerdict | None:
    """The version and statement-structural gates of :func:`verify_passport`.

    Moved verbatim (S3776 helper): an unknown version, or a vouched
    statement that fails the production ``CapabilityStatement`` parser
    (Q10, P1), yields the exact same named failure verdicts.
    """
    if p.body().get("version") != PASSPORT_VERSION:
        return PassportVerdict(False, f"unknown passport version {p.body().get('version')!r}")

    # Structural validation of the vouched statement (Q10, P1): reuse the
    # production ``CapabilityStatement`` parser rather than re-implementing
    # it. A statement with unknown fields or wrong shapes fails with a named
    # reason DISTINCT from unknown statements/issuers.
    try:
        CapabilityStatement.from_dict(p.statement)
    except (ValueError, TypeError, KeyError, AttributeError) as exc:
        return PassportVerdict(False, f"passport statement failed structural validation: {exc}")
    return None


def _passport_window_verdict(p: AgentPassport, ts: int) -> PassportVerdict | None:
    """The time-window gates of :func:`verify_passport`.

    Moved verbatim (S3776 helper): issued_at beyond the clock-skew
    allowance and expiry fail closed with the same reasons.
    """
    # issued_at must not sit in the future beyond a small clock-skew
    # allowance (Q10, P1): the same allowance the trust registry applies
    # to signed heads, so warm clocks do not fail closed.
    if p.issued_at > ts + _MAX_CLOCK_SKEW_SECONDS:
        return PassportVerdict(
            False,
            f"passport issued_at {p.issued_at} is in the future (now {ts}, "
            f"allowed skew {_MAX_CLOCK_SKEW_SECONDS}s)",
        )
    if p.expires_at is not None and ts >= p.expires_at:
        return PassportVerdict(False, f"passport expired at {p.expires_at}")
    return None


def _passport_pq_verdict(
    p: AgentPassport,
    *,
    pq_public_keys: Any,
    registry: Any,
) -> PassportVerdict | None:
    """The ML-DSA-65 component gate of :func:`verify_passport`.

    Fail-closed AND semantics (the pq1 rule): a passport declaring
    ``issuer_pq_key_id`` is valid only when its ML-DSA-65 component
    verifies over the SAME canonical body bytes the classical signature
    covers. Unknown key id, missing keys, a malformed or oversize
    signature all yield named invalid verdicts. A runtime without
    ML-DSA raises :class:`raucle.pq.PQUnavailable` ("cannot check the
    hybrid component"), which is distinct from a bad-artefact verdict.
    """
    if p.issuer_pq_key_id is None:
        return None
    import base64 as _b64field

    kid = p.issuer_pq_key_id
    pq_key = None
    if pq_public_keys:
        pq_key = pq_public_keys.get(kid)
    if pq_key is None and registry is not None:
        # The dual-key registry is the design resolver: the issuing org
        # publishes its ML-DSA-65 key beside its Ed25519 key, and
        # revoked/unknown ids resolve to None (fail closed).
        resolver = getattr(registry, "resolve_pq_key", None)
        if callable(resolver):
            pq_key = resolver(kid)
    if pq_key is None:
        return PassportVerdict(
            False,
            f"passport carries issuer_pq_key_id {kid!r} but no ML-DSA-65 "
            "public key was supplied (pq_public_keys) or is published under "
            "that id in the registry; the hybrid passport cannot be verified "
            "(fail-closed)",
        )
    try:
        pq_sig = _b64field.b64decode(p.issuer_pq_signature or "", validate=True)
    except Exception as exc:
        return PassportVerdict(False, f"issuer_pq_signature is not valid base64: {exc}")
    from raucle.pq import ML_DSA_65_SIG_LEN, PQUnavailable

    if len(pq_sig) != ML_DSA_65_SIG_LEN:
        return PassportVerdict(
            False,
            f"ML-DSA-65 issuer component must be {ML_DSA_65_SIG_LEN} bytes, "
            f"got {len(pq_sig)} (oversized or truncated hybrid passport)",
        )
    mldsa_class: Any = None
    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa as _mldsa_mod

        mldsa_class = _mldsa_mod.MLDSA65PublicKey
    except ImportError:  # pragma: no cover - backend-dependent
        pass
    pq_public: Any = None
    try:
        if mldsa_class is not None and isinstance(pq_key, mldsa_class):
            pq_public = pq_key
        else:
            from raucle.pq import pq_public_key_from_pem

            pq_public = pq_public_key_from_pem(
                pq_key.decode("ascii") if isinstance(pq_key, bytes) else str(pq_key)
            )
    except PQUnavailable:
        # Runtime capability gap, not a bad artefact: the caller can
        # distinguish "cannot PQ-verify here" from an invalid passport.
        raise
    except Exception as exc:
        return PassportVerdict(
            False,
            f"the ML-DSA-65 verification key for issuer_pq_key_id {kid!r} "
            f"could not be loaded: {type(exc).__name__}",
        )
    try:
        pq_public.verify(pq_sig, _canonical_json(p.body()))
    except Exception as exc:
        return PassportVerdict(
            False,
            f"hybrid passport failed the ML-DSA-65 issuer component: {exc}",
        )
    return None


def verify_passport(
    passport: dict[str, Any] | AgentPassport,
    *,
    registry: Any,
    now: int | None = None,
    pq_public_keys: Any = None,
    require_pq: bool = False,
) -> PassportVerdict:
    """Verify a passport **fail-closed** against the shared trust registry.

    Checks, in order: known version → the vouched statement passes structural
    validation (the production ``CapabilityStatement`` parser, Q10) → issuer
    key resolves to an *active* key in the registry (unknown/revoked →
    invalid) → issuer signature verifies → issued_at not in the future beyond
    the clock-skew allowance (Q10) → not expired. On success the verdict
    carries the vouched agent identity and its allowed tools/models, ready
    for a framework integration to enforce.

    Quantum-strict verification (the pq1 migration knobs, named like every
    other hybrid surface):

    - ``pq_public_keys``: optional ``{pq_key_id: ML-DSA-65 key (object, PEM
      bytes or PEM string)}`` map. It wins over the registry when both name
      the same id.
    - ``require_pq=True``: a passport with NO ML-DSA-65 issuer component is
      refused by name (a field-stripped hybrid passport, or a classical
      passport presented to a quantum-strict verifier). Hybrid passports
      then need BOTH signatures to verify.
    """
    # Fail-closed on ANY malformed input — a parse/shape error must yield an
    # invalid verdict, never an exception (codex #7).
    parsed = _parse_passport(passport)
    if isinstance(parsed, PassportVerdict):
        return parsed
    p = parsed

    structural = _passport_structural_verdict(p)
    if structural is not None:
        return structural

    # Quantum-strict mode: a passport with no ML-DSA-65 issuer component is
    # refused BY NAME before any registry resolution, so a field-stripped
    # hybrid passport (its classical half alone still verifies) cannot pass
    # a verifier that was promised hybrid passports.
    if require_pq and p.issuer_pq_key_id is None:
        return PassportVerdict(
            False,
            "require_pq: passport carries no ML-DSA-65 issuer component "
            "(a field-stripped hybrid passport, or a classical passport "
            "presented to a quantum-strict verifier)",
        )

    # Resolve the registry RECORD (not just the key) so we can check the
    # authoritative issuer identity, not the passport's self-asserted one.
    record = registry.resolve(p.issuer_key_id)
    if record is None or record.revoked:
        why = "revoked" if (record is not None and record.revoked) else "unknown"
        return PassportVerdict(False, f"issuer key_id {p.issuer_key_id} is {why} in the registry")

    sig_verdict = _verify_passport_signature(p, record.public_key_pem)
    if sig_verdict is not None:
        return sig_verdict

    # Hybrid (pq1) AND semantics: a passport declaring issuer_pq_key_id is
    # valid only when its ML-DSA-65 component verifies over the same
    # canonical body bytes. No downgrade path: the classical half alone
    # never upgrades a declared hybrid passport to valid.
    hybrid = _passport_pq_verdict(p, pq_public_keys=pq_public_keys, registry=registry)
    if hybrid is not None:
        return hybrid

    # Anti-impersonation: the issuer NAME the passport claims must match the
    # registry's authoritative record for this key. Otherwise a registered org
    # could sign a passport claiming to be a DIFFERENT org (codex #2).
    if p.issuer != record.issuer:
        return PassportVerdict(
            False,
            f"issuer mismatch: passport claims {p.issuer!r} but key {p.issuer_key_id} "
            f"is registered to {record.issuer!r}",
        )

    window = _passport_window_verdict(p, ts=now if now is not None else _now())
    if window is not None:
        return window

    stmt = p.statement
    return PassportVerdict(
        valid=True,
        reason="passport verified against registry",
        agent_id=stmt.get("agent_id", ""),
        key_id=stmt.get("key_id", ""),
        issuer=p.issuer,
        allowed_tools=list(stmt.get("allowed_tools") or []),
        allowed_models=list(stmt.get("allowed_models") or []),
        trust_mode=TRUST_MODE_AUTHORITY_ISSUED,
    )


__all__ = [
    "PASSPORT_VERSION",
    "AgentPassport",
    "PassportVerdict",
    "issue_passport",
    "verify_passport",
]
