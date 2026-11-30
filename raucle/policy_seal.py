"""Operator-signed sidecar seals for control-plane files (RAU-02, M5/R5).

The policy file and the revocation/delegation registries are unsigned
control-plane artefacts today: filesystem write access to the enforcement
directory equals enforcement control. This module introduces the named
seal mechanism the threat model's M5 row calls for: a sidecar
``<file>.meta`` (the :mod:`raucle.receipt_store` sidecar precedent)
carrying the file's canonical SHA-256, the operator signer's Ed25519
signature over the FILE BYTES (never a wrapper document), the signer's
key id and a ``sealed_at`` epoch.

Loading (the gateway boot and reload paths) verifies the seal against
the current bytes and refuses with the named
:class:`raucle.errors.PolicySealRefused` when the seal is present and
does not match. The migration knob ``RAUCLE_POLICY_SEALING``
(``required`` | ``advisory`` | ``off``, default ``advisory``) governs ONE
case only: a file with NO seal at all. Under ``advisory`` the unsealed
file loads and the boot logs a named advisory; under ``required`` it
refuses; under ``off`` the mechanism is entirely inactive. A PRESENT
seal that diverges from the bytes is tamper evidence and refuses in
every mode except ``off`` (the explicit operator opt-out).

Contract notes an assessor should read:

- The sidecar is strict: unknown fields refuse, so a future field
  (rotation chains, cross-signatures) must be added deliberately to both
  writer and verifier. The one deliberate addition is the pq1 hybrid
  component (``pq_key_id`` + ``pq_signature``, see below).
- ``key_id`` in the sidecar is attribution metadata; the trust anchor is
  the verification key set the operator configures via
  ``RAUCLE_POLICY_SEAL_PUBLIC_KEY`` (a path, or several paths separated
  by the OS path separator). A seal signed by a key that is not in the
  configured set refuses by name.
- Quantum-ready seals (``raucle/pq1``, additive): sealing with a
  :class:`raucle.pq.HybridRecordSigner` writes ``pq_key_id`` plus
  ``pq_signature`` (ML-DSA-65, FIPS 204) into the sidecar, BOTH
  signatures over the FILE BYTES exactly as the classical seal covers
  them. Verification enforces the AND of both: a sidecar declaring
  ``pq_key_id`` verifies only when its ML-DSA-65 component verifies
  against the keys configured via ``RAUCLE_POLICY_SEAL_PQ_PUBLIC_KEY``
  (same multi-path pattern) or the caller-supplied ``pq_public_keys``.
  Unknown or missing PQ keys refuse; ``require_pq`` (quantum-strict) also
  refuses a classical-only seal; an oversize or truncated PQ signature
  refuses by name.
- Key ids follow the house convention: the first 16 hex of
  sha256(public PEM bytes) (:meth:`raucle.audit.Ed25519Signer.key_id`),
  and the ML-DSA-65 id is the first 16 hex of sha256(raw public key
  bytes) (:func:`raucle.pq.pq_key_id_from_public_key`).
- Verification is honest about state: ``verified``, ``unsealed`` and
  ``refused`` are distinct verdicts, so callers can log the unsealed
  case (advisory) without pretending a refusal happened - and neither
  state is ever presented as the other.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import tempfile
import time
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from raucle.errors import ConfigurationError

#: The sidecar suffix: the receipt store's ``.meta`` precedent, reused so
#: the suite has exactly one sidecar convention.
SEAL_SIDECAR_SUFFIX = ".meta"

#: The closed sidecar field set. Unknown fields refuse. ``pq_key_id`` and
#: ``pq_signature`` are the pq1 hybrid component: present only on hybrid
#: seals, both signatures covering the sealed FILE BYTES.
_META_FIELDS = frozenset(
    {
        "content_sha256",
        "key_id",
        "sealed_at",
        "signature",
        "pq_key_id",
        "pq_signature",
    }
)

#: The pq1 hybrid sidecar field names (closed field set members).
_PQ_KEY_ID = "pq_key_id"
_PQ_SIGNATURE = "pq_signature"

#: The closed sealing-mode vocabulary for ``RAUCLE_POLICY_SEALING``.
SEALING_MODES = ("required", "advisory", "off")

_MODE_ENV = "RAUCLE_POLICY_SEALING"
_KEY_ENV = "RAUCLE_POLICY_SEAL_PUBLIC_KEY"
_PQ_KEY_ENV = "RAUCLE_POLICY_SEAL_PQ_PUBLIC_KEY"

_HEX_DIGEST_LENGTH = 64


@dataclass(frozen=True)
class SealVerdict:
    """The outcome of verifying one file's sidecar seal.

    ``state`` is one of ``verified``, ``unsealed`` (no sidecar exists:
    the mode knob decides what that means) and ``refused`` (a sidecar
    exists and fails verification: tamper evidence). ``reason`` carries
    the named refusal text for the ``refused`` state.
    """

    state: str
    reason: str = ""
    content_sha256: str = ""


@dataclass(frozen=True)
class SealRecord:
    """The in-memory view of a seal that was just written."""

    path: str
    content_sha256: str
    key_id: str
    sealed_at: int
    pq_key_id: str | None = None  # set on a pq1 hybrid seal (ML-DSA-65)


def seal_path(data_path: str | Path) -> Path:
    """The sidecar path for *data_path*: ``<name><SEAL_SIDECAR_SUFFIX>``."""
    path = Path(data_path)
    return path.with_name(path.name + SEAL_SIDECAR_SUFFIX)


def sealing_mode() -> str:
    """Resolve ``RAUCLE_POLICY_SEALING`` (default ``advisory``).

    Unknown values refuse with :class:`ConfigurationError`: a mode the
    loader cannot interpret must fail closed at boot, not fall back to
    the default silently.
    """
    raw = (os.environ.get(_MODE_ENV) or "").strip().lower()
    if not raw:
        return "advisory"
    if raw not in SEALING_MODES:
        raise ConfigurationError(
            f"invalid {_MODE_ENV} {raw!r}: expected one of "
            + ", ".join(SEALING_MODES)
            + " (unknown values refuse at boot; the value may also come from "
            "a deployment overlay, so a typo must not pick the default)"
        )
    return raw


def public_key_id(pem: bytes) -> str:
    """The house key id: sha256(public PEM)[:16] (audit signer convention)."""
    return hashlib.sha256(pem).hexdigest()[:16]


def seal_public_keys_from_env() -> dict[str, bytes]:
    """Load the trusted seal verification keys from ``_KEY_ENV``.

    The env value holds one or more PEM-file paths (separated by the OS
    path separator, so a rotation keeps the old and the new key trusted
    side by side). Each key is parsed at load: an unreadable or
    unparseable configured key is explicitly-configured-but-broken and
    raises :class:`ConfigurationError` instead of quietly weakening
    verification. Returns ``{key_id: public_pem_bytes}``; an unset env
    returns ``{}`` - callers then refuse any PRESENT seal (the trust
    anchor is unknown) and treat ABSENT seals per the sealing mode.
    """
    raw = (os.environ.get(_KEY_ENV) or "").strip()
    if not raw:
        return {}
    keys: dict[str, bytes] = {}
    for part in [p.strip() for p in raw.split(os.pathsep) if p.strip()]:
        try:
            pem = Path(part).read_bytes()
        except OSError as exc:
            raise ConfigurationError(
                f"{_KEY_ENV} names a seal verification key that cannot be read "
                f"({part}): {exc.__class__.__name__}"
            ) from exc
        try:
            from cryptography.hazmat.primitives import serialization

            serialization.load_pem_public_key(pem)
        except Exception as exc:
            raise ConfigurationError(
                f"{_KEY_ENV} names a file that is not a PEM public key ({part}): "
                f"{exc.__class__.__name__}"
            ) from exc
        keys[public_key_id(pem)] = pem
    return keys


def seal_pq_public_keys_from_env() -> dict[str, Any]:
    """Load the trusted ML-DSA-65 seal verification keys from ``_PQ_KEY_ENV``.

    The mirror of :func:`seal_public_keys_from_env` for the pq1 hybrid
    component: the env value holds one or more ML-DSA-65 public-key PEM
    file paths (OS path separator, so the classical and PQ anchors are
    configured independently and rotate independently). Each key is
    parsed at load under the house PQ key id (first 16 hex of sha256 over
    the raw public key bytes, the id a hybrid seal sidecar records);
    unreadable paths, non-ML-DSA-65 PEMs and PQ-incapable runtimes are
    explicitly-configured-but-broken and raise instead of quietly
    weakening verification. An unset env returns ``{}`` - callers then
    refuse any PRESENT hybrid seal (the PQ trust anchor is unknown) while
    classical seals keep their own behaviour.
    """
    from raucle.pq import pq_key_id_from_public_key, pq_public_key_from_pem

    raw = (os.environ.get(_PQ_KEY_ENV) or "").strip()
    if not raw:
        return {}
    keys: dict[str, Any] = {}
    for part in [p.strip() for p in raw.split(os.pathsep) if p.strip()]:
        try:
            pem = Path(part).read_bytes()
        except OSError as exc:
            raise ConfigurationError(
                f"{_PQ_KEY_ENV} names an ML-DSA seal verification key that cannot "
                f"be read ({part}): {exc.__class__.__name__}"
            ) from exc
        try:
            key = pq_public_key_from_pem(pem.decode("ascii"))
        except Exception as exc:
            raise ConfigurationError(
                f"{_PQ_KEY_ENV} names a file that is not an ML-DSA-65 public key "
                f"PEM ({part}): {exc.__class__.__name__}"
            ) from exc
        keys[pq_key_id_from_public_key(key)] = key
    return keys


def seal_file(data_path: str | Path, signer: Any) -> SealRecord:
    """Seal *data_path* with the operator *signer* and write the sidecar.

    The signature covers the file's bytes exactly as they are on disk at
    sealing time - never a wrapper document, never a normalised form - so
    verification has no canonicalisation opinion to disagree with. A
    :class:`raucle.pq.HybridRecordSigner` writes the pq1 hybrid form:
    ``pq_key_id`` + ``pq_signature`` join the sidecar and BOTH signatures
    cover the same file bytes. The sidecar is persisted atomically
    (temporary file + ``os.replace`` on the same directory), mirroring the
    receipt store's ``.meta`` writes.
    """
    from raucle.pq import HybridRecordSigner

    path = Path(data_path)
    data = path.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    record = {
        "content_sha256": digest,
        "key_id": signer.key_id(),
        "sealed_at": int(time.time()),
        "signature": base64.b64encode(signer.sign(data)).decode("ascii"),
    }
    if isinstance(signer, HybridRecordSigner):
        # Both signatures over the SAME sealed file bytes; the classical
        # half above is deterministic, so it equals the hybrid signer's
        # classical component. The PQ fields are deliberate closed-set
        # members (writer and verifier moved together).
        sigs = signer.sign_record(data)
        record["signature"] = sigs["signature"]
        record[_PQ_KEY_ID] = sigs["pq_key_id"]
        record[_PQ_SIGNATURE] = sigs["pq_signature"]
    sidecar = seal_path(path)
    sidecar.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(sidecar.parent), prefix=f".{sidecar.name}.")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(json.dumps(record, sort_keys=True, indent=2).encode("utf-8"))
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, sidecar)
    except BaseException:
        with suppress(OSError):
            os.unlink(tmp_name)
        raise
    return SealRecord(
        path=str(path),
        content_sha256=digest,
        key_id=record["key_id"],
        sealed_at=record["sealed_at"],
        pq_key_id=record.get(_PQ_KEY_ID),
    )


def _refused(reason: str) -> SealVerdict:
    return SealVerdict(state="refused", reason=reason)


def verify_bytes(
    data_path: str | Path,
    data: bytes,
    keys: dict[str, bytes],
    pq_public_keys: dict[str, Any] | None = None,
    require_pq: bool = False,
) -> SealVerdict:
    """Verify the sidecar seal for *data* over the bytes already read.

    The load path uses THIS entry point: the same single read that is
    hashed is what the signature covers, so there is no re-read and no
    window between verification and parse.

    Quantum-strict verification (the pq1 migration knobs, named like every
    other hybrid surface): ``pq_public_keys`` maps a sidecar's declared
    ``pq_key_id`` to an ML-DSA-65 public key (object, PEM bytes or PEM
    string); ``require_pq=True`` refuses a present seal with no ML-DSA-65
    component (a field-stripped hybrid seal, or a classical seal presented
    to a quantum-strict verifier). An ABSENT seal stays an ``unsealed``
    verdict in every mode: the sealing mode knob, not ``require_pq``,
    governs that case.
    """
    path = Path(data_path)
    sidecar = seal_path(path)
    if not sidecar.exists():
        return SealVerdict(
            state="unsealed",
            reason="",
            content_sha256=hashlib.sha256(data).hexdigest(),
        )
    try:
        meta = json.loads(sidecar.read_text(encoding="utf-8"))
    except OSError as exc:
        return _refused(f"seal sidecar unreadable ({path.name}.meta): {exc.__class__.__name__}")
    except ValueError as exc:
        return _refused(f"seal sidecar is corrupt ({path.name}.meta): {exc}")
    if not isinstance(meta, dict):
        return _refused(f"seal sidecar is not a mapping ({path.name}.meta)")
    unknown = sorted(set(meta) - _META_FIELDS)
    if unknown:
        return _refused(f"seal sidecar carries unknown field(s) {', '.join(unknown)}")
    missing = sorted(_META_FIELDS - set(meta))
    # The hybrid component fields are OPTIONAL closed-set members: either
    # both are present (a pq1 hybrid seal) or both are absent (a classical
    # seal, whose "missing" list must not grow). A HALF-present pair is
    # refused by name; anything else remains an unknown-field refusal.
    pq_kid_present = _PQ_KEY_ID in meta
    pq_sig_present = _PQ_SIGNATURE in meta
    if pq_kid_present != pq_sig_present:
        return _refused(
            f"seal sidecar PQ fields are malformed ({path.name}.meta): "
            f"{_PQ_KEY_ID} and {_PQ_SIGNATURE} must be set together"
        )
    hybrid_declared = pq_kid_present
    if not hybrid_declared:
        missing = [f for f in missing if f not in (_PQ_KEY_ID, _PQ_SIGNATURE)]
    if missing:
        return _refused(f"seal sidecar is missing field(s) {', '.join(missing)}")
    if require_pq and not hybrid_declared:
        return _refused(
            "require_pq: seal carries no ML-DSA-65 component (a field-stripped "
            "hybrid seal, or a classical seal presented to a quantum-strict verifier)"
        )
    digest_recorded = meta["content_sha256"]
    key_id = meta["key_id"]
    sealed_at = meta["sealed_at"]
    signature_b64 = meta["signature"]
    if not isinstance(digest_recorded, str) or len(digest_recorded) != _HEX_DIGEST_LENGTH:
        return _refused(f"seal sidecar field 'content_sha256' is malformed ({path.name}.meta)")
    if not isinstance(key_id, str) or not key_id:
        return _refused(f"seal sidecar field 'key_id' is malformed ({path.name}.meta)")
    if isinstance(sealed_at, bool) or not isinstance(sealed_at, int):
        return _refused(
            f"seal sidecar field 'sealed_at' must be an integer epoch, got "
            f"{type(sealed_at).__name__}"
        )
    if not isinstance(signature_b64, str) or not signature_b64:
        return _refused(f"seal sidecar field 'signature' is malformed ({path.name}.meta)")
    key_pem = keys.get(key_id)
    if key_pem is None:
        return _refused(
            f"seal signed by key id '{key_id}' which is not among the configured "
            f"verification keys ({_KEY_ENV}); refusing"
        )
    try:
        signature = base64.b64decode(signature_b64, validate=True)
    except (binascii.Error, ValueError) as exc:
        return _refused(f"seal signature is not valid base64 ({path.name}.meta): {exc}")
    digest_current = hashlib.sha256(data).hexdigest()
    if digest_current != digest_recorded:
        return _refused(
            f"sealed content diverges from the current bytes ({path.name}): sealed "
            f"sha256 {digest_recorded} != current {digest_current} (tampered in place?)"
        )
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError as exc:
        return _refused(
            f"seal verification unavailable ({path.name}): the cryptography "
            f"extra is not installed: {exc.__class__.__name__}"
        )
    try:
        public_key = serialization.load_pem_public_key(key_pem)
        if not isinstance(public_key, Ed25519PublicKey):
            return _refused(
                f"configured verification key for seal key id '{key_id}' is not an "
                "Ed25519 public key"
            )
        public_key.verify(signature, data)
    except InvalidSignature:
        return _refused(
            f"seal signature does not verify over the current bytes ({path.name}, key id {key_id})"
        )
    except Exception as exc:  # unreadable key material at verify time
        return _refused(
            f"seal verification could not load the configured key for key id "
            f"'{key_id}': {exc.__class__.__name__}"
        )
    # pq1 hybrid AND semantics: a sidecar declaring pq_key_id is verified
    # only when its ML-DSA-65 component verifies over the same FILE BYTES
    # the classical signature covers. No downgrade path: the classical
    # half alone never upgrades a declared hybrid seal to verified.
    if hybrid_declared:
        pq_refusal = _pq_component_refusal(meta, data, pq_public_keys, path.name)
        if pq_refusal is not None:
            return _refused(pq_refusal)
    return SealVerdict(state="verified", reason="", content_sha256=digest_current)


def _pq_component_refusal(
    meta: dict[str, Any],
    data: bytes,
    pq_public_keys: dict[str, Any] | None,
    filename: str,
) -> str | None:
    """The ML-DSA-65 component gate of :func:`verify_bytes`.

    Returns the named refusal, or ``None`` when the sidecar's ML-DSA-65
    signature verifies over the file bytes against the configured key.
    """
    import binascii

    from raucle.pq import ML_DSA_65_SIG_LEN, PQUnavailable

    pq_key_id = meta[_PQ_KEY_ID]
    pq_sig_b64 = meta.get(_PQ_SIGNATURE)
    if not isinstance(pq_key_id, str) or not pq_key_id:
        return f"seal sidecar field '{_PQ_KEY_ID}' is malformed ({filename}.meta)"
    if not isinstance(pq_sig_b64, str) or not pq_sig_b64:
        return (
            f"seal sidecar field '{_PQ_SIGNATURE}' is malformed "
            f"({filename}.meta, pq_key_id {pq_key_id!r})"
        )
    pq_pem = (pq_public_keys or {}).get(pq_key_id)
    if pq_pem is None:
        return (
            f"seal signed by pq_key_id '{pq_key_id}' which is not among the "
            f"configured ML-DSA-65 verification keys ({_PQ_KEY_ENV}); refusing"
        )
    try:
        pq_sig = base64.b64decode(pq_sig_b64, validate=True)
    except (binascii.Error, ValueError) as exc:
        return f"seal PQ signature is not valid base64 ({filename}.meta): {exc}"
    if len(pq_sig) != ML_DSA_65_SIG_LEN:
        return (
            f"ML-DSA-65 seal signature must be {ML_DSA_65_SIG_LEN} bytes, got "
            f"{len(pq_sig)} ({filename}.meta: oversized or truncated hybrid seal)"
        )
    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa as _mldsa

        if isinstance(pq_pem, _mldsa.MLDSA65PublicKey):
            pq_key = pq_pem
        else:
            from raucle.pq import pq_public_key_from_pem

            pq_key = pq_public_key_from_pem(
                pq_pem.decode("ascii") if isinstance(pq_pem, bytes) else str(pq_pem)
            )
    except PQUnavailable as exc:
        return (
            "seal PQ verification unavailable: ML-DSA is not available in this "
            f"runtime (PQUnavailable: {exc})"
        )
    except Exception as exc:
        return (
            f"the configured ML-DSA-65 verification key for pq_key_id "
            f"'{pq_key_id}' could not be loaded: {exc.__class__.__name__}"
        )
    from cryptography.exceptions import InvalidSignature

    try:
        pq_key.verify(pq_sig, data)
    except InvalidSignature:
        return (
            f"seal ML-DSA-65 signature does not verify over the current bytes "
            f"({filename}, pq_key_id {pq_key_id})"
        )
    except Exception as exc:
        return (
            f"seal ML-DSA-65 verification failed ({filename}, pq_key_id {pq_key_id}): "
            f"{exc.__class__.__name__}"
        )
    return None


def verify_file_seal(
    data_path: str | Path,
    keys: dict[str, bytes],
    pq_public_keys: dict[str, Any] | None = None,
    require_pq: bool = False,
) -> SealVerdict:
    """Read *data_path* and verify its sidecar seal against the bytes.

    A data file that cannot be read at all is a REFUSED verdict, not an
    exception, so CLI callers report it in the same verdict vocabulary;
    the load-path callers refuse before this point (their read failure
    is the load error). The PQ keys and the quantum-strict flag pass
    through to :func:`verify_bytes`.
    """
    path = Path(data_path)
    try:
        data = path.read_bytes()
    except OSError as exc:
        return _refused(f"data file unreadable ({path.name}): {exc.__class__.__name__}")
    return verify_bytes(path, data, keys, pq_public_keys=pq_public_keys, require_pq=require_pq)


__all__ = [
    "SEAL_SIDECAR_SUFFIX",
    "SEALING_MODES",
    "SealRecord",
    "SealVerdict",
    "seal_file",
    "seal_path",
    "seal_public_keys_from_env",
    "seal_pq_public_keys_from_env",
    "sealing_mode",
    "public_key_id",
    "verify_bytes",
    "verify_file_seal",
]
