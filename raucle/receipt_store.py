"""Segmented receipt store: size-based segments with seal sidecars.

PR-B Task B2. The receipt store stops being one immortal file. Writes go to
an active segment; when it exceeds ``max_segment_bytes`` the store appends a
seal sidecar (.meta), seals the segment (read-only), and starts the next.

A sealed segment IS a valid receipt chain: plain JSONL of
``{"receipt_hash", "jws"}`` minimal envelopes, nothing else, so it is
directly consumable by ``raucle audit-pack build`` and
``ProvenanceVerifier`` byte-for-byte. Seal metadata (receipt count, last
hash, sealed_at) lives in a ``.meta`` sidecar, never inside the segment -
the chain stays pure for every existing verifier and all five reference
ports.

Query surface (``recent``, ``find_by_hash``, ``total_receipt_count``) reads
newest-first across segments without loading everything into memory: the
active segment is tailed, sealed segments are read backwards.

The trust story stays where it belongs: segments are the chain of record,
tamper-evident through the receipt signatures inside them and
the sealed read-only mode. Query helpers are conveniences, never a trust decision.

Restart resume: a store that lands on an existing writable tail segment
resumes writing INTO it on the first append instead of starting a new
numbered segment, so no writable segment is ever orphaned as unsealed
and never reopened. Resume and seal both fail closed by name (``ReceiptStoreSealRefused``)
when a segment holds an unparsable non-blank line: nothing silently seals
a torn record or chains past it.

The seal meta records its trust state honestly: with a configured seal
signer (an optional house ``Signer``, e.g. an Ed25519 ``raucle.audit.Ed25519Signer``)
each ``.meta`` carries ``key_id`` plus a base64 Ed25519 ``signature`` over
the canonical meta bytes, checked offline by ``verify_seal_meta``; with no
seal identity configured the meta records ``unsigned: true`` instead -
anonymous sealing is never presented as signed.

Quantum-ready seals (``raucle/pq1``, additive): when the seal identity is a
:class:`raucle.pq.HybridRecordSigner`, each ``.meta`` carries BOTH
signatures over the same canonical meta bytes - ``key_id`` +
``signature`` (Ed25519, unchanged shapes) plus ``pq_key_id`` +
``pq_signature`` (ML-DSA-65, FIPS 204). Verification enforces the AND of
both: a meta declaring ``pq_key_id`` is verified only when its ML-DSA-65
component verifies against a supplied ``pq_public_keys`` map, unknown/
missing PQ keys fail closed, ``require_pq=True`` refuses a classical-only
seal, and an oversize or truncated PQ signature is refused by name. Chain
segments stay pure ``{"receipt_hash", "jws"}`` envelopes: no PQ field ever
enters a segment file, the seal metadata never leaves the ``.meta``
sidecar.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import stat
import threading
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from raucle.errors import ReceiptStoreSealRefused

_DEFAULT_SEGMENT_BYTES = 64 * 1024 * 1024  # 64 MiB

#: Meta keys recording the seal's trust state (signed seal).
_SIGNATURE_KEY = "signature"
_KEY_ID_KEY = "key_id"
#: Meta keys recording the seal's ML-DSA-65 component (pq1 hybrid seal;
#: absent on classical seals, never inside a segment file).
_PQ_KEY_ID_KEY = "pq_key_id"
_PQ_SIGNATURE_KEY = "pq_signature"
#: Meta key recording an anonymous seal (no seal identity configured).
_UNSIGNED_KEY = "unsigned"
#: The fields the seal signature must never cover: the signature itself
#: and the two PQ component fields. Sign and verify feed the same
#: exclusion set, so the covered material is byte-identical; classical
#: metas carry none of the PQ fields, so the exclusion changes nothing
#: for them (backward compatibility for every existing sidecar).
_SIGNATURE_SELF_FIELDS = frozenset({_SIGNATURE_KEY, _PQ_KEY_ID_KEY, _PQ_SIGNATURE_KEY})


class SegmentedReceiptStore:
    """Append-only receipt storage with size-based segmentation.

    Parameters
    ----------
    base_dir
        Directory holding ``seg-NNNNNN.jsonl`` files.
    max_segment_bytes
        Rollover threshold. Sealing happens after a write pushes the active
        segment over the limit (never mid-record).
    seal_signer
        Optional house seal identity: an object with ``sign(data: bytes)``,
        ``public_key_pem()`` and a ``key_id`` (:class:`raucle.audit.Ed25519Signer`
        or the KMS signers satisfy this). When configured, every seal meta
        carries ``key_id`` plus an Ed25519 ``signature`` over the canonical
        meta bytes; a :class:`raucle.pq.HybridRecordSigner` additionally
        writes ``pq_key_id`` + ``pq_signature`` (the pq1 hybrid seal, dual
        keys, AND verification, see ``verify_seal_meta``); when not
        configured, the meta records ``unsigned: true``.
    """

    def __init__(
        self,
        base_dir: str | Path,
        max_segment_bytes: int = _DEFAULT_SEGMENT_BYTES,
        seal_signer: Any | None = None,
    ) -> None:
        self._base = Path(base_dir)
        self._seal_signer = seal_signer
        # Write/seal mutual exclusion: a concurrent operator seal (or segment
        # rollover) closes the active file; without this lock a racing append
        # writes into the closed handle (ValueError: I/O operation on closed
        # file) and the receipt is silently dropped.
        self._lock = threading.Lock()
        # Floor at one minimal record so a misconfiguration cannot create
        # an infinite rollover loop.
        self._max_bytes = max(64, int(max_segment_bytes))
        self._active_name: str | None = None
        self._active_file: Any = None
        self._active_size = 0
        # Active segment is opened lazily on first write, so an unused store
        # touches nothing.
        self._base.mkdir(parents=True, exist_ok=True)
        existing = self.segments()
        if existing and _is_writable(existing[-1]):
            last = existing[-1]
            self._active_name = last.name
            self._active_size = last.stat().st_size

    # ------------------------------------------------------------------
    # Write path
    # ------------------------------------------------------------------

    def append_line(self, line: str) -> None:
        """Append one record line (no newline; caller's line must be JSON).

        Flushes per write. Seals the segment when the write crossed the
        threshold.

        A failed write/flush/fsync raises to the caller AND drops the open
        handle, so the NEXT append re-opens the segment and re-validates
        its tail: an append that died mid-record must never be silently
        chained past.
        """
        if not line.endswith("\n"):
            line += "\n"
        with self._lock:
            if self._active_file is None:
                self._resume_or_start_segment()
            assert self._active_file is not None
            try:
                self._active_file.write(line)
                self._active_file.flush()
                os.fsync(self._active_file.fileno())
            except Exception:
                # The write may have landed partially: a torn tail now
                # exists or the file's true size is ahead of the tracked
                # one. Resetting the handle makes the next append go
                # through _open_existing_segment, which re-validates the
                # tail and re-reads the size from disk (both fail closed
                # on a torn record, resume cleanly on an intact one).
                self._active_file = None
                raise
            self._active_size += len(line.encode("utf-8"))
            if self._active_size >= self._max_bytes:
                self._seal_active()

    def seal_now(self) -> str | None:
        """Operator action: seal the active segment immediately."""
        with self._lock:
            return self._seal_active()

    def set_seal_signer(self, signer: Any | None) -> None:
        """Bind (or replace) the seal identity after construction.

        Boot order in the gateway constructs the store before its signing
        identity exists: the gateway calls this right after the identity
        bootstrap. A store sealing before any signer is bound records
        ``unsigned: true`` for that seal - honest by construction.
        """
        with self._lock:
            self._seal_signer = signer

    # ------------------------------------------------------------------
    # Read path (bounded memory)
    # ------------------------------------------------------------------

    @property
    def active_segment(self) -> str | None:
        return self._active_name

    def segments(self) -> list[Path]:
        """All segment files, oldest first."""
        return sorted(self._base.glob("seg-*.jsonl"))

    def total_receipt_count(self) -> int:
        count = 0
        for seg in self.segments():
            count += self._count_lines(seg)
        return count

    def recent(self, limit: int = 50) -> list[dict[str, Any]]:
        """Newest-first records across all segments, at most *limit*.

        Reads the active segment's tail first, then walks sealed segments
        backwards. Only holds *limit* records in memory.
        """
        out: list[dict[str, Any]] = []
        for seg in reversed(self.segments()):
            if len(out) >= limit:
                break
            for rec in self._iter_records_reverse(seg):
                out.append(rec)
                if len(out) >= limit:
                    break
        return out

    def find_by_hash(self, receipt_hash: str) -> dict[str, Any] | None:
        """Locate one record by receipt hash across segments."""
        for seg in reversed(self.segments()):
            for rec in self._iter_records_reverse(seg):
                if rec.get("receipt_hash") == receipt_hash:
                    return rec
        return None

    # ------------------------------------------------------------------
    # Internals
    # ------------------------------------------------------------------

    def _start_segment(self, index: int) -> None:
        name = f"seg-{index:06d}.jsonl"
        path = self._base / name
        self._active_file = open(path, "a", encoding="utf-8")  # noqa: SIM115
        self._active_name = name
        self._active_size = path.stat().st_size

    def _resume_or_start_segment(self) -> None:
        """Lazy open for the write path: resume the recorded writable tail
        segment when one exists, else start the next numbered segment.

        Resume semantics (external review of v0.23.7): a constructor that
        lands on an existing writable last segment records its name; the
        first write REOPENS that segment instead of orphaning it as an
        unsealed, never-reopened, forever-writable file.
        """
        if self._active_name is not None:
            path = self._base / self._active_name
            if path.exists() and _is_writable(path):
                self._open_existing_segment(self._active_name)
                return
        self._start_segment(len(self.segments()))

    def _open_existing_segment(self, name: str) -> None:
        """Re-open an existing writable segment in append mode.

        Sets ``_active_name``/``_active_size`` from disk. Fails closed by
        name (:class:`ReceiptStoreSealRefused`) when the tail (the last
        non-blank line) is unparsable: chaining a new record after a torn
        write would build a second record stream inside one segment file.
        Fails closed by name too when a ``.meta`` sidecar exists while the
        segment is still writable (a seal that crashed before its
        read-only flip): resuming would grow a sealed segment past its
        recorded receipt seal.
        """
        path = self._base / name
        meta_path = self._base / (name + ".meta")
        if meta_path.exists():
            # Crash between the seal's meta write and its read-only flip
            # (crash consistency, issue 344 item 2): the segment carries a
            # seal sidecar but is still writable. Appending again would
            # grow a SEALED segment past its recorded receipt seal, so the
            # meta (signed or not) would silently lie about the segment's
            # contents. Fail closed by name; the sidecar of a seal that
            # never completed is operator-resolvable evidence, never
            # something this store rewrites or deletes on its own.
            raise ReceiptStoreSealRefused(
                f"refusing to resume segment {name}: a .meta seal sidecar "
                "exists but the segment is still writable (an earlier seal "
                "wrote its meta and crashed before the read-only flip); "
                "appending would grow a sealed segment past its recorded "
                "receipt seal - resolve the sidecar of the incomplete seal, "
                "then restart"
            )
        tail = ""
        tail_line_no = 0
        with open(path, encoding="utf-8") as fh:
            for line_no, line in enumerate(fh, start=1):
                line = line.strip()
                if line:
                    tail = line
                    tail_line_no = line_no
        if tail:
            try:
                json.loads(tail)
            except json.JSONDecodeError:
                raise ReceiptStoreSealRefused(
                    f"refusing to resume segment {name}: the tail (physical "
                    f"line {tail_line_no}) is not parseable JSON (torn or "
                    "corrupt record); appending would chain past it and the "
                    "segment stays as it is - resolve the line, then restart"
                ) from None
        self._active_file = open(path, "a", encoding="utf-8")  # noqa: SIM115
        self._active_name = name
        self._active_size = path.stat().st_size

    def _seal_active(self) -> str | None:
        """Close and seal the active segment with a sidecar meta file.

        Fails closed by name (:class:`ReceiptStoreSealRefused`) when the
        segment contains a non-blank unparsable line: the refusal leaves
        the active file open and writable and writes no meta, so the
        operator gets the refusal and decides. The meta is written only on
        a successful seal and records the seal's trust state honestly:
        ``key_id`` plus an Ed25519 ``signature`` over the canonical meta
        bytes with a configured seal signer, ``unsigned: true`` without.

        A store that never appended still seals its recorded writable tail
        segment by name (the zero-receipt seal), because the resume opens
        it first.

        The three stages of a seal (reopen, scan, write-and-seal-off) are
        the private helpers below, moved verbatim (S3776 decomposition).
        """
        if self._active_file is None and self._reopen_active_for_seal() is None:
            return None
        name = self._active_name
        assert name is not None
        receipt_count, last_hash = self._scan_seal_segment(name)
        meta = self._build_seal_meta(name, receipt_count, last_hash)
        self._write_seal_meta_and_seal_off(name, meta)
        return name

    def _reopen_active_for_seal(self) -> str | None:
        """Resume-then-seal: an operator sealing a restarted store gets
        the same named refusal a first append would get.

        Returns the reopened segment's name, or ``None`` when there is
        no recorded writable tail segment to reopen (the zero-seal no-op).
        """
        name = self._active_name
        if name is None:
            return None
        path = self._base / name
        if not (path.exists() and _is_writable(path)):
            return None
        self._open_existing_segment(name)
        assert self._active_file is not None
        return name

    def _scan_seal_segment(self, name: str) -> tuple[int, str]:
        """Count receipts and find the last hash for the seal metadata.

        A non-blank line that is not parseable JSON fails the seal by
        name; it never counts as a receipt and never seals silently.
        """
        receipt_count = 0
        last_hash = ""
        with open(self._base / name, encoding="utf-8") as fh:
            for line_no, line in enumerate(fh, start=1):
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError:
                    raise ReceiptStoreSealRefused(
                        f"refusing to seal segment {name}: physical line "
                        f"{line_no} is not parseable JSON (torn or corrupt "
                        "record); the segment stays open and writable - "
                        "resolve the line, then seal again"
                    ) from None
                receipt_count += 1
                if isinstance(rec, dict) and "receipt_hash" in rec:
                    last_hash = rec["receipt_hash"]
        return receipt_count, last_hash

    def _build_seal_meta(self, name: str, receipt_count: int, last_hash: str) -> dict[str, Any]:
        """The trust-honest seal meta: ``key_id`` + ``signature`` under a
        configured seal signer, ``unsigned: true`` without.

        A :class:`raucle.pq.HybridRecordSigner` seal identity writes the
        pq1 hybrid form: ``pq_key_id`` + ``pq_signature`` alongside the
        classical fields, BOTH signatures over the same canonical meta
        bytes. A segment's own file never changes shape.
        """
        import time as _time

        meta = {
            "segment": name,
            "receipt_count": receipt_count,
            "last_receipt_hash": last_hash,
            "sealed_at": _time.time(),
        }
        if self._seal_signer is not None:
            meta[_KEY_ID_KEY] = _seal_signer_key_id(self._seal_signer)
            try:
                from raucle.pq import HybridRecordSigner

                hybrid = isinstance(self._seal_signer, HybridRecordSigner)
            except ImportError:  # pragma: no cover - raucle.pq always imports
                hybrid = False
            if hybrid:
                # Both signatures over the SAME canonical meta bytes the
                # classical seal signs; the canonical form excludes the
                # signature fields themselves (see _seal_meta_canonical_bytes).
                sigs = self._seal_signer.sign_record(_seal_meta_canonical_bytes(meta))
                meta[_SIGNATURE_KEY] = sigs["signature"]
                meta[_PQ_KEY_ID_KEY] = sigs["pq_key_id"]
                meta[_PQ_SIGNATURE_KEY] = sigs["pq_signature"]
            else:
                meta[_SIGNATURE_KEY] = base64.b64encode(
                    self._seal_signer.sign(_seal_meta_canonical_bytes(meta))
                ).decode("ascii")
        else:
            meta[_UNSIGNED_KEY] = True
        return meta

    def _write_seal_meta_and_seal_off(self, name: str, meta: dict[str, Any]) -> None:
        """Write the seal meta sidecar, make the segment read-only, and
        open the next segment."""
        # Seal metadata lives in a SIDECAR (.meta), never inside the segment:
        # the segment must be a pure receipt chain so ProvenanceVerifier and
        # the audit pack consume it byte-for-byte with no special casing.
        meta_path = self._base / (name + ".meta")
        active = self._active_file
        assert active is not None  # a seal always runs with an open active file
        active.flush()
        os.fsync(active.fileno())
        active.close()
        meta_path.write_text(json.dumps(meta, ensure_ascii=False) + "\n", encoding="utf-8")
        # Crash-order hardening (issue 344 item 2): the seal meta is
        # durable BEFORE the segment flips read-only. A power cut between
        # the chmod and an unsynced meta would otherwise leave a read-only
        # segment whose seal sidecar never landed.
        with open(meta_path, "rb") as meta_fh:
            os.fsync(meta_fh.fileno())
        # read-only from here on
        path = self._base / name
        mode = path.stat().st_mode
        os.chmod(path, mode & ~stat.S_IWUSR & ~stat.S_IWGRP & ~stat.S_IWOTH)
        self._active_file = None
        self._active_name = None
        # open the next
        self._start_segment(len(self.segments()))

    def _count_lines(self, seg: Path) -> int:
        count = 0
        with open(seg, encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    count += 1
        return count

    def _iter_records_reverse(self, seg: Path) -> Iterator[dict[str, Any]]:
        """Yield parsed records from *seg* newest-first (bounded chunks)."""
        with open(seg, "rb") as fh:
            fh.seek(0, os.SEEK_END)
            pos = fh.tell()
            chunk_size = 64 * 1024
            rem = b""
            while pos > 0:
                read = min(chunk_size, pos)
                pos -= read
                fh.seek(pos)
                block = fh.read(read)
                lines = (rem + block).split(b"\n")
                rem = lines[0]
                for raw in reversed(lines[1:]):
                    rec = self._parse(raw)
                    if rec is not None:
                        yield rec
            rec = self._parse(rem)
            if rec is not None:
                yield rec

    @staticmethod
    def _parse(raw: bytes) -> dict[str, Any] | None:
        """Parse a receipt envelope; None for blanks and checkpoints.

        Checkpoint records are sealing metadata, not receipts: the query
        surface must never return them (only the seal writes and reads
        them, and chain verification consumes them separately).
        """
        line = raw.decode("utf-8", "replace").strip()
        if not line:
            return None
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            return None
        if not isinstance(rec, dict):
            return None
        if "receipt_hash" not in rec or "jws" not in rec:
            return None
        return rec


def _is_writable(path: Path) -> bool:
    import os as _os

    return bool(_os.access(path, _os.W_OK))


def _seal_meta_canonical_bytes(meta: dict[str, Any]) -> bytes:
    """Canonical bytes the seal signature covers: the meta WITHOUT the
    ``signature`` field itself (the key id IS covered; a pq1 hybrid seal's
    ``pq_key_id``/``pq_signature`` are excluded too, since the ML-DSA-65
    signature covers the same material), JSON with sorted keys and compact
    separators, UTF-8 encoded. Sign and verify feed the same helper, so
    the covered material is byte-identical by construction. Classical
    metas carry none of the excluded PQ fields, so this is unchanged for
    every pre-hybrid sidecar (backward compatibility).
    """
    core = {k: v for k, v in meta.items() if k not in _SIGNATURE_SELF_FIELDS}
    return json.dumps(core, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode(
        "utf-8"
    )


def _seal_signer_key_id(signer: Any) -> str:
    """The house key id for a seal signer.

    Uses the signer's own ``key_id`` when it exposes one as a property or
    method (both :class:`raucle.audit.Ed25519Signer` and the identity and
    KMS signers do), else falls back to the house derivation: sha256 over
    the public PEM, first 16 hex. No key-id scheme of its own.
    """
    key_id = getattr(signer, "key_id", None)
    if callable(key_id):
        return str(key_id())
    if key_id:
        return str(key_id)
    return hashlib.sha256(signer.public_key_pem()).hexdigest()[:16]


@dataclass(frozen=True)
class SealMetaVerdict:
    """The named outcome of :func:`verify_seal_meta`.

    ``verified`` is True only when the signature validates over the
    canonical meta bytes. ``unsigned`` is True when the meta records (or
    implies, as a pre-signature seal does) an unsigned seal. A refusal
    carries ``reason``; verification never raises for a tampered meta.
    """

    verified: bool
    unsigned: bool
    reason: str | None = None


def verify_seal_meta(
    meta: dict[str, Any],
    public_key: bytes | None = None,
    pq_public_keys: dict[str, Any] | None = None,
    require_pq: bool = False,
) -> SealMetaVerdict:
    """Verify a seal meta's signature over its canonical meta bytes.

    Reports the seal's state by name, never silently:

    * an ``unsigned: true`` meta (no seal identity at seal time) does not
      verify and reports ``unsigned``,
    * a meta with no signature fields at all (a seal written by an earlier
      store version, or an anonymous seal) reports ``unsigned`` the same
      way,
    * a signed meta needs the sealing signer's Ed25519 public key as PEM
      bytes; without the key the verdict is named, not silent,
    * a signature that does not verify (tampered counts, hash or key id,
      or a wrong key) fails with a named reason,
    * a **pq1 hybrid** seal (a meta carrying ``pq_key_id``) also needs its
      ML-DSA-65 component: ``pq_public_keys`` maps the declared id to an
      ML-DSA-65 public key (object, PEM bytes or PEM string) the meta is
      verified against, an unknown id, a missing ``pq_signature``, a
      signature of any length other than 3309 bytes, or a failed
      verification is a NAMED ``verified=False`` verdict (fail-closed),
    * ``require_pq=True`` (quantum-strict verifiers) refuses a classical
      seal meta: a meta with no ``pq_key_id`` reports ``verified=False``
      with a named reason, so a field-stripped hybrid seal cannot be
      presented as complete.

    Consumers must treat a ``verified`` False as untrusted seal metadata;
    nothing here upgrades evidence.
    """
    if meta.get(_UNSIGNED_KEY):
        return SealMetaVerdict(
            verified=False,
            unsigned=True,
            reason="seal meta is unsigned (no seal identity was configured at seal time)",
        )
    signature = meta.get(_SIGNATURE_KEY)
    if not signature or not meta.get(_KEY_ID_KEY):
        return SealMetaVerdict(
            verified=False,
            unsigned=True,
            reason="seal meta carries no seal signature fields (unsigned seal)",
        )
    if require_pq and not meta.get(_PQ_KEY_ID_KEY):
        return SealMetaVerdict(
            verified=False,
            unsigned=False,
            reason="require_pq: seal meta carries no ML-DSA-65 component "
            "(a field-stripped hybrid seal, or a classical seal presented "
            "to a quantum-strict verifier)",
        )
    if public_key is None:
        return SealMetaVerdict(
            verified=False,
            unsigned=False,
            reason="seal meta is signed but no public key was supplied to verify against",
        )
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    key = serialization.load_pem_public_key(public_key)
    if not isinstance(key, Ed25519PublicKey):
        return SealMetaVerdict(
            verified=False,
            unsigned=False,
            reason="verify_seal_meta expects an Ed25519 public key (PEM)",
        )
    try:
        key.verify(base64.b64decode(signature), _seal_meta_canonical_bytes(meta))
    except (InvalidSignature, ValueError):
        return SealMetaVerdict(
            verified=False,
            unsigned=False,
            reason="seal meta signature does not verify over the canonical meta "
            "bytes (tampered meta or wrong key)",
        )
    pq_reason = _seal_meta_pq_reason(meta, pq_public_keys)
    if pq_reason is not None:
        return SealMetaVerdict(verified=False, unsigned=False, reason=pq_reason)
    return SealMetaVerdict(verified=True, unsigned=False, reason=None)


def _seal_meta_pq_reason(meta: dict[str, Any], pq_public_keys: dict[str, Any] | None) -> str | None:
    """The ML-DSA-65 component gate of :func:`verify_seal_meta`.

    Returns the named failure reason, or ``None`` when the meta carries no
    PQ component (a classical seal: classical verdict alone) or its
    ML-DSA-65 signature verifies over the same canonical meta bytes.
    """
    pq_key_id = meta.get(_PQ_KEY_ID_KEY)
    if not pq_key_id:
        return None
    if not isinstance(pq_key_id, str):
        return f"seal meta field '{_PQ_KEY_ID_KEY}' is malformed (must be a string)"
    pq_pem = (pq_public_keys or {}).get(pq_key_id)
    if pq_pem is None:
        return (
            f"seal meta declares pq_key_id {pq_key_id!r} but no ML-DSA-65 public keys "
            "were supplied (pq_public_keys); the hybrid seal cannot be verified "
            "(fail-closed)"
        )
    from raucle.pq import ML_DSA_65_SIG_LEN

    pq_sig_b64 = meta.get(_PQ_SIGNATURE_KEY)
    if not isinstance(pq_sig_b64, str) or not pq_sig_b64:
        return (
            f"seal meta declares pq_key_id {pq_key_id!r} but carries no "
            f"'{_PQ_SIGNATURE_KEY}' field (fail-closed)"
        )
    try:
        pq_sig = base64.b64decode(pq_sig_b64, validate=True)
    except ValueError:
        # binascii.Error subclasses ValueError: one catch covers both
        return f"seal meta field '{_PQ_SIGNATURE_KEY}' is not valid base64"
    if len(pq_sig) != ML_DSA_65_SIG_LEN:
        return (
            f"ML-DSA-65 seal signature must be {ML_DSA_65_SIG_LEN} bytes, got "
            f"{len(pq_sig)} (oversized or truncated hybrid seal)"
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
    except Exception as exc:
        from raucle.pq import PQUnavailable

        if isinstance(exc, PQUnavailable):
            return (
                "seal meta PQ verification unavailable: ML-DSA is not available "
                f"in this runtime (PQUnavailable: {exc})"
            )
        return (
            f"the configured ML-DSA-65 seal verification key for pq_key_id "
            f"{pq_key_id!r} could not be loaded: {type(exc).__name__}"
        )
    from cryptography.exceptions import InvalidSignature

    try:
        pq_key.verify(pq_sig, _seal_meta_canonical_bytes(meta))
    except (InvalidSignature, ValueError):
        return (
            "seal meta's ML-DSA-65 signature does not verify over the canonical "
            "meta bytes (tampered meta or wrong PQ key)"
        )
    except Exception as exc:
        return f"seal meta's ML-DSA-65 verification failed: {type(exc).__name__}"
    return None
