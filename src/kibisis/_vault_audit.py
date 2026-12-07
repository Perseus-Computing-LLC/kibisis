"""Audit journal of :class:`kibisis.vault.SQLiteMemoryVault`: the hash-chained event rows, the signed chain head,
their verification, and the mirror of state transitions to the Argus ledger.

The methods are mixed into ``SQLiteMemoryVault``; they run on its connection and keys. Every name here is
also importable from ``kibisis.vault``.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import sqlite3
import time
from typing import Any, Dict, List, Optional, Tuple

from . import fips as _fips
from .models import AuditEvent

# The vault's logger: records keep the name callers filter on.
import kibisis_native as _native

logger = logging.getLogger("kibisis.vault")


#: Journal hash layout this version writes (``audit_journal.format``). Formats 1 and 2 hashed a
#: ``':'``-joined string of eight fields and left ``metadata_json`` out. Format 3 hashed a canonical
#: JSON array of clear-text fields + metadata digest with a signed chain head. Format 4 replaces
#: sensitive fields with per-row salted SHA-256 commitments so principal ``spill_purge`` can wipe
#: clear-text names, value digests, metadata, and salt while preserving full chain verification.
#: Rows written under older formats keep verifying under their own layout (or signed redaction
#: records in ``audit_redactions`` when redacted).
JOURNAL_FORMAT = 4
_LOCATOR_COMMIT_DOMAIN = b"kibisis journal locator v4:"
_VALUE_COMMIT_DOMAIN = b"kibisis journal value v4:"
_META_COMMIT_DOMAIN = b"kibisis journal meta v4:"
_REDACTION_MAC_DOMAIN = b"kibisis journal redaction v1:"


DEFAULT_ARGUS_LEDGER_PATH: Optional[str] = None


def _argus_ledger_path() -> Optional[str]:
    """Argus ledger that state transitions are mirrored to; disabled unless ARGUS_LEDGER_PATH is set."""
    if "ARGUS_LEDGER_PATH" in os.environ:
        return os.environ["ARGUS_LEDGER_PATH"] or None
    return DEFAULT_ARGUS_LEDGER_PATH if (DEFAULT_ARGUS_LEDGER_PATH and os.path.exists(DEFAULT_ARGUS_LEDGER_PATH)) else None


def _argus_append(event_type: str, actor: str, payload: Dict[str, Any], *, vault: Any = None) -> None:
    """Mirror an event to the Argus ledger. Never raises.

    With ``vault`` given and a transaction open on its connection, nothing is written yet: the record
    is queued on the vault and appended only after that transaction commits, and dropped when it
    rolls back (a refused write, or a nested write undone to its savepoint). The ledger therefore
    never attests a change the vault did not make; a process killed between the commit and the
    append leaves the change in the vault's own journal without its mirror (the journal is the
    record of truth). Without a transaction the record is appended at once.
    """
    if vault is not None and vault._defer_argus(event_type, actor, payload):
        return
    _argus_write(event_type, actor, payload)


def _argus_write(event_type: str, actor: str, payload: Dict[str, Any]) -> None:
    """Append through the argus_ledger library only, so the hash chain stays valid. Never raises."""
    path = _argus_ledger_path()
    if not path:
        return
    try:
        from argus_ledger import AppendOnlyLedger  # optional dependency
        AppendOnlyLedger(path).append(event_type=event_type, actor=actor, payload=payload)
    except Exception as exc:  # pragma: no cover - best effort mirror
        logger.warning("argus mirror failed (%s) for %s: %s", event_type, path, exc)


def _event_hash(
    sequence: int,
    timestamp: float,
    action: str,
    category: str,
    key: str,
    scope: str,
    value_sha256: str,
    prev_hash: str,
    author_id: Optional[str],
    metadata: Optional[Dict[str, Any]] = None,
    fmt: int = JOURNAL_FORMAT,
) -> str:
    """SHA-256 of one journal event, which links to the one before it through ``prev_hash``.

    ``fmt`` selects the layout the row was written under (see :data:`JOURNAL_FORMAT`). Formats below 3
    reproduce the legacy ``':'``-joined payload, metadata excluded, so older journals still verify.
    """
    if fmt < 3:
        payload = f"{sequence}:{timestamp:.6f}:{action}:{category}:{key}:{scope}:{value_sha256}:{prev_hash}:{author_id or ''}"
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()
    # Format 3 is hashed by the crate (one implementation for the Python vault and the Rust verifier).
    # The metadata goes in canonical form; the crate digests it so the payload stays bounded and
    # independent of how the stored JSON happens to be spaced.
    canonical = json.dumps(metadata or {}, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return _native.event_hash_v3(int(sequence), float(timestamp), action, category, key, scope, value_sha256,
                                 prev_hash, author_id or None, canonical)


def _canonical_metadata_json(metadata: Optional[Dict[str, Any]]) -> str:
    """Canonical compact sorted-key JSON string for event metadata (`"{}"` when empty)."""
    if not metadata:
        return "{}"
    return json.dumps(metadata, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _salted_commitment_py(domain: bytes, salt_hex: str, payload: bytes) -> str:
    salt = bytes.fromhex(salt_hex)
    if len(salt) != 32:
        raise ValueError("commitment_salt must be 32 bytes (64 hex characters)")
    return hashlib.sha256(domain + salt + b"\x00" + payload).hexdigest()


def _locator_commitment_v4(salt_hex: str, scope: str, category: str, key: str) -> str:
    if hasattr(_native, "locator_commitment_v4"):
        return _native.locator_commitment_v4(salt_hex, scope, category, key)
    loc = json.dumps([scope, category, key], separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return _salted_commitment_py(_LOCATOR_COMMIT_DOMAIN, salt_hex, loc)


def _value_commitment_v4(salt_hex: str, value_sha256: str) -> str:
    if hasattr(_native, "value_commitment_v4"):
        return _native.value_commitment_v4(salt_hex, value_sha256)
    return _salted_commitment_py(_VALUE_COMMIT_DOMAIN, salt_hex, value_sha256.encode("utf-8"))


def _meta_commitment_v4(salt_hex: str, metadata_json: Optional[str]) -> str:
    mj = metadata_json if metadata_json is not None else "{}"
    if hasattr(_native, "meta_commitment_v4"):
        return _native.meta_commitment_v4(salt_hex, mj)
    return _salted_commitment_py(_META_COMMIT_DOMAIN, salt_hex, mj.encode("utf-8"))


def _event_hash_v4(
    sequence: int,
    timestamp: float,
    action: str,
    scope: str,
    locator_commitment: str,
    value_commitment: str,
    prev_hash: str,
    author_id: Optional[str],
    meta_commitment: str,
) -> str:
    if hasattr(_native, "event_hash_v4"):
        return _native.event_hash_v4(
            sequence,
            float(timestamp),
            action,
            scope,
            locator_commitment,
            value_commitment,
            prev_hash,
            author_id,
            meta_commitment,
        )
    payload = json.dumps(
        [
            4,
            sequence,
            f"{timestamp:.6f}",
            action,
            scope,
            locator_commitment,
            value_commitment,
            prev_hash,
            author_id or "",
            meta_commitment,
        ],
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _redaction_payload_v1(
    sequence: int,
    original_format: int,
    original_event_hash: str,
    incident_id: str,
    author_id: Optional[str],
) -> bytes:
    if hasattr(_native, "redaction_payload_v1"):
        return bytes(
            _native.redaction_payload_v1(
                sequence,
                original_format,
                original_event_hash,
                incident_id,
                author_id,
            )
        )
    body = json.dumps(
        [sequence, original_format, original_event_hash, incident_id, author_id or ""],
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return _REDACTION_MAC_DOMAIN + body


def _redaction_mac_v1(
    signing_key: bytes,
    sequence: int,
    original_format: int,
    original_event_hash: str,
    incident_id: str,
    author_id: Optional[str],
) -> str:
    if hasattr(_native, "redaction_mac_v1"):
        return _native.redaction_mac_v1(
            signing_key,
            sequence,
            original_format,
            original_event_hash,
            incident_id,
            author_id,
        )
    msg = _redaction_payload_v1(
        sequence, original_format, original_event_hash, incident_id, author_id
    )
    return hmac.new(signing_key, msg, hashlib.sha256).hexdigest()


def _sign_redaction_asymmetric(private_pem: bytes, payload: bytes) -> tuple[str, bytes]:
    """Sign a legacy-row redaction payload with ECDSA P-384 / SHA-384 or Ed25519."""
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519

    key = serialization.load_pem_private_key(private_pem, password=None)
    if isinstance(key, ec.EllipticCurvePrivateKey):
        if not isinstance(key.curve, ec.SECP384R1):
            raise ValueError("redaction ECDSA signing key must use curve P-384 (SECP384R1)")
        return "ecdsa-p384-sha384", key.sign(payload, ec.ECDSA(hashes.SHA384()))
    if isinstance(key, ed25519.Ed25519PrivateKey):
        return "ed25519", key.sign(payload)
    raise ValueError(f"unsupported redaction signing key type: {type(key).__name__}")


def _verify_redaction_asymmetric(
    public_pem: bytes, scheme: str, signature: bytes, payload: bytes
) -> bool:
    """Verify an asymmetric signature over a legacy-row redaction payload."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519

    try:
        pub = serialization.load_pem_public_key(public_pem)
    except Exception:
        return False
    try:
        if scheme == "ecdsa-p384-sha384" and isinstance(pub, ec.EllipticCurvePublicKey):
            if not isinstance(pub.curve, ec.SECP384R1):
                return False
            pub.verify(signature, payload, ec.ECDSA(hashes.SHA384()))
            return True
        if scheme == "ed25519" and isinstance(pub, ed25519.Ed25519PublicKey):
            pub.verify(signature, payload)
            return True
    except InvalidSignature:
        return False
    return False


def _head_mac(signing_key: bytes, sequence: int, event_hash: str) -> str:
    """HMAC over the chain head, so the last row cannot be removed or replaced without the signing key.

    Without a passphrase the signing key is not secret (it is derived from the path), so the head
    then catches accidental truncation only; with a passphrase it is derived from the passphrase.
    """
    return _native.head_mac_v1(bytes(signing_key), int(sequence), event_hash)


class ChainVerifier:
    """Streaming verifier of a journal: feed the rows in order, then :meth:`finish` with the head.

    Mirrors ``kibisis::journal::verify_chain`` in the crate. Rows must be numbered ``1..=n``, each must
    link to the hash before it and hash to its own ``event_hash`` under the layout its ``format`` names.
    A row whose format is below ``format_floor`` is refused: once a vault is keyed its floor is pinned
    in ``vault_meta`` (under the meta MAC), so a row cannot be rewritten under the keyless legacy
    layout. With ``head_required`` (every keyed vault whose journal has ever held a row) a signed head
    is needed even when no rows are left, so removing the whole journal is detected; otherwise a head
    is needed once any format 3 row exists, as before the floor was recorded. The head's MAC must verify
    under ``signing_key`` and it must name the last row. ``error`` says what failed.
    """

    def __init__(
        self,
        signing_key: bytes,
        *,
        format_floor: int = 1,
        head_required: bool = False,
        redactions: Optional[Dict[int, Dict[str, Any]]] = None,
        redaction_pubkey: Optional[bytes] = None,
    ) -> None:
        self._signing_key = bytes(signing_key)
        self.format_floor = int(format_floor)
        self.head_required = bool(head_required)
        self._redactions = dict(redactions or {})
        self._redaction_pubkey = redaction_pubkey
        self.expected_prev = "0" * 64
        self.count = 0
        self.last_sequence: Optional[int] = None
        self.anchored = False
        self._redacted_v4_pending: set[int] = set()
        self.error: Optional[str] = None

    def feed(self, ev: AuditEvent) -> bool:
        """Check one row; False (with :attr:`error` set) at the first failure."""
        if self.error is not None:
            return False
        if ev.sequence != self.count + 1:
            self.error = f"row {self.count} has sequence {ev.sequence}, expected {self.count + 1}"
            return False
        if ev.format < self.format_floor:
            self.error = f"row {ev.sequence} is in journal format {ev.format}, below this vault's floor {self.format_floor}"
            return False
        if ev.format > JOURNAL_FORMAT:
            self.error = f"row {ev.sequence} claims journal format {ev.format}, which this version does not know"
            return False
        if ev.prev_hash != self.expected_prev:
            self.error = f"row {ev.sequence} does not link to the row before it"
            return False
        if ev.format == 4:
            if not (ev.locator_commitment and ev.value_commitment and ev.meta_commitment):
                self.error = f"row {ev.sequence} is missing required format 4 commitments"
                return False
            if ev.redacted:
                if (
                    ev.category != ""
                    or ev.key != ""
                    or ev.value_sha256 != ""
                    or bool(ev.metadata)
                    or ev.commitment_salt is not None
                ):
                    self.error = f"redacted row {ev.sequence} still contains clear-text fields or commitment_salt"
                    return False
                self._redacted_v4_pending.add(ev.sequence)
            else:
                if not ev.commitment_salt:
                    self.error = f"unredacted format 4 row {ev.sequence} is missing commitment_salt"
                    return False
                try:
                    exp_loc = _locator_commitment_v4(ev.commitment_salt, ev.scope, ev.category, ev.key)
                    exp_val = _value_commitment_v4(ev.commitment_salt, ev.value_sha256)
                    exp_meta = _meta_commitment_v4(ev.commitment_salt, _canonical_metadata_json(ev.metadata))
                except ValueError as exc:
                    self.error = f"row {ev.sequence} has invalid commitment_salt ({exc})"
                    return False
                if not (
                    hmac.compare_digest(exp_loc, ev.locator_commitment)
                    and hmac.compare_digest(exp_val, ev.value_commitment)
                    and hmac.compare_digest(exp_meta, ev.meta_commitment)
                ):
                    self.error = f"row {ev.sequence} clear-text fields do not match its format 4 commitments"
                    return False
            recomputed = _event_hash_v4(
                ev.sequence,
                ev.timestamp,
                ev.action,
                ev.scope,
                ev.locator_commitment,
                ev.value_commitment,
                ev.prev_hash,
                ev.author_id,
                ev.meta_commitment,
            )
            if not hmac.compare_digest(recomputed, ev.event_hash):
                self.error = f"row {ev.sequence} does not hash to its event_hash"
                return False
            if ev.action == "journal_redaction":
                for seq in ev.metadata.get("redacted_sequences", ()):
                    if isinstance(seq, int) and seq < ev.sequence:
                        self._redacted_v4_pending.discard(seq)
        elif ev.redacted:
            # Legacy (format 1-3) redacted row: must be backed by a verified audit_redactions record.
            if ev.category != "" or ev.key != "" or ev.value_sha256 != "" or bool(ev.metadata):
                self.error = f"redacted legacy row {ev.sequence} still contains clear-text fields"
                return False
            rec = self._redactions.get(ev.sequence)
            if rec is None:
                self.error = f"redacted legacy row {ev.sequence} has no audit_redactions record"
                return False
            if int(rec["original_format"]) != ev.format:
                self.error = f"audit_redactions record for row {ev.sequence} format mismatch"
                return False
            if not hmac.compare_digest(str(rec["original_event_hash"]), ev.event_hash):
                self.error = f"audit_redactions record for row {ev.sequence} does not match event_hash"
                return False
            expected_mac = _redaction_mac_v1(
                self._signing_key,
                ev.sequence,
                int(rec["original_format"]),
                str(rec["original_event_hash"]),
                str(rec["incident_id"]),
                rec.get("author_id"),
            )
            if not hmac.compare_digest(expected_mac, str(rec["hmac_mac"])):
                self.error = f"audit_redactions HMAC for row {ev.sequence} does not verify"
                return False
            if self._redaction_pubkey is not None:
                sig_scheme = rec.get("sig_scheme")
                signature = rec.get("signature")
                if not sig_scheme or not signature:
                    self.error = f"audit_redactions record for row {ev.sequence} is missing required asymmetric signature"
                    return False
                payload = _redaction_payload_v1(
                    ev.sequence,
                    int(rec["original_format"]),
                    str(rec["original_event_hash"]),
                    str(rec["incident_id"]),
                    rec.get("author_id"),
                )
                if not _verify_redaction_asymmetric(
                    self._redaction_pubkey, str(sig_scheme), bytes(signature), payload
                ):
                    self.error = f"audit_redactions asymmetric signature for row {ev.sequence} does not verify"
                    return False
        else:
            recomputed = _event_hash(
                ev.sequence, ev.timestamp, ev.action, ev.category, ev.key, ev.scope, ev.value_sha256, ev.prev_hash,
                ev.author_id, ev.metadata, fmt=ev.format,
            )
            if not hmac.compare_digest(recomputed, ev.event_hash):
                self.error = f"row {ev.sequence} does not hash to its event_hash"
                return False
        self.expected_prev = ev.event_hash
        self.count += 1
        self.last_sequence = ev.sequence
        self.anchored = self.anchored or ev.format >= 3
        return True

    def finish(self, head: Optional[Dict[str, Any]]) -> bool:
        """Check the signed head (``{"sequence", "event_hash", "mac"}`` or None) against the rows fed."""
        if self.error is not None:
            return False
        if self._redacted_v4_pending:
            missing = min(self._redacted_v4_pending)
            self.error = f"redacted row {missing} is not covered by a later journal_redaction event"
            return False
        if head is None:
            if self.head_required or self.anchored:
                self.error = "the journal has no signed head"
                return False
            return True
        if not hmac.compare_digest(_head_mac(self._signing_key, int(head["sequence"]), str(head["event_hash"])),
                                   str(head["mac"])):
            self.error = "the signed head does not verify under this vault's key"
            return False
        if self.last_sequence is None:
            self.error = "a signed head with no rows: the whole journal was removed"
            return False
        if int(head["sequence"]) != self.last_sequence or head["event_hash"] != self.expected_prev:
            self.error = f"the head is signed at sequence {head['sequence']} but the last row is {self.last_sequence}"
            return False
        return True


def verify_journal_rows(
    events: List[AuditEvent],
    head: Optional[Dict[str, Any]],
    signing_key: bytes,
    *,
    format_floor: int = JOURNAL_FORMAT,
    head_required: bool = False,
) -> Optional[str]:
    """Verify plain rows and a head as :meth:`SQLiteMemoryVault.verify_audit_chain` would; None when sound,
    else what failed. The same rows and head give the same verdict as ``kibisis_native.verify_chain``."""
    verifier = ChainVerifier(signing_key, format_floor=format_floor, head_required=head_required)
    for ev in events:
        if not verifier.feed(ev):
            break
    verifier.finish(head)
    return verifier.error


class AuditJournalMixin:
    """Appends, lists and verifies the vault's audit journal."""

    # --- Argus mirror, after commit only ---------------------------------------------------------

    def _argus_queue(self) -> List[Tuple[str, str, Dict[str, Any]]]:
        """Argus records queued by the open write transaction (see :func:`_argus_append`)."""
        return self.__dict__.setdefault("_argus_pending", [])

    def _defer_argus(self, event_type: str, actor: str, payload: Dict[str, Any]) -> bool:
        """Queue an Argus record while a transaction is open on this vault's connection; False when
        none is open (the caller appends at once)."""
        lock = getattr(self, "_op_lock", None)
        if lock is not None:
            with lock:
                conn = getattr(self, "_conn", None)
                try:
                    in_tx = bool(conn is not None and conn.in_transaction)
                except Exception:  # a closed connection
                    in_tx = False
                if not in_tx:
                    return False
                self._argus_queue().append((event_type, actor, dict(payload)))
                return True
        conn = getattr(self, "_conn", None)
        try:
            in_tx = bool(conn is not None and conn.in_transaction)
        except Exception:  # a closed connection
            in_tx = False
        if not in_tx:
            return False
        self._argus_queue().append((event_type, actor, dict(payload)))
        return True

    def _drop_argus(self, mark: int = 0) -> None:
        """Forget the Argus records queued since ``mark``: their transaction (or savepoint) rolled back."""
        lock = getattr(self, "_op_lock", None)
        if lock is not None:
            with lock:
                del self._argus_queue()[mark:]
            return
        del self._argus_queue()[mark:]

    def _flush_argus(self) -> None:
        """Append the queued Argus records; runs once the transaction that queued them has committed."""
        lock = getattr(self, "_op_lock", None)
        if lock is not None:
            with lock:
                queue = self._argus_queue()
                pending = list(queue)
                queue.clear()
        else:
            queue = self._argus_queue()
            pending = list(queue)
            queue.clear()
        for event_type, actor, payload in pending:
            _argus_write(event_type, actor, payload)

    def _record_audit_event(
        self,
        cursor: sqlite3.Cursor,
        action: str,
        category: str,
        key: str,
        scope: str,
        value_sha256: str,
        author_id: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> AuditEvent:
        """Append a tamper-evident audit record chaining from the previous event's hash."""
        now = time.time()
        meta_dict = metadata or {}

        # Read the head inside the caller's write transaction, never from a per-instance cache: other
        # processes append to the same journal, so a cached head goes stale and every later insert
        # reuses an existing sequence. BEGIN IMMEDIATE covers a caller that has not written yet.
        if not self._conn.in_transaction:
            cursor.execute("BEGIN IMMEDIATE")
        cursor.execute("SELECT sequence, event_hash, format FROM audit_journal ORDER BY sequence DESC LIMIT 1")
        last_row = cursor.fetchone()
        # R7-4: continue only from a journal the signed head and the high-water mark vouch for. An
        # append that started over from an emptied table (sequence 1, prev 0*64) would re-sign the head
        # over the new one-row chain and launder the removal; refuse before anything is written.
        self._refuse_discontinued_journal(cursor, last_row)
        seq, prev_hash = (last_row["sequence"] + 1, last_row["event_hash"]) if last_row else (1, "0" * 64)

        meta_json = _canonical_metadata_json(meta_dict)
        salt_bytes = _fips.random_bytes(32) if getattr(self, "_require_fips", False) else os.urandom(32)
        salt_hex = salt_bytes.hex()
        loc_commit = _locator_commitment_v4(salt_hex, scope, category, key)
        val_commit = _value_commitment_v4(salt_hex, value_sha256)
        meta_commit = _meta_commitment_v4(salt_hex, meta_json)
        event_hash = _event_hash_v4(
            seq, now, action, scope, loc_commit, val_commit, prev_hash, author_id, meta_commit
        )

        cursor.execute(
            """
            INSERT INTO audit_journal (
                sequence, timestamp, action, category, key, scope, value_sha256,
                prev_hash, event_hash, author_id, metadata_json, format,
                commitment_salt, locator_commitment, value_commitment, meta_commitment, redacted
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
            """,
            (
                seq, now, action, category, key, scope, value_sha256, prev_hash, event_hash,
                author_id, meta_json, JOURNAL_FORMAT, salt_hex, loc_commit, val_commit, meta_commit,
            ),
        )
        self._write_audit_head(cursor, seq, event_hash)
        self._anchor_journal(cursor)
        return AuditEvent(
            sequence=seq,
            timestamp=now,
            action=action,
            category=category,
            key=key,
            scope=scope,
            value_sha256=value_sha256,
            prev_hash=prev_hash,
            event_hash=event_hash,
            author_id=author_id,
            metadata=meta_dict,
            format=JOURNAL_FORMAT,
            commitment_salt=salt_hex,
            locator_commitment=loc_commit,
            value_commitment=val_commit,
            meta_commitment=meta_commit,
            redacted=False,
        )

    def _write_audit_head(self, cursor: Any, sequence: int, event_hash: str) -> None:
        """Sign the chain head, in the same transaction as the append it describes, and raise the
        vault's journal high-water mark to it (``vault_meta.journal_high_water``, under the meta MAC)
        so the journal can never again be continued from below this sequence (R7-4)."""
        cursor.execute(
            "INSERT OR REPLACE INTO audit_head (id, sequence, event_hash, mac) VALUES (1, ?, ?, ?)",
            (sequence, event_hash, _head_mac(self._signing_key, sequence, event_hash)),
        )
        self._raise_journal_high_water(cursor, sequence)

    def _raise_journal_high_water(self, cursor: Any, sequence: int) -> None:
        """Record ``sequence`` as the journal high-water mark when it is above the stored one, and
        re-sign the meta MAC over it. Only a keyed vault at integrity format 3 keeps the mark (a vault
        without a passphrase has no secret to sign it with; a vault still being upgraded gets it with
        the MAC the upgrade writes)."""
        if not self._keyed or self._integrity_format < 3:
            return
        stored = self._journal_high_water(trusted_only=False)
        if stored is not None and stored >= int(sequence):
            return
        self._set_meta(cursor, "journal_high_water", int(sequence))
        self._write_meta_mac(cursor)

    def _journal_high_water(self, *, trusted_only: bool = True) -> Optional[int]:
        """``vault_meta.journal_high_water`` of a keyed vault as an integer, or None when the vault is
        not keyed, holds no mark, or (with ``trusted_only``) the mark is not covered by the meta MAC
        (a legacy MAC never bound it, so it is unknown until the re-sign at the next writable open)."""
        if not self._keyed:
            return None
        if trusted_only and getattr(self, "_meta_mac_legacy", False):
            return None
        raw = self._meta("journal_high_water")
        if raw is None:
            return None
        try:
            value = int(bytes(raw).decode("ascii") if isinstance(raw, (bytes, bytearray, memoryview)) else raw)
        except (TypeError, ValueError):
            return None
        return value if value >= 0 else None

    def _refuse_discontinued_journal(self, cursor: Any, last_row: Any) -> None:
        """Raise :class:`~kibisis.vault.VaultIntegrityError` unless the journal's last row is the one the
        signed head names and no row below the high-water mark is missing; nothing is written.

        The same rules :class:`ChainVerifier` applies to the head, checked on the write path before
        an append (R7-4): a signed head with no rows, a head that names another row than the last
        one, a head that does not verify, or no head where one is required (a keyed vault whose
        journal has held a row, or a format 3 last row) means rows were removed or replaced under
        it, and an append would start a fresh chain over the hole and re-sign the head above it.
        The high-water mark (``vault_meta.journal_high_water``, under the meta MAC) catches the case
        where the head went with the rows, or an older head and journal were put back: the journal
        must reach at least that sequence.
        """
        from ._vault_crypto import VaultIntegrityError  # circular at import time

        head = cursor.execute("SELECT sequence, event_hash, mac FROM audit_head WHERE id = 1").fetchone()
        # The file's own record, read inside this transaction (not the in-process flag: a rolled-back
        # batch leaves that set while the file's journal is empty and unanchored, legitimately).
        anchored = bool(self._keyed and int(self._meta("journal_anchored") or 0))
        last_sequence = None if last_row is None else int(last_row["sequence"])
        if head is None:
            if last_row is None and anchored:
                raise VaultIntegrityError(
                    f"{self.db_path}: the audit journal has held rows but holds none and has no signed head: the "
                    "whole journal was removed; refusing to start a new chain over it"
                )
            if last_row is not None and (anchored or int(last_row["format"] or 1) >= 3):
                raise VaultIntegrityError(
                    f"{self.db_path}: the audit journal ends at sequence {last_sequence} but has no signed head; "
                    "refusing to append to a journal whose head was removed"
                )
        else:
            if not hmac.compare_digest(_head_mac(self._signing_key, int(head["sequence"]), str(head["event_hash"])),
                                       str(head["mac"])):
                raise VaultIntegrityError(
                    f"{self.db_path}: the audit journal's signed head does not verify under this vault's key; "
                    "refusing to append"
                )
            if last_row is None:
                raise VaultIntegrityError(
                    f"{self.db_path}: the audit journal's head is signed at sequence {head['sequence']} but the "
                    "journal holds no rows: the whole journal was removed; refusing to start a new chain over it"
                )
            if int(head["sequence"]) != last_sequence or str(head["event_hash"]) != str(last_row["event_hash"]):
                raise VaultIntegrityError(
                    f"{self.db_path}: the audit journal's head is signed at sequence {head['sequence']} but the last "
                    f"row is {last_sequence}: rows were removed or replaced under the head; refusing to append"
                )
        high_water = self._journal_high_water()
        if high_water is not None and (last_sequence is None or last_sequence < high_water):
            raise VaultIntegrityError(
                f"{self.db_path}: the audit journal ends at sequence {last_sequence or 0}, below the signed high-water "
                f"mark {high_water}: rows were removed; refusing to append"
            )

    def list_audit_events(
        self,
        scope: Optional[str] = None,
        category: Optional[str] = None,
        limit: int = 100,
        key: Optional[str] = None,
    ) -> List[AuditEvent]:
        """Fetch chronological audit records from the tamper-evident hash chain."""
        cursor = self._conn.cursor()
        query_sql = (
            "SELECT sequence, timestamp, action, category, key, scope, value_sha256, "
            "prev_hash, event_hash, author_id, metadata_json, format, "
            "commitment_salt, locator_commitment, value_commitment, meta_commitment, redacted "
            "FROM audit_journal WHERE 1=1"
        )
        params: List[Any] = []
        if scope:
            query_sql += " AND scope = ?"
            params.append(scope)
        if category:
            query_sql += " AND category = ?"
            params.append(category)
        if key:
            query_sql += " AND key = ?"
            params.append(key)
        query_sql += " ORDER BY sequence ASC LIMIT ?"
        params.append(limit)
        cursor.execute(query_sql, params)

        events: List[AuditEvent] = []
        for r in cursor.fetchall():
            events.append(
                AuditEvent(
                    sequence=r["sequence"],
                    timestamp=r["timestamp"],
                    action=r["action"],
                    category=r["category"],
                    key=r["key"],
                    scope=r["scope"],
                    value_sha256=r["value_sha256"],
                    prev_hash=r["prev_hash"],
                    event_hash=r["event_hash"],
                    author_id=r["author_id"],
                    metadata=json.loads(r["metadata_json"]),
                    format=r["format"],
                    commitment_salt=r["commitment_salt"],
                    locator_commitment=r["locator_commitment"],
                    value_commitment=r["value_commitment"],
                    meta_commitment=r["meta_commitment"],
                    redacted=bool(r["redacted"]),
                )
            )
        return events

    def _redact_journal_rows_in_tx(
        self,
        cursor: Any,
        *,
        incident_id: str,
        author_id: Optional[str],
        sequences: List[int],
        cause: str = "spill_purge",
        redaction_signing_key: Optional[bytes] = None,
    ) -> Dict[str, Any]:
        """Redact specific journal rows inside an open write transaction and append one
        ``journal_redaction`` event. Caller must have already enforced principal authority."""
        unique_seqs = sorted({int(s) for s in sequences})
        if not unique_seqs:
            return {"redacted_sequences": [], "legacy_sequences": [], "event_sequence": None}

        placeholders = ",".join("?" for _ in unique_seqs)
        rows = cursor.execute(
            f"SELECT sequence, format, event_hash, redacted FROM audit_journal "
            f"WHERE sequence IN ({placeholders}) ORDER BY sequence ASC",
            unique_seqs,
        ).fetchall()

        now = time.time()
        redacted_v4: List[int] = []
        redacted_legacy: List[int] = []
        for r in rows:
            seq = int(r["sequence"])
            fmt = int(r["format"] or 1)
            if int(r["redacted"] or 0):
                continue
            if fmt >= 4:
                cursor.execute(
                    "UPDATE audit_journal "
                    "SET category = '', key = '', value_sha256 = '', metadata_json = '{}', "
                    "commitment_salt = NULL, redacted = 1 "
                    "WHERE sequence = ?",
                    (seq,),
                )
                redacted_v4.append(seq)
            else:
                orig_hash = str(r["event_hash"])
                mac = _redaction_mac_v1(
                    self._signing_key, seq, fmt, orig_hash, incident_id, author_id
                )
                sig_scheme: Optional[str] = None
                sig_bytes: Optional[bytes] = None
                if redaction_signing_key is not None:
                    payload = _redaction_payload_v1(seq, fmt, orig_hash, incident_id, author_id)
                    sig_scheme, sig_bytes = _sign_redaction_asymmetric(redaction_signing_key, payload)
                cursor.execute(
                    "INSERT OR REPLACE INTO audit_redactions "
                    "(sequence, original_format, original_event_hash, incident_id, author_id, "
                    "redacted_at, hmac_mac, sig_scheme, signature) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (seq, fmt, orig_hash, incident_id, author_id, now, mac, sig_scheme, sig_bytes),
                )
                cursor.execute(
                    "UPDATE audit_journal "
                    "SET category = '', key = '', value_sha256 = '', metadata_json = '{}', "
                    "commitment_salt = NULL, redacted = 1 "
                    "WHERE sequence = ?",
                    (seq,),
                )
                redacted_legacy.append(seq)

        all_redacted = sorted(redacted_v4 + redacted_legacy)
        if not all_redacted:
            return {"redacted_sequences": [], "legacy_sequences": [], "event_sequence": None}

        ev = self._record_audit_event(
            cursor,
            action="journal_redaction",
            category="_redaction",
            key=incident_id,
            scope="_audit",
            value_sha256="",
            author_id=author_id,
            metadata={
                "incident_id": incident_id,
                "cause": cause,
                "redacted_sequences": all_redacted,
                "legacy_sequences": redacted_legacy,
            },
        )
        return {
            "redacted_sequences": all_redacted,
            "legacy_sequences": redacted_legacy,
            "event_sequence": ev.sequence,
        }

    def redact_journal_rows(
        self,
        *,
        incident_id: str,
        author_id: str,
        sequences: List[int],
        origin: str = "user",
        cause: str = "manual_redaction",
        redaction_signing_key: Optional[bytes] = None,
    ) -> Dict[str, Any]:
        """Principal-only redaction of sensitive audit_journal rows without breaking the hash chain."""
        requester = self._requester_class(origin)
        if requester != "principal":
            raise PermissionError(f"a {origin} request cannot redact the audit journal; a person runs it")
        with self._op_lock:
            with self._write_tx() as cursor:
                result = self._redact_journal_rows_in_tx(
                    cursor,
                    incident_id=incident_id,
                    author_id=author_id,
                    sequences=sequences,
                    cause=cause,
                    redaction_signing_key=redaction_signing_key,
                )
        if result["redacted_sequences"]:
            self.scrub()
        return result

    def verify_audit_chain(
        self,
        scope: Optional[str] = None,
        *,
        redaction_pubkey: Optional[bytes] = None,
    ) -> bool:
        """Verify the append-only mutation journal: every link, every row's hash, and the signed head."""
        del scope
        with self._op_lock:
            started_tx = False
            if not self._conn.in_transaction:
                self._conn.execute("BEGIN DEFERRED")
                started_tx = True
            try:
                redactions: Dict[int, Dict[str, Any]] = {}
                try:
                    red_rows = self._conn.execute(
                        "SELECT sequence, original_format, original_event_hash, incident_id, author_id, "
                        "redacted_at, hmac_mac, sig_scheme, signature FROM audit_redactions"
                    ).fetchall()
                    for rr in red_rows:
                        redactions[int(rr["sequence"])] = dict(rr)
                except sqlite3.OperationalError:
                    redactions = {}

                verifier = self._chain_verifier(
                    redactions=redactions,
                    redaction_pubkey=redaction_pubkey,
                )
                after = 0
                page = 10_000
                while True:
                    rows = self._conn.execute(
                        "SELECT sequence, timestamp, action, category, key, scope, value_sha256, prev_hash, event_hash, "
                        "author_id, metadata_json, format, commitment_salt, locator_commitment, value_commitment, "
                        "meta_commitment, redacted FROM audit_journal WHERE sequence > ? ORDER BY sequence ASC LIMIT ?",
                        (after, page),
                    ).fetchall()
                    for r in rows:
                        try:
                            metadata = json.loads(r["metadata_json"])
                            if not isinstance(metadata, dict):
                                raise ValueError("metadata is not a JSON object")
                        except (TypeError, ValueError) as exc:
                            self.last_chain_error = f"row {r['sequence']} has unreadable metadata_json ({exc})"
                            return False
                        ev = AuditEvent(
                            sequence=r["sequence"], timestamp=r["timestamp"], action=r["action"], category=r["category"],
                            key=r["key"], scope=r["scope"], value_sha256=r["value_sha256"], prev_hash=r["prev_hash"],
                            event_hash=r["event_hash"], author_id=r["author_id"], metadata=metadata,
                            format=r["format"],
                            commitment_salt=r["commitment_salt"],
                            locator_commitment=r["locator_commitment"],
                            value_commitment=r["value_commitment"],
                            meta_commitment=r["meta_commitment"],
                            redacted=bool(r["redacted"]),
                        )
                        if not verifier.feed(ev):
                            self.last_chain_error = verifier.error
                            return False
                        after = ev.sequence
                    if len(rows) < page:
                        break
                head = self._conn.execute("SELECT sequence, event_hash, mac FROM audit_head WHERE id = 1").fetchone()
                ok = verifier.finish(None if head is None else dict(head))
                self.last_chain_error = verifier.error
                if ok:
                    high_water = self._journal_high_water()
                    reached = verifier.last_sequence or 0
                    if high_water is not None and reached < high_water:
                        self.last_chain_error = (
                            f"the journal ends at sequence {reached}, below the signed high-water mark {high_water}: "
                            "rows were removed"
                        )
                        return False
                return ok
            finally:
                if started_tx and self._conn.in_transaction:
                    self._conn.rollback()

    def _chain_verifier(
        self,
        *,
        redactions: Optional[Dict[int, Dict[str, Any]]] = None,
        redaction_pubkey: Optional[bytes] = None,
    ) -> ChainVerifier:
        floor = 1
        anchored = False
        if self._keyed:
            floor = int(self._meta("journal_format_floor") or 1)
            anchored = getattr(self, "_journal_anchored", False) or bool(int(self._meta("journal_anchored") or 0))
        return ChainVerifier(
            self._signing_key,
            format_floor=floor,
            head_required=anchored,
            redactions=redactions,
            redaction_pubkey=redaction_pubkey,
        )

    def _anchor_journal(self, cursor: Any) -> None:
        """Note in ``vault_meta`` (under the meta MAC) that this keyed vault's journal has held a row, so
        from now on verification demands a signed head. Called inside the appending transaction."""
        if not self._keyed or self._integrity_format < 3 or getattr(self, "_journal_anchored", False):
            return
        if not int(self._meta("journal_anchored") or 0):
            self._set_meta(cursor, "journal_anchored", 1)
            self._write_meta_mac(cursor)
        self._journal_anchored = True


# K-C: the format-3 path is the crate's; the Python wrappers only canonicalise metadata and keep the
# legacy (format 1/2) layout for rows written before format 3.
_event_hash.__wrapped_native__ = _native.event_hash_v3  # type: ignore[attr-defined]
_head_mac.__wrapped_native__ = _native.head_mac_v1  # type: ignore[attr-defined]
