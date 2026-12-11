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
import re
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
_REDACTION_MAC_DOMAIN_V2 = b"kibisis journal redaction v2:"

#: Journal actions that another check reads back later: the tombstone reconciliation at open,
#: the redaction coverage rule, the keyless-adoption notice and the merge cursor checks. A row
#: with one of these actions is never redacted, by any path, because blanking it would remove
#: the evidence the later check depends on. Other modules import this name; do not copy the list.
JOURNAL_PROTECTED_ACTIONS = frozenset({
    "tombstone",
    "tombstone_lifted",
    "journal_redaction",
    "migrate",
    "vault_merge",
    "merge_peer_reset",
    "merge_conflict_closed",
    "vault_id_rotated",
})

#: What a ``cause`` given to ``redact_journal_rows`` may be. It is written in clear into a
#: ``journal_redaction`` row, which is never redacted, so it is a short name and not free text.
_REDACTION_CAUSE_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")


def _journal_metadata(text: Any) -> Any:
    """``json.loads`` of a stored ``metadata_json``, with one error class for every unreadable text.

    Text nested deeper than the interpreter's recursion limit raises ``RecursionError`` (a
    ``RuntimeError``) from the parser; callers here treat unreadable metadata as a verdict and catch
    ``ValueError``, so that case is turned into one.
    """
    try:
        return json.loads(text)
    except RecursionError:
        raise ValueError("metadata is nested too deeply to read") from None


def _load_redaction_private_key(private_pem: bytes) -> Any:
    """The redaction signing key in a PEM file, or ``ValueError`` saying why it cannot be used.

    The loader raises ``TypeError`` for a passphrase-protected key and several classes for bytes
    that are not a key; callers refuse on ``ValueError`` only.
    """
    from cryptography.hazmat.primitives import serialization

    try:
        return serialization.load_pem_private_key(bytes(private_pem), password=None)
    except TypeError:
        raise ValueError(
            "the redaction signing key is passphrase-protected; give a key file without a passphrase"
        ) from None
    except Exception:  # noqa: BLE001 - whatever the loader raises, the file is not a usable key
        raise ValueError("the redaction signing key file does not hold a private key this version reads") from None

#: ``vault_meta`` name that pins the public key of the first co-signed legacy redaction. The
#: value is ``"<scheme>:<sha256 hex of the DER SubjectPublicKeyInfo>:<base64 of the same DER>"``.
REDACTION_PUBKEY_META = "redaction_pubkey_pin"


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
    # One salt has one spelling, as in the crate: bytes.fromhex alone would also take uppercase
    # and space-separated hex.
    if not isinstance(salt_hex, str) or len(salt_hex) != 64 or any(c not in "0123456789abcdef" for c in salt_hex):
        raise ValueError("commitment_salt must be 64 lowercase hex characters")
    salt = bytes.fromhex(salt_hex)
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


def _exact_float(value: Any) -> str:
    """Text of a stored REAL that changes whenever the stored number changes."""
    return repr(float(value))


def _redaction_payload_v2(
    sequence: int,
    original_format: int,
    original_event_hash: str,
    incident_id: str,
    author_id: Optional[str],
    *,
    row_action: str,
    row_scope: str,
    row_timestamp: float,
    row_author_id: Optional[str],
    redacted_at: float,
) -> bytes:
    """What the MAC and the co-signature of a legacy-row redaction record cover.

    A redacted legacy row can no longer be hashed, so the fields that stay on it (action, scope,
    timestamp, author) and the time of the redaction are bound here; otherwise a writer to the
    file could change them unseen. An absent author is ``null``, the empty author is ``""``.
    """
    body = json.dumps(
        [
            2,
            int(sequence),
            int(original_format),
            original_event_hash,
            incident_id,
            author_id,
            row_action,
            row_scope,
            _exact_float(row_timestamp),
            row_author_id,
            _exact_float(redacted_at),
        ],
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return _REDACTION_MAC_DOMAIN_V2 + body


def _redaction_mac_v2(signing_key: bytes, payload: bytes) -> str:
    return hmac.new(bytes(signing_key), payload, hashlib.sha256).hexdigest()


def _redaction_pubkey_pin(public_pem: bytes) -> Optional[str]:
    """Pin text for a redaction public key, or None when the bytes are not a key this code verifies."""
    import base64

    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519

    try:
        pub = serialization.load_pem_public_key(bytes(public_pem))
    except Exception:  # noqa: BLE001 - any unreadable key is simply not a key
        return None
    if isinstance(pub, ec.EllipticCurvePublicKey) and isinstance(pub.curve, ec.SECP384R1):
        scheme = "ecdsa-p384-sha384"
    elif isinstance(pub, ed25519.Ed25519PublicKey):
        scheme = "ed25519"
    else:
        return None
    der = pub.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return f"{scheme}:{hashlib.sha256(der).hexdigest()}:{base64.b64encode(der).decode('ascii')}"


def _redaction_pin_for_private(private_pem: bytes) -> str:
    """Pin text for the public half of a redaction signing key."""
    from cryptography.hazmat.primitives import serialization

    key = _load_redaction_private_key(private_pem)
    public_pem = key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    pin = _redaction_pubkey_pin(public_pem)
    if pin is None:
        raise ValueError(f"unsupported redaction signing key type: {type(key).__name__}")
    return pin


def _pinned_public_pem(pin: str) -> Optional[bytes]:
    """PEM of the key a pin carries, or None when the pin holds a fingerprint only or is damaged."""
    import base64

    from cryptography.hazmat.primitives import serialization

    parts = str(pin).split(":")
    if len(parts) != 3 or not parts[2]:
        return None
    try:
        der = base64.b64decode(parts[2], validate=True)
        if hashlib.sha256(der).hexdigest() != parts[1]:
            return None
        pub = serialization.load_der_public_key(der)
        return pub.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    except Exception:  # noqa: BLE001 - a damaged pin carries no usable key
        return None


# The audit_journal columns journal format 4 added (see ``_journal_format4_columns``).
_JOURNAL_FORMAT4_COLUMNS = ("commitment_salt", "locator_commitment", "value_commitment", "meta_commitment", "redacted")


def _pin_identity(pin: str) -> str:
    """Scheme and fingerprint of a pin: what two pins of the same key have in common."""
    return ":".join(str(pin).split(":")[:2])


def _journal_row_problem(row: Any) -> Optional[str]:
    """Why a clear journal row does not match what its hash covers, or None when it does.

    The same per-row test the verifier applies, without the link to the row before it.
    """
    fmt = int(row["format"] or 1)
    try:
        metadata = _journal_metadata(row["metadata_json"])
        if not isinstance(metadata, dict):
            raise ValueError("not an object")
    except (TypeError, ValueError):
        return "has unreadable metadata"
    try:
        if fmt >= 4:
            salt = row["commitment_salt"]
            stored = (row["locator_commitment"], row["value_commitment"], row["meta_commitment"])
            if not salt or not all(stored):
                return "does not match its commitments"
            expected = (
                _locator_commitment_v4(salt, row["scope"], row["category"], row["key"]),
                _value_commitment_v4(salt, row["value_sha256"]),
                _meta_commitment_v4(salt, row["metadata_json"]),
            )
            if not all(hmac.compare_digest(e, str(s)) for e, s in zip(expected, stored)):
                return "does not match its commitments"
            recomputed = _event_hash_v4(
                int(row["sequence"]), row["timestamp"], row["action"], row["scope"], stored[0], stored[1],
                row["prev_hash"], row["author_id"], stored[2],
            )
        else:
            recomputed = _event_hash(
                row["sequence"], row["timestamp"], row["action"], row["category"], row["key"], row["scope"],
                row["value_sha256"], row["prev_hash"], row["author_id"], metadata, fmt=fmt,
            )
    except (TypeError, ValueError):
        return "does not match its commitments"
    if not hmac.compare_digest(recomputed, str(row["event_hash"])):
        return "does not hash to its event_hash"
    return None


def _sign_redaction_asymmetric(private_pem: bytes, payload: bytes) -> tuple[str, bytes]:
    """Sign a legacy-row redaction payload with ECDSA P-384 / SHA-384 or Ed25519."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519

    key = _load_redaction_private_key(private_pem)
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
        redaction_pin: Optional[str] = None,
    ) -> None:
        self._signing_key = bytes(signing_key)
        self.format_floor = int(format_floor)
        self.head_required = bool(head_required)
        self._redactions = dict(redactions or {})
        self._redaction_pubkey = redaction_pubkey
        # The key pinned in vault_meta at the first co-signed redaction decides which signature
        # counts; a caller's key is only accepted when it is that key. Without a pin the caller's
        # key is used as given (a vault that never co-signed a redaction has nothing to pin).
        self._pubkey_error: Optional[str] = None
        self._signature_required = redaction_pubkey is not None or bool(redaction_pin)
        self._pin_id: Optional[str] = None
        if redaction_pin:
            pin_id = ":".join(str(redaction_pin).split(":")[:2])
            self._pin_id = pin_id
            if redaction_pubkey is not None:
                given = _redaction_pubkey_pin(redaction_pubkey)
                if given is None or ":".join(given.split(":")[:2]) != pin_id:
                    self._pubkey_error = "the redaction public key given is not the key pinned in this vault"
            else:
                self._redaction_pubkey = _pinned_public_pem(str(redaction_pin))
                if self._redaction_pubkey is None:
                    self._pubkey_error = (
                        "this vault pins its redaction key by fingerprint only; "
                        "pass the public key to verify its redaction records"
                    )
        self._seen_format_4 = False
        self._redacted_legacy_pending: set[int] = set()
        self.expected_prev = "0" * 64
        self.count = 0
        self.last_sequence: Optional[int] = None
        self.anchored = False
        self._redacted_v4_pending: set[int] = set()
        self.error: Optional[str] = None

    def feed(self, ev: AuditEvent, *, metadata_text: Optional[str] = None) -> bool:
        """Check one row; False (with :attr:`error` set) at the first failure.

        ``metadata_text`` is the row's ``metadata_json`` as stored. When given, a format 4 row must
        hold exactly the text its commitment was made over (``{}`` once redacted), as the crate
        demands; the parsed ``ev.metadata`` alone cannot show spacing or a shadowed duplicate key.
        """
        if self.error is not None:
            return False
        if metadata_text is not None and ev.format == 4:
            expected_text = "{}" if ev.redacted else _canonical_metadata_json(ev.metadata)
            if metadata_text != expected_text:
                self.error = f"row {ev.sequence} stores metadata text that is not the text it committed to"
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
        if ev.format >= 4:
            self._seen_format_4 = True
        elif self._seen_format_4:
            # Once the journal has a redactable row it does not go back to a layout that needs a
            # side record to redact, even in a vault whose floor is still 1-3.
            self.error = f"row {ev.sequence} is in journal format {ev.format} after a format 4 row"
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
                # A co-signed redaction names its signer in this row, which the chain and the head
                # cover. The pin in vault_meta must be that key: a file whose pin row was removed or
                # replaced (possible where an older meta MAC that never covered the pin is put
                # back) does not verify.
                signer = ev.metadata.get("signer")
                if signer is not None and (self._pin_id is None or signer != self._pin_id):
                    self.error = (
                        f"row {ev.sequence} records a redaction co-signed by a key that is not the key "
                        "pinned in this vault"
                    )
                    return False
                self._redacted_v4_pending.difference_update(
                    self._covered_sequences(ev.metadata, "redacted_sequences", ev.sequence))
                self._redacted_legacy_pending.difference_update(
                    self._covered_sequences(ev.metadata, "legacy_sequences", ev.sequence))
        elif ev.redacted:
            # Legacy (format 1-3) redacted row: must be backed by a verified audit_redactions record.
            if ev.category != "" or ev.key != "" or ev.value_sha256 != "" or bool(ev.metadata):
                self.error = f"redacted legacy row {ev.sequence} still contains clear-text fields"
                return False
            rec = self._redactions.get(ev.sequence)
            if rec is None:
                self.error = f"redacted legacy row {ev.sequence} has no audit_redactions record"
                return False
            try:
                record_format = int(rec["original_format"])
                payload = _redaction_payload_v2(
                    ev.sequence,
                    record_format,
                    str(rec["original_event_hash"]),
                    str(rec["incident_id"]),
                    rec.get("author_id"),
                    row_action=ev.action,
                    row_scope=ev.scope,
                    row_timestamp=ev.timestamp,
                    row_author_id=ev.author_id,
                    redacted_at=rec["redacted_at"],
                )
                stored_mac = str(rec["hmac_mac"])
            except (KeyError, TypeError, ValueError, OverflowError):
                # A record with a missing or mistyped column is a refusal, not an exception.
                self.error = f"audit_redactions record for row {ev.sequence} is malformed"
                return False
            if record_format != ev.format:
                self.error = f"audit_redactions record for row {ev.sequence} format mismatch"
                return False
            if not hmac.compare_digest(str(rec["original_event_hash"]), ev.event_hash):
                self.error = f"audit_redactions record for row {ev.sequence} does not match event_hash"
                return False
            # The payload names what is left on the row (action, scope, timestamp, author) and the
            # time of the redaction, so an edit of any of them fails here.
            if not hmac.compare_digest(_redaction_mac_v2(self._signing_key, payload), stored_mac):
                self.error = f"audit_redactions HMAC for row {ev.sequence} does not verify"
                return False
            if self._signature_required:
                if self._pubkey_error is not None:
                    self.error = self._pubkey_error
                    return False
                sig_scheme = rec.get("sig_scheme")
                signature = rec.get("signature")
                if not sig_scheme or not signature:
                    self.error = f"audit_redactions record for row {ev.sequence} is missing required asymmetric signature"
                    return False
                try:
                    signature_ok = _verify_redaction_asymmetric(
                        bytes(self._redaction_pubkey or b""), str(sig_scheme), bytes(signature), payload)
                except Exception:  # noqa: BLE001 - a signature column of the wrong type is a refusal
                    signature_ok = False
                if not signature_ok:
                    self.error = f"audit_redactions asymmetric signature for row {ev.sequence} does not verify"
                    return False
            self._redacted_legacy_pending.add(ev.sequence)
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

    @staticmethod
    def _covered_sequences(metadata: Any, name: str, before: int) -> set:
        """Sequences a ``journal_redaction`` event names under ``name``, all below ``before``.

        The crate takes a list of plain non-negative integers and nothing else. A value that is not
        a list, or a list holding anything else (``true``, a nested list, text), names no row, so
        the redacted row is then refused for lack of cover instead of raising here.
        """
        value = metadata.get(name) if isinstance(metadata, dict) else None
        if not isinstance(value, list):
            return set()
        if any(isinstance(seq, bool) or not isinstance(seq, int) for seq in value):
            return set()
        return {seq for seq in value if 0 < seq < before}

    def finish(self, head: Optional[Dict[str, Any]]) -> bool:
        """Check the signed head (``{"sequence", "event_hash", "mac"}`` or None) against the rows fed."""
        if self.error is not None:
            return False
        if self._redacted_v4_pending:
            missing = min(self._redacted_v4_pending)
            self.error = f"redacted row {missing} is not covered by a later journal_redaction event"
            return False
        if self._redacted_legacy_pending:
            # A record alone is not enough: it could have been copied from another copy of this
            # vault. The journal itself must say the row was redacted.
            missing = min(self._redacted_legacy_pending)
            self.error = f"redacted legacy row {missing} is not named by a later journal_redaction event"
            return False
        if self._pubkey_error is not None and self._redaction_pubkey is not None:
            # A key was given and it is not the pinned one: refused even when no record needed it.
            self.error = self._pubkey_error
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

    def _journal_format4_columns(self: Any) -> str:
        """The columns journal format 4 added, as a SELECT list for ``audit_journal``.

        A writable open adds them. A read-only open of a file written before them cannot, so a
        column the file lacks is read as NULL (``redacted`` as 0). Every row of such a file is
        format 3 or older and uses none of them; a format 4 row read this way has no commitments
        and does not verify."""
        if not getattr(self, "read_only", False):
            return ", ".join(_JOURNAL_FORMAT4_COLUMNS)
        present = {c[1] for c in self._conn.execute("PRAGMA table_info(audit_journal)").fetchall()}
        return ", ".join(
            name if name in present else f"{'0' if name == 'redacted' else 'NULL'} AS {name}"
            for name in _JOURNAL_FORMAT4_COLUMNS
        )

    def _journal_redacted_sql(self: Any) -> str:
        """``COALESCE(redacted, 0)`` for a query on ``audit_journal``, or ``0`` on a read-only open
        of a file written before the column (see ``_journal_format4_columns``)."""
        if getattr(self, "read_only", False):
            present = {c[1] for c in self._conn.execute("PRAGMA table_info(audit_journal)").fetchall()}
            if "redacted" not in present:
                return "0"
        return "COALESCE(redacted, 0)"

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
            f"{self._journal_format4_columns()} "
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
                    metadata=_journal_metadata(r["metadata_json"]),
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

        rows: List[Any] = []
        for start in range(0, len(unique_seqs), 500):
            chunk = unique_seqs[start:start + 500]
            placeholders = ",".join("?" for _ in chunk)
            rows.extend(cursor.execute(
                "SELECT sequence, timestamp, action, category, key, scope, value_sha256, prev_hash, event_hash, "
                "author_id, metadata_json, format, commitment_salt, locator_commitment, value_commitment, "
                f"meta_commitment, redacted FROM audit_journal WHERE sequence IN ({placeholders}) "
                "ORDER BY sequence ASC",
                chunk,
            ).fetchall())
        pending = [r for r in rows if not int(r["redacted"] or 0)]

        # Every refusal comes before the first change, so a refused call leaves the journal as it was.
        for r in pending:
            if str(r["action"]) in JOURNAL_PROTECTED_ACTIONS:
                # Second line of defence: callers leave these rows out, and a later check reads them.
                raise ValueError(
                    f"journal row {int(r['sequence'])} records a {r['action']} event, which is never redacted; "
                    "nothing was redacted"
                )
        for r in pending:
            problem = _journal_row_problem(r)
            if problem is not None:
                # Blanking a row that no longer matches its hash would erase the trace of the edit
                # and let the journal verify again.
                raise ValueError(f"journal row {int(r['sequence'])} {problem}; nothing was redacted")
        key_pin: Optional[str] = None
        stored_pin = self._redaction_pin() if any(int(r["format"] or 1) < 4 for r in pending) else None
        if any(int(r["format"] or 1) < 4 for r in pending):
            if redaction_signing_key is not None:
                key_pin = _redaction_pin_for_private(redaction_signing_key)
                if stored_pin and _pin_identity(stored_pin) != _pin_identity(key_pin):
                    raise ValueError("the redaction signing key is not the key pinned in this vault; nothing was redacted")
            elif stored_pin:
                # A record without the pinned key's signature would fail every later verification.
                raise ValueError(
                    "this vault co-signs the redaction records of its older journal rows; "
                    "pass the pinned redaction signing key. Nothing was redacted"
                )

        # Records of older rows redacted before this vault pinned a key carry no signature. Once a
        # key is pinned, verification demands its signature on every such record. The redaction
        # that pins the key therefore co-signs the earlier records in the same transaction; each
        # must first verify under the vault key, so nothing that was edited gets a signature.
        earlier: List[Tuple[int, bytes]] = []
        if key_pin is not None and not stored_pin:
            pending_seqs = {int(r["sequence"]) for r in pending}
            for seq, payload, rec in self._redaction_record_payloads(cursor):
                if seq in pending_seqs:
                    continue
                if not hmac.compare_digest(_redaction_mac_v2(self._signing_key, payload), str(rec["hmac_mac"])):
                    raise ValueError(
                        f"the redaction record of journal row {seq} does not verify, so it cannot be co-signed; "
                        "nothing was redacted"
                    )
                earlier.append((seq, payload))

        now = time.time()
        redacted_v4: List[int] = []
        redacted_legacy: List[int] = []
        for r in pending:
            seq = int(r["sequence"])
            fmt = int(r["format"] or 1)
            if fmt < 4:
                orig_hash = str(r["event_hash"])
                payload = _redaction_payload_v2(
                    seq, fmt, orig_hash, incident_id, author_id,
                    row_action=r["action"], row_scope=r["scope"], row_timestamp=r["timestamp"],
                    row_author_id=r["author_id"], redacted_at=now,
                )
                mac = _redaction_mac_v2(self._signing_key, payload)
                sig_scheme: Optional[str] = None
                sig_bytes: Optional[bytes] = None
                if redaction_signing_key is not None:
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
            (redacted_v4 if fmt >= 4 else redacted_legacy).append(seq)

        cosigned_earlier: List[int] = []
        if redacted_legacy and key_pin is not None and not stored_pin:
            # First co-signed record: from here on verification demands this key's signature on
            # every such record, whether or not the caller brings the key.
            for seq, payload in earlier:
                scheme, sig = _sign_redaction_asymmetric(redaction_signing_key, payload)  # type: ignore[arg-type]
                cursor.execute(
                    "UPDATE audit_redactions SET sig_scheme = ?, signature = ? WHERE sequence = ?", (scheme, sig, seq)
                )
                cosigned_earlier.append(seq)
            self._set_meta(cursor, REDACTION_PUBKEY_META, key_pin)
            if self._keyed and self._integrity_format >= 3:
                self._write_meta_mac(cursor)
        if redacted_v4 or redacted_legacy:
            # The blanked text is still in free pages and the WAL until a scrub runs. The debt is
            # recorded in this transaction, so a scrub that fails or never starts stays owed.
            self._owe_scrub(cursor)

        all_redacted = sorted(redacted_v4 + redacted_legacy)
        if not all_redacted:
            return {"redacted_sequences": [], "legacy_sequences": [], "event_sequence": None}

        metadata: Dict[str, Any] = {
            "incident_id": incident_id,
            "cause": cause,
            "redacted_sequences": all_redacted,
            "legacy_sequences": redacted_legacy,
        }
        if redacted_legacy and key_pin is not None:
            # Scheme and fingerprint of the co-signing key, in a row the chain covers (see the
            # verifier): the pin in vault_meta is then not the only record that a key was in use.
            metadata["signer"] = _pin_identity(key_pin)
        if cosigned_earlier:
            metadata["cosigned_earlier"] = cosigned_earlier
        ev = self._record_audit_event(
            cursor,
            action="journal_redaction",
            category="_redaction",
            key=incident_id,
            scope="_audit",
            value_sha256="",
            author_id=author_id,
            metadata=metadata,
        )
        result: Dict[str, Any] = {
            "redacted_sequences": all_redacted,
            "legacy_sequences": redacted_legacy,
            "event_sequence": ev.sequence,
        }
        if cosigned_earlier:
            result["cosigned_earlier"] = cosigned_earlier
        return result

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
        """Principal-only redaction of sensitive audit_journal rows without breaking the hash chain.

        Raises ``ValueError`` and changes nothing when a named row records one of
        :data:`JOURNAL_PROTECTED_ACTIONS`, when a named row no longer matches its hash, when the
        vault pins a redaction signing key and an older-format row is named without that key, or
        when ``incident_id`` is not a short identifier (it is written to the journal in clear).
        """
        requester = self._requester_class(origin)
        if requester != "principal":
            raise PermissionError(f"a {origin} request cannot redact the audit journal; a person runs it")
        from ._vault_spill import validate_incident_id

        validate_incident_id(incident_id)
        if not isinstance(cause, str) or not _REDACTION_CAUSE_RE.fullmatch(cause):
            # The text is not repeated: it may be the very thing the caller wants out of the journal.
            raise ValueError(
                "cause must be a short name of 1 to 64 letters, digits, '.', '_' or '-', starting with a letter "
                "or digit; it is written in clear into a journal row that is never redacted. Nothing was redacted"
            )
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
                # A file written before the redactable journal has no such table (a read-only open
                # does not add it): no row of it has a redaction record.
                if self._table_exists("audit_redactions"):
                    red_rows = self._conn.execute(
                        "SELECT sequence, original_format, original_event_hash, incident_id, author_id, "
                        "redacted_at, hmac_mac, sig_scheme, signature FROM audit_redactions"
                    ).fetchall()
                    for rr in red_rows:
                        redactions[int(rr["sequence"])] = dict(rr)

                verifier = self._chain_verifier(
                    redactions=redactions,
                    redaction_pubkey=redaction_pubkey,
                )
                format4_columns = self._journal_format4_columns()
                after = 0
                page = 10_000
                while True:
                    rows = self._conn.execute(
                        "SELECT sequence, timestamp, action, category, key, scope, value_sha256, prev_hash, event_hash, "
                        f"author_id, metadata_json, format, {format4_columns} "
                        "FROM audit_journal WHERE sequence > ? ORDER BY sequence ASC LIMIT ?",
                        (after, page),
                    ).fetchall()
                    for r in rows:
                        try:
                            metadata = _journal_metadata(r["metadata_json"])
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
                        if not verifier.feed(ev, metadata_text=r["metadata_json"]):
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
            redaction_pin=self._redaction_pin(),
        )

    def _redaction_record_payloads(self, cursor: Any) -> List[Tuple[int, bytes, Dict[str, Any]]]:
        """``(sequence, payload, record)`` for each redaction record of an older journal row.

        The payload is what the record's MAC and co-signature cover: it is rebuilt from the record
        and from what is left on the redacted row. A record with a missing or mistyped column
        raises ``ValueError``. A file from before the redactable journal has no such table.
        """
        if not self._table_exists("audit_redactions"):
            return []
        out: List[Tuple[int, bytes, Dict[str, Any]]] = []
        for rec in cursor.execute(
            "SELECT r.sequence AS sequence, r.original_format AS original_format, "
            "r.original_event_hash AS original_event_hash, r.incident_id AS incident_id, "
            "r.author_id AS author_id, r.redacted_at AS redacted_at, r.hmac_mac AS hmac_mac, "
            "r.sig_scheme AS sig_scheme, r.signature AS signature, j.action AS row_action, "
            "j.scope AS row_scope, j.timestamp AS row_timestamp, j.author_id AS row_author_id "
            "FROM audit_redactions r JOIN audit_journal j ON j.sequence = r.sequence ORDER BY r.sequence ASC"
        ).fetchall():
            rec = dict(rec)
            try:
                seq = int(rec["sequence"])
                payload = _redaction_payload_v2(
                    seq, int(rec["original_format"]), str(rec["original_event_hash"]), str(rec["incident_id"]),
                    rec["author_id"], row_action=rec["row_action"], row_scope=rec["row_scope"],
                    row_timestamp=rec["row_timestamp"], row_author_id=rec["row_author_id"],
                    redacted_at=rec["redacted_at"],
                )
            except (KeyError, TypeError, ValueError, OverflowError):
                raise ValueError(f"the redaction record of journal row {rec.get('sequence')!r} is malformed") from None
            out.append((seq, payload, rec))
        return out

    def _redaction_pin_vouched_for(self, cursor: Any) -> bool:
        """True when a stored redaction record carries a signature that verifies under the stored pin.

        Used where the pin itself is covered by nothing (a file with no passphrase, at adoption): a
        pin with no record signed by its key was not put there by a redaction.
        """
        pin = self._redaction_pin()
        public_pem = _pinned_public_pem(pin) if pin else None
        if public_pem is None:
            return False
        try:
            records = self._redaction_record_payloads(cursor)
        except ValueError:
            return False
        for _seq, payload, rec in records:
            if not rec["sig_scheme"] or not rec["signature"]:
                continue
            try:
                if _verify_redaction_asymmetric(public_pem, str(rec["sig_scheme"]), bytes(rec["signature"]), payload):
                    return True
            except Exception:  # noqa: BLE001 - a signature column of the wrong type vouches for nothing
                continue
        return False

    def _redaction_pin(self) -> Optional[str]:
        """The redaction public key pinned in ``vault_meta``, or None when no record was co-signed yet.

        In a keyed vault the value is under the meta MAC. A vault without a passphrase has no secret
        to bind it with, as for everything else it stores.
        """
        try:
            value = self._meta(REDACTION_PUBKEY_META)
        except sqlite3.OperationalError:
            return None
        return str(value) if value else None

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
