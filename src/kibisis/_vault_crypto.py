"""Entry integrity of :class:`kibisis.vault.SQLiteMemoryVault`: sealing, signing and opening entries, the keyed value
digests kept in tombstones and in the journal, the vault salt, and the upgrade to integrity format 2.

The methods are mixed into ``SQLiteMemoryVault``; they run on its connection, keys and crypto provider. Every
name here is also importable from ``kibisis.vault``.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import re
import unicodedata
import time
import uuid
from typing import Any, Dict, List, Optional, Tuple

from . import fips as _fips
from ._vault_audit import JOURNAL_FORMAT, REDACTION_PUBKEY_META, _event_hash, _redaction_mac_v2
from .crypto import (
    ENTRY_BINDING,
    ENTRY_SIGNATURE_PREFIX,
    TOMBSTONE_BINDING,
    VAULT_META_BOUND_KEYS,
    VAULT_META_BOUND_KEYS_V1,
    VAULT_META_BOUND_OPTIONAL,
    entry_aad,
    keyed_value_digest,
    sign_entry,
    sign_tenant_payload,
    tombstone_aad,
    tombstone_mac,
    vault_meta_mac,
    verify_entry,
    verify_tenant_payload,
    verify_tombstone_mac,
)
from .models import EncryptedEnvelope, EpistemicState
from .protocols import EncryptionRequiredError

# The vault's logger: records keep the name callers filter on.
logger = logging.getLogger("kibisis.vault")


#: Integrity format this version writes (vault_meta 'integrity_format'). Format 2 binds sealed content
#: to its entry, signs entries with a key derived by PBKDF2, keys the value digests kept in the journal
#: and in tombstones, and refuses entries without a signature. Format 3 signs every tombstone row
#: (``tombstone_mac``), pins the journal's format floor and anchoring, and binds the ``vault_meta``
#: values that decide how the vault is checked under one MAC (``meta_mac``). A vault below the current
#: format is upgraded the first time it is opened with its passphrase, after the passphrase has been
#: checked and the journal has verified.
INTEGRITY_FORMAT = 3


def _fips_subkey_scheme(raw: Any, where: str) -> str:
    """The key derivation a stored ``subkey_kdf`` value names; ``None`` (no record) is the HKDF one."""
    if raw is None:
        return _fips.SUBKEY_HKDF
    try:
        name = bytes(raw).decode("ascii") if isinstance(raw, (bytes, bytearray, memoryview)) else str(raw)
    except UnicodeDecodeError:
        name = repr(raw)
    if name not in _fips.SUBKEY_SCHEMES or name == _fips.SUBKEY_HKDF:
        # The HKDF derivation is the absence of a record; a record naming it was not written by Kibisis.
        raise ValueError(f"{where}: unknown vault key derivation record {name!r}")
    return name


class EntryIntegrityError(PermissionError):
    """Raised when a stored entry fails its integrity check: it has no signature, its signature does
    not verify, or its sealed content does not belong to it. ``get`` raises it; ``search`` and
    ``list_entities`` leave such an entry out (logged at WARNING, counted in ``integrity_failures``,
    raised instead under ``strict=True``)."""


class VaultIntegrityError(PermissionError):
    """Raised on open when the vault's own integrity records do not hold: the meta MAC is missing or
    wrong, a keyed vault has no key check, a tombstone row is missing or fails its MAC, or a journal that
    must verify before an upgrade does not. Nothing is written when it is raised."""


#: Default_Ignorable code points that take up space on the line: the Hangul fillers (``Lo``, NFKC
#: keeps them) render as a blank the width of a syllable, so a sentence typed with them in place of
#: its spaces reads as the sentence. They fold to a SPACE, not to nothing (R2-A5).
_BLANK_CODE_POINTS = frozenset([0x115F, 0x1160, 0x3164, 0xFFA0])

#: Code points that render as nothing but are not ``Cf``/``Cc``, plus the Default_Ignorable blocks
#: NFKC keeps: variation selectors, the combining grapheme joiner and the Mongolian free variation
#: selectors are ``Mn`` and are dropped by category below; these are the rest.
_IGNORABLE_CODE_POINTS = frozenset(
    [0x034F, 0x180B, 0x180C, 0x180D, 0x180E, 0x180F, 0x200B, 0x2060, 0x2061,
     0x2062, 0x2063, 0x2064, 0xFEFF, 0xFE00, 0xFE01, 0xFE02, 0xFE03, 0xFE04, 0xFE05, 0xFE06, 0xFE07, 0xFE08,
     0xFE09, 0xFE0A, 0xFE0B, 0xFE0C, 0xFE0D, 0xFE0E, 0xFE0F, 0x17B4, 0x17B5]
    + list(range(0xE0100, 0xE01F0))
)

#: Confusables fold for the look-alikes an agent can type without noticing: the Cyrillic and Greek
#: letters whose usual glyphs match a Latin letter, and dotless i. A small table on purpose: UTS #39's
#: full skeleton is not shipped, and paraphrase is out of scope (README, "Limits").
_CONFUSABLES = {
    # Cyrillic lower case (after casefold every letter is lower case)
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ј": "j", "ѕ": "s",
    "ԁ": "d", "ɡ": "g", "һ": "h", "ԛ": "q", "ԝ": "w", "ӏ": "l", "ѵ": "v", "ҽ": "e", "ԍ": "g",
    "ё": "e", "є": "e", "ү": "y", "ҳ": "x",
    # Greek lower case
    "α": "a", "ο": "o", "ν": "v", "ι": "i", "κ": "k", "ρ": "p", "τ": "t", "υ": "u", "χ": "x",
    "ϲ": "c", "ϳ": "j", "ⲟ": "o",
    # dotless i and other Latin look-alikes
    "ı": "i", "ȷ": "j", "ⅰ": "i", "ℓ": "l",
}


def canonicalize_text(text: str) -> str:
    """Normalize text for evasion-resistant tombstone matching.

    Transforms text by:
    1. Unicode NFKC normalization (fullwidth characters, compatibility ligatures, composed forms)
    2. Unicode case folding (.casefold())
    3. Dropping invisible code points: format/control (``Cf``/``Cc``), nonspacing and enclosing
       marks (``Mn``/``Me``: variation selectors, combining grapheme joiner, Mongolian FVS, combining
       accents that NFKC could not compose), and the zero-width Default_Ignorable code points NFKC
       keeps (zero-width joiners, word joiners, variation selectors). Spacing combining marks (``Mc``,
       the side vowel signs of Devanagari, Tamil and other abugidas) are kept: they distinguish words.
    4. Turning the Default_Ignorable code points that take up space (the Hangul fillers U+115F, U+1160,
       U+3164, U+FFA0) into a space, like any other blank
    5. Folding common Latin/Cyrillic/Greek homoglyphs and dotless i to their Latin letter (a small
       built-in table, not UTS #39's full skeleton)
    6. Stripping all Unicode punctuation and symbols (replacing with space separators)
    7. Collapsing all whitespace runs into single spaces and trimming

    What it does not do: recognise a paraphrase, a translation, a different word order, or a
    homoglyph outside the table. A tombstone stops a value and its spellings, not an idea. Vowel
    signs written as nonspacing marks (``Mn``, above or below the consonant) are still dropped, so
    two words that differ only in such a sign fold alike.
    """
    if not text:
        return ""
    normalized = unicodedata.normalize("NFKC", text).casefold()
    chars: List[str] = []
    for ch in normalized:
        if ch.isspace() or ord(ch) in _BLANK_CODE_POINTS:
            chars.append(" ")
            continue
        if ord(ch) in _IGNORABLE_CODE_POINTS:
            continue
        cat = unicodedata.category(ch)
        if cat in ("Cf", "Cc", "Mn", "Me"):
            # Drop invisible format/control characters (e.g. \u200b, \u200c, \u200d, \ufeff, \u00ad)
            # and nonspacing marks (e.g. \ufe0f, \u034f, \u180b, accents added to evade a match).
            continue
        ch = _CONFUSABLES.get(ch, ch)
        if cat.startswith(("P", "S")):
            chars.append(" ")
        else:
            chars.append(ch)
    return " ".join("".join(chars).split())


def value_digests(content: str) -> Tuple[str, str]:
    """Return the (exact, canonical) SHA-256 digests a tombstone records for a value.

    The canonical digest is empty when the value canonicalizes to nothing (for example
    punctuation only); such values are matched by their exact digest alone.
    """
    exact = hashlib.sha256(content.encode("utf-8")).hexdigest()
    can_text = canonicalize_text(content)
    canonical = hashlib.sha256(can_text.encode("utf-8")).hexdigest() if can_text else ""
    return exact, canonical


def _rekey_metadata(metadata: Dict[str, Any], digest_key: bytes) -> bool:
    """Key the plain digest a format 1 journal event keeps in its metadata, and drop digest prefixes."""
    changed = False
    if metadata.get("canonical_sha256"):
        metadata["canonical_sha256"] = keyed_value_digest(digest_key, str(metadata["canonical_sha256"]))
        changed = True
    detail = metadata.get("detail")
    if isinstance(detail, dict) and "value_digest_prefix" in detail:
        del detail["value_digest_prefix"]  # a prefix of a plain digest cannot be keyed, and still leaks
        changed = True
    return changed


class EntryIntegrityMixin:
    """Seals, signs, opens and checks entries; keys the value digests; upgrades the integrity format."""

    def _integrity_format_record(self) -> int:
        """``vault_meta.integrity_format`` as an integer: 0 when absent or empty. A value that is not
        an integer (``'abc'``, ``'1.9'``) is an edited record and a :class:`VaultIntegrityError`, not
        a ``ValueError`` from ``int()`` after the schema upgrade ran (R5 Minor)."""
        raw = self._meta("integrity_format")
        if raw is None:
            return 0
        try:
            text = bytes(raw).decode("ascii") if isinstance(raw, (bytes, bytearray, memoryview)) else str(raw)
            return int(text) if text.strip() else 0
        except (TypeError, ValueError, UnicodeDecodeError):
            raise VaultIntegrityError(
                f"{self.db_path}: vault_meta.integrity_format is {raw!r}, not an integer; the integrity record "
                "was edited. Refusing to open; restore the record before opening."
            ) from None

    def _refuse_keyed_records_without_salt(self, *, sealed_rows: bool = True) -> None:
        """Raise :class:`VaultIntegrityError` when the file holds what only a keyed vault writes but no
        ``kdf_salt``: a key check, a meta MAC, a key derivation record (``subkey_kdf``, written with
        the salt), an integrity format of 2 or more in ``vault_meta``, or
        (``sealed_rows``, R5-3) an entity row that is sealed (``is_encrypted`` not 0, or an envelope).
        The salt was removed. Without it the records cannot be checked and the file would read as a
        plaintext vault (read-only) or be given a fresh salt and fail every row only after writing it
        (writable). Runs on the file as it is, before ``_init_schema``, so the refused file is not
        written to at all."""
        if self._has_meta_key("kdf_salt"):
            return
        keyed: List[str] = []
        if self._table_exists("vault_meta"):
            # Asked by row, not by value (#56): a key_check, meta_mac or integrity_format row whose value
            # is NULL (vault_meta recreated without its NOT NULL constraint) is a keyed record all the
            # same. A subkey_kdf row with a NULL value is left to _vault_salt and the keyless-adoption
            # door, which name it (#55).
            rows = self._conn.execute(
                "SELECT key, value IS NULL FROM vault_meta "
                "WHERE key IN ('key_check', 'meta_mac', 'integrity_format', 'subkey_kdf')"
            ).fetchall()
            null_valued = {r[0]: bool(r[1]) for r in rows}
            keyed = [k for k in ("key_check", "meta_mac") if k in null_valued]
            if null_valued.get(_fips.SUBKEY_KDF_META) is False:
                keyed.append(_fips.SUBKEY_KDF_META)
            if "integrity_format" in null_valued:
                if null_valued["integrity_format"]:
                    keyed.append("integrity_format (NULL)")
                elif self._integrity_format_record() >= 2:
                    keyed.append("integrity_format >= 2")
        if sealed_rows and self._table_exists("entities"):
            sealed = self._conn.execute(
                "SELECT count(*) FROM entities WHERE is_encrypted IS NOT 0 "
                "OR (encrypted_envelope_json IS NOT NULL AND encrypted_envelope_json != '')"
            ).fetchone()[0]
            if sealed:
                keyed.append(f"{sealed} sealed entries (is_encrypted = 1 or a sealed envelope)")
        if keyed:
            raise VaultIntegrityError(
                f"{self.db_path}: the file carries {', '.join(keyed)} but vault_meta holds no kdf_salt; the vault's "
                "salt was removed. Refusing to open; restore the salt before opening."
            )

    def _table_exists(self, name: str) -> bool:
        return bool(
            self._conn.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", (name,)).fetchone()
        )

    #: ``vault_meta`` keys a keyed open writes on its own at the first open; anything else in the table
    #: of a salt-less file is content the file carried (a pinned quorum, a journal floor, an index format).
    _INIT_META_KEYS: Tuple[str, ...] = ("kdf_salt", "integrity_format", "key_check", "meta_mac")

    def _keyless_content(self) -> Tuple[int, int, int, List[str]]:
        """(entity rows, tombstone rows, journal events, non-init ``vault_meta`` keys) of a file that
        holds no ``kdf_salt``: everything a keyless file can carry that a fresh vault does not."""
        entries = self._conn.execute("SELECT count(*) FROM entities").fetchone()[0] if self._table_exists("entities") else 0
        tombstones = (
            self._conn.execute("SELECT count(*) FROM rejected_value_tombstones").fetchone()[0]
            if self._table_exists("rejected_value_tombstones") else 0
        )
        events = self._conn.execute("SELECT count(*) FROM audit_journal").fetchone()[0] if self._table_exists("audit_journal") else 0
        meta_keys: List[str] = []
        if self._table_exists("vault_meta"):
            placeholders = ", ".join("?" for _ in self._INIT_META_KEYS)
            meta_keys = sorted(
                str(r[0]) for r in self._conn.execute(
                    f"SELECT key FROM vault_meta WHERE key NOT IN ({placeholders})", self._INIT_META_KEYS
                ).fetchall()
            )
        return int(entries), int(tombstones), int(events), meta_keys

    def _keyless_rows(self) -> Tuple[int, int]:
        """(entity rows, tombstone rows) of a file that holds no ``kdf_salt``."""
        entries, tombstones, _events, _meta = self._keyless_content()
        return entries, tombstones

    def _refuse_unadopted_keyless_rows(self) -> None:
        """The salt-absent door (R5-1, R6-1). A file with no ``kdf_salt`` reads as a vault that never
        had a passphrase, and the first keyed open adopts what it holds into the keyed vault. A keyed
        vault whose ``vault_meta`` was deleted whole (salt included) and whose rows were flattened to
        plaintext by a file writer looks exactly the same, so the adoption is never silent. The gate
        is on ANY content, not on rows alone: entity rows, tombstone rows, journal events, or a
        ``vault_meta`` record a first keyed open does not write itself (a pinned quorum, a journal
        floor). Only a file with none of these is a fresh vault that needs no opt-in.

        - Rows (with or without a journal) are refused unless the open passed ``adopt_keyless=True``;
          with it every adopted row is stored as a model-origin ``candidate``
          (:meth:`_demote_adopted_row`) and the journal is chained under the signed head, counted in
          the ``migrate`` event.
        - A tombstone row is refused outright, with or without the opt-in: it would be MAC-signed on
          nobody's word; lift it in the keyless vault first.
        - A journal with no rows is refused outright, with or without the opt-in: there is nothing to
          adopt, and chaining the events under the signed head would sign a history nobody vouched for
          (the keyless mirror of the salted empty reset, R5-2). Start a new vault, or open this one
          without a passphrase.
        - ``vault_meta`` records alone (no rows, no journal) are refused without the opt-in; with it
          the open proceeds and the ``migrate`` event names the records (``empty_keyless_file``).

        Runs before ``_init_schema`` so the refused file is not written to."""
        if self._has_meta_key("kdf_salt"):
            return
        entries, tombstones, events, meta_keys = self._keyless_content()
        opted_in = bool(getattr(self, "_adopt_keyless", False))
        if tombstones:
            raise VaultIntegrityError(
                f"{self.db_path}: this file has no salt but holds {tombstones} tombstone rows; a tombstone adopted "
                "from a keyless file would be signed on nobody's word. Lift the tombstones in the keyless vault "
                "(open it without a passphrase) before giving it one."
            )
        if events and not entries:
            raise VaultIntegrityError(
                f"{self.db_path}: this file has no salt, no entries and a journal of {events} events; a keyless file "
                "with a journal and no entries is not adoptable: the events would be chained under a signed head on "
                "nobody's word. Start a new vault, or open this one without a passphrase."
            )
        if entries and not opted_in:
            raise VaultIntegrityError(
                f"{self.db_path}: this file has {entries} plaintext entries and no salt; a keyed vault whose records "
                "were removed looks the same; pass adopt_keyless=True to adopt them as candidates"
            )
        if meta_keys and not opted_in:
            raise VaultIntegrityError(
                f"{self.db_path}: this file has no salt and no entries but holds vault_meta records "
                f"({', '.join(meta_keys)}); a keyed vault whose records were removed looks the same; pass "
                "adopt_keyless=True to adopt it"
            )

    def _vault_salt(self) -> bytes:
        """One random KDF salt per vault, stored beside the data. A salt is not a secret. A vault whose
        records say it was keyed but whose salt is gone gets no new one (:class:`VaultIntegrityError`)."""
        # Locked before the read so two processes opening a new vault together agree on one salt.
        with self._write_tx() as cursor:
            cursor.execute("CREATE TABLE IF NOT EXISTS vault_meta (key TEXT PRIMARY KEY, value BLOB NOT NULL)")
            row = cursor.execute("SELECT value FROM vault_meta WHERE key = 'kdf_salt'").fetchone()
            if row is not None:
                return bytes(row[0])
            self._refuse_keyed_records_without_salt()
            if self._require_fips:
                # A vault created with FIPS required: the salt comes from OpenSSL's random generator,
                # and the record of how its integrity keys are derived is written with it.
                salt = _fips.random_bytes(16)
                # Asked by row, not by value: _refuse_keyed_records_without_salt reads a subkey_kdf row
                # whose value is NULL as absent, so a file can reach this line already holding one.
                held = cursor.execute(
                    "SELECT 1 FROM vault_meta WHERE key = ?", (_fips.SUBKEY_KDF_META,)
                ).fetchone() is not None
                cursor.execute(
                    "INSERT OR REPLACE INTO vault_meta (key, value) VALUES (?, ?)",
                    (_fips.SUBKEY_KDF_META, _fips.SUBKEY_PBKDF2_SEGMENTS.encode("ascii")),
                )
                # This open's own record only when the file held no such row. _migrate_integrity then
                # leaves it out of what was adopted; a row the file held stays in.
                self._wrote_subkey_kdf = not held
            else:
                salt = os.urandom(16)
            cursor.execute("INSERT INTO vault_meta (key, value) VALUES ('kdf_salt', ?)", (salt,))
            return salt

    def _subkey_scheme(self) -> str:
        """How this vault's signing, digest and term keys come from the passphrase: the ``subkey_kdf``
        record, or the HKDF derivation when there is none. The record is covered by the meta MAC, and
        a changed one yields other keys, so the key check fails."""
        try:
            raw = self._meta(_fips.SUBKEY_KDF_META)
        except Exception:  # noqa: BLE001 - no vault_meta table yet
            raw = None
        return _fips_subkey_scheme(raw, self.db_path)

    def _refuse_subkeys_outside_fips(self) -> None:
        """With FIPS required, refuse a vault that was not created with FIPS required: its integrity
        keys were made with HKDF. A rekeyed one no longer derives them, but they are the same keys, so
        it is refused too."""
        if self._require_fips and self._subkey_scheme() != _fips.SUBKEY_PBKDF2_SEGMENTS:
            raise _fips.FipsRequiredError(f"{self.db_path}: {_fips.HKDF_VAULT_REFUSAL}")

    def encryption_status(self) -> Dict[str, int]:
        """Counts of live entries by storage form. ``plaintext`` should be 0 on an encrypted vault."""
        row = self._conn.execute(
            "SELECT COALESCE(SUM(is_encrypted = 1), 0) AS enc, COALESCE(SUM(is_encrypted = 0), 0) AS plain FROM entities"
        ).fetchone()
        return {"encrypted": int(row["enc"]), "plaintext": int(row["plain"])}

    def migrate_plaintext(self) -> Dict[str, int]:
        """Encrypt every plaintext entry in place, then remove the old plaintext from the search index,
        the write-ahead log and free pages. Returns {"migrated": n, "remaining_plaintext": m}."""
        if self.crypto_provider is None or not self.passphrase:
            raise EncryptionRequiredError("migrate_plaintext needs a passphrase.")
        rows = self._conn.execute(
            "SELECT id, category, key, scope, content, is_encrypted, encrypted_envelope_json, tenant_sig "
            "FROM entities WHERE is_encrypted = 0"
        ).fetchall()
        refused = 0
        with self._write_tx() as cursor:
            for r in rows:
                try:
                    content = self._open_entry(r)  # never seal content that fails its signature check
                except EntryIntegrityError:
                    refused += 1
                    continue
                self._write_sealed(cursor, r, content, encrypt=True)
            if rows:
                self._owe_scrub(cursor)  # the old plaintext is erased by the scrub below, or by the next open
        self.scrub()
        return {"migrated": len(rows) - refused, "remaining_plaintext": self.encryption_status()["plaintext"]}

    def _sign(self, scope: str, category: str, key: str, content: str) -> str:
        if self._keyed:
            return sign_entry(self._signing_key, scope, category, key, content)
        return sign_tenant_payload(self._signing_key, scope, f"{category}:{key}", content)

    def _seal(
        self, scope: str, category: str, key: str, content: str, *, encrypt: bool
    ) -> Tuple[str, int, Optional[str], str]:
        """(stored content, is_encrypted, envelope JSON, signature) for an entry. Sealed content is bound
        to the entry's scope, category and key, and its plaintext column is left empty."""
        signature = self._sign(scope, category, key, content)
        if not encrypt:
            return content, 0, None, signature
        if self.crypto_provider is None or not self.passphrase:
            raise EncryptionRequiredError("Sealing an entry needs a crypto provider and a passphrase.")
        envelope = self.crypto_provider.encrypt(
            content.encode("utf-8"), self.passphrase, aad=entry_aad(scope, category, key)
        )
        return "", 1, envelope.model_copy(update={"binding": ENTRY_BINDING}).model_dump_json(), signature

    def _write_sealed(self, cursor: Any, r: Any, content: str, *, encrypt: bool) -> None:
        """Re-seal and re-sign stored row ``r`` (with id, scope, category and key) to hold ``content``."""
        stored, is_encrypted, envelope_json, signature = self._seal(
            r["scope"], r["category"], r["key"], content, encrypt=encrypt
        )
        cursor.execute(
            "UPDATE entities SET content = ?, is_encrypted = ?, encrypted_envelope_json = ?, tenant_sig = ? WHERE id = ?",
            (stored, is_encrypted, envelope_json, signature, r["id"]),
        )
        if self._search_index or self._term_index:
            self._index_entry(cursor, r["id"], r["category"], r["key"], content, r["scope"])

    #: Metadata an entry carries only because a person or the vault's own admission path established it;
    #: cleared when a row is adopted from a keyless file (R5-1), as a model-origin write never carries them.
    #: Kept for callers that enumerate it; :meth:`_demote_adopted_row` now drops the whole reserved set
    #: ``_put`` refuses from a payload (:data:`~kibisis.vault.RESERVED_METADATA_KEYS`), which covers these.
    _TRUST_METADATA_KEYS: Tuple[str, ...] = (
        "human_reviews", "attestations", "verification_pending", "act_class_capped_from",
        "trust_inherited_from", "last_verified_at",
    )

    #: Supersession facts the vault derives on its own write path (K-R2) and never takes from a payload:
    #: the metadata mirrors of the ``supersedes``/``superseded_by`` columns and a revival note.
    _SUPERSESSION_METADATA_KEYS: Tuple[str, ...] = (
        "supersedes", "superseded_by", "revived_from", "supersession_approved_by", "quorum_at_verification",
        "trust_capped_from",
    )

    def _demote_adopted_row(self, cursor: Any, entity_id: int) -> None:
        """Store an entry adopted from a keyless file exactly as a model-origin ``put`` would store it
        (R5-1, R6-2). Nothing in a keyless file vouches for anything, so the row is re-derived the way
        ``_put`` derives an agent write: ``epistemic_state = candidate``, ``origin_class = agent``,
        ``act_class = inform``, the ``origin`` column ``model``; every key ``_put`` refuses from a
        payload (:data:`~kibisis.vault.RESERVED_METADATA_KEYS` and the ``lineage_*`` prefix) is
        dropped; every principal-only key (:data:`~kibisis.vault.PRINCIPAL_METADATA_KEYS`:
        ``author_id``, ``supersession``, ``proposed_supersedes``, ``slot``, ``last_verified_at``) is
        moved under ``agent_metadata`` as ``_put`` does for a non-principal write; the supersession
        facts the vault derives itself (:data:`_SUPERSESSION_METADATA_KEYS`, and the ``supersedes`` and
        ``superseded_by`` columns) are cleared. The stored state and origin are recorded in
        ``adopted_from_keyless_file`` as a label of what the file said, nothing more. A forged
        principal-class row therefore neither blocks an agent's later write (K-R1) nor outranks it, and
        a person's later verdict yields what a verdict on an agent's candidate yields."""
        from .vault import PRINCIPAL_METADATA_KEYS, _reserved_metadata_keys  # vault imports this module

        row = cursor.execute(
            "SELECT metadata_json, epistemic_state, origin, supersedes, superseded_by FROM entities WHERE id = ?",
            (entity_id,),
        ).fetchone()
        try:
            meta = json.loads(row["metadata_json"] or "{}")
        except (TypeError, ValueError):
            meta = {}
        if not isinstance(meta, dict):
            meta = {}
        stamp: Dict[str, Any] = {"at": time.time(), "stored_state": row["epistemic_state"], "stored_origin": row["origin"]}
        dropped = _reserved_metadata_keys(meta)  # the same set _put drops from a caller's payload
        for name in dropped:
            meta.pop(name, None)
        for name in self._SUPERSESSION_METADATA_KEYS:
            if name in meta:
                meta.pop(name)
                dropped.append(name)
        if row["supersedes"] or row["superseded_by"]:
            stamp["supersession_cleared"] = {"supersedes": row["supersedes"], "superseded_by": row["superseded_by"]}
        moved = sorted(k for k in meta if k in PRINCIPAL_METADATA_KEYS)
        if moved:
            agent_meta = meta.get("agent_metadata")
            agent_meta = dict(agent_meta) if isinstance(agent_meta, dict) else {}
            for k in moved:
                agent_meta[k] = meta.pop(k)
            meta["agent_metadata"] = agent_meta
        if dropped:
            stamp["dropped_metadata_keys"] = sorted(dropped)
        if moved:
            stamp["moved_under_agent_metadata"] = moved
        meta["origin_class"] = "agent"
        meta["act_class"] = "inform"
        meta["adopted_from_keyless_file"] = stamp
        cursor.execute(
            "UPDATE entities SET epistemic_state = ?, metadata_json = ?, origin = 'model', supersedes = NULL, "
            "superseded_by = NULL WHERE id = ?",
            (EpistemicState.CANDIDATE.value, json.dumps(meta, sort_keys=True), entity_id),
        )

    def keyless_adoption(self) -> Optional[Dict[str, Any]]:
        """What the latest ``migrate`` event says about rows adopted from a keyless file (R5-1):
        ``{"entries": n, "events": e, "at": timestamp, "sequence": s}`` when it adopted any, else
        None (``events`` is how many of the file's journal events were chained under the signed head
        on the file's word, R6-1). Shown by ``health`` and ``review list`` for as long as the event is
        the latest migration, since every adopted row is a candidate on nobody's word until a person
        reviews it. A read-only open with the opt-in (which demotes the rows in memory and writes
        nothing, R6-3) reports its in-memory adoption with ``sequence`` None.

        Raises :class:`VaultIntegrityError` when that event is marked redacted (see
        ``JOURNAL_PROTECTED_ACTIONS``): the notice is not dropped on the word of a column nothing signs."""
        view = getattr(self, "_keyless_adoption_view", None)
        if view:
            return dict(view)
        try:
            row = self._conn.execute(
                "SELECT sequence, timestamp, metadata_json FROM audit_journal WHERE action = 'migrate' "
                "ORDER BY sequence DESC LIMIT 1"
            ).fetchone()
        except Exception:  # no audit_journal table yet (sqlite3 or sqlcipher3 OperationalError)
            return None
        if row is None:
            return None
        # A file written before the ``redacted`` column existed and opened read-only has no such
        # column, and so no marked row: it is read as before.
        has_flag = any(c[1] == "redacted" for c in self._conn.execute("PRAGMA table_info(audit_journal)"))
        if has_flag and self._conn.execute(
            "SELECT COALESCE(redacted, 0) FROM audit_journal WHERE sequence = ?", (row["sequence"],)
        ).fetchone()[0]:
            # A blanked event would read as "nothing was adopted". The redaction API never blanks a
            # ``migrate`` event and the mark is not authenticated, so this is a changed file.
            raise VaultIntegrityError(
                f"{self.db_path}: journal row {int(row['sequence'])} of a protected action is marked redacted: "
                "the journal was changed outside kibisis"
            )
        try:
            meta = json.loads(row["metadata_json"] or "{}")
        except (TypeError, ValueError):
            return None
        adopted = meta.get("entries_adopted_from_keyless_vault") if isinstance(meta, dict) else None
        if not isinstance(adopted, int) or isinstance(adopted, bool) or adopted <= 0:
            return None
        events = meta.get("journal_events_adopted_from_keyless_vault")
        events = events if isinstance(events, int) and not isinstance(events, bool) and events >= 0 else 0
        return {"entries": adopted, "events": events, "at": float(row["timestamp"]), "sequence": int(row["sequence"])}

    def _open_entry(self, r: Any) -> str:
        """Content of a stored row, after its integrity checks.

        Raises :class:`EntryIntegrityError` when the row lacks a valid signature (a vault with a
        passphrase refuses unsigned rows) or its sealed content was not sealed for this entry, and a
        plain ``PermissionError`` when the row is sealed and this vault has no key.
        """
        scope, category, key = r["scope"], r["category"], r["key"]
        where = f"'{category}:{key}' [scope={scope}]"
        if r["is_encrypted"] == 1:
            if self.crypto_provider is None or not self.passphrase:
                raise PermissionError("Entity is encrypted, but vault has no crypto provider or passphrase configured.")
            try:
                envelope = EncryptedEnvelope.model_validate_json(r["encrypted_envelope_json"] or "")
            except ValueError as exc:
                raise EntryIntegrityError(f"Integrity check failed: {where} has no readable sealed content") from exc
            if envelope.binding != ENTRY_BINDING:
                raise EntryIntegrityError(f"Integrity check failed: the sealed content of {where} is not bound to it")
            try:
                content = self.crypto_provider.decrypt(
                    envelope, self.passphrase, aad=entry_aad(scope, category, key)
                ).decode("utf-8")
            except Exception as exc:
                raise EntryIntegrityError(
                    f"Integrity check failed: the sealed content of {where} was not sealed for it, or is damaged"
                ) from exc
        else:
            content = r["content"]
        signature = r["tenant_sig"]
        if self._keyed:
            if not verify_entry(self._signing_key, scope, category, key, content, signature):
                problem = "has no signature" if not signature else "has an invalid signature"
                raise EntryIntegrityError(f"Integrity check failed: {where} {problem}")
        elif signature and not verify_tenant_payload(self._signing_key, scope, f"{category}:{key}", content, signature):
            raise EntryIntegrityError(f"Integrity check failed: {where} has an invalid signature")
        return content

    def _readable_content(self, r: Any) -> Optional[str]:
        """Content for search and listing: None when the row fails its integrity check (leave it out),
        "[ENCRYPTED]" when it is sealed and this vault has no key to open it.

        A row left out is never silent: it is logged at WARNING with its category and key, counted in
        :attr:`integrity_failures`, and under ``strict=True`` the :class:`EntryIntegrityError` is raised
        instead of the row being dropped.
        """
        try:
            return self._open_entry(r)
        except EntryIntegrityError as exc:
            self._note_integrity_failure(r, exc)
            if self.strict:
                raise
            return None
        except PermissionError:
            return "[ENCRYPTED]"

    def _note_integrity_failure(self, r: Any, exc: BaseException) -> None:
        """Record a row that a read refused (see :attr:`integrity_failures`)."""
        with self._op_lock:
            failures = self.integrity_failures
            failures["count"] += 1
            recent = failures["recent"]
            recent.append((r["category"], r["key"]))
            del recent[:-10]
        logger.warning(
            "%s: entry '%s:%s' [scope=%s] left out of the results: %s",
            self.db_path, r["category"], r["key"], r["scope"], exc,
        )

    def _open_legacy(self, r: Any) -> str:
        """Content of a row as integrity format 1 stored it (sealed without binding). Upgrade use only."""
        if r["is_encrypted"] != 1:
            return r["content"]
        envelope = EncryptedEnvelope.model_validate_json(r["encrypted_envelope_json"] or "")
        aad = entry_aad(r["scope"], r["category"], r["key"]) if envelope.binding == ENTRY_BINDING else None
        if self.crypto_provider is None or not self.passphrase:
            raise EncryptionRequiredError("Opening a sealed entry needs a crypto provider and a passphrase.")
        return self.crypto_provider.decrypt(envelope, self.passphrase, aad=aad).decode("utf-8")

    def _digests(self, value: str) -> Tuple[str, str]:
        """(exact, canonical) digests of a value as this vault stores them: keyed when it has a passphrase."""
        return self._stored_digests(*value_digests(value))

    def _digest_key_id(self) -> Optional[str]:
        """Short public identifier of the digest key, so snapshot digests can be matched to their vault."""
        if self._digest_key is None:
            return None
        return hmac.new(self._digest_key, b"kibisis digest key id", hashlib.sha256).hexdigest()[:16]

    def stored_digest(self, sha256_hex: str) -> str:
        """The form in which this vault stores a value's SHA-256 hex digest in its journal and tombstones:
        keyed when the vault has a passphrase, unchanged otherwise."""
        return keyed_value_digest(self._digest_key, sha256_hex) if self._digest_key is not None else sha256_hex

    def _stored_digests(self, exact: str, canonical: str) -> Tuple[str, str]:
        return self.stored_digest(exact), self.stored_digest(canonical)

    def _seal_digests(self, scope: str, category: str, key: str, exact: str, canonical: str) -> Optional[str]:
        """A tombstone's plain digests, sealed and bound to the tombstone, so a snapshot can carry them to
        another vault with the same passphrase. None in a vault without a passphrase."""
        if not self._keyed or self.crypto_provider is None or not self.passphrase:
            return None
        envelope = self.crypto_provider.encrypt(
            json.dumps([exact, canonical]).encode("utf-8"), self.passphrase, aad=tombstone_aad(scope, category, key)
        )
        return envelope.model_copy(update={"binding": TOMBSTONE_BINDING}).model_dump_json()

    def _unseal_digests(self, scope: str, category: str, key: str, sealed: str) -> Optional[Tuple[str, str]]:
        """Plain digests of a sealed tombstone (this vault's, or another's with the same passphrase), or None.

        A tombstone carried in by a snapshot was sealed under the other vault's salt: that is the one
        place an envelope's own salt is honoured (:meth:`AESGCMCryptoEnvelopeProvider.decrypt_foreign`).
        """
        if self.crypto_provider is None or not self.passphrase:
            return None
        try:
            envelope = EncryptedEnvelope.model_validate_json(sealed)
            aad = tombstone_aad(scope, category, key)
            opener = getattr(self.crypto_provider, "decrypt_foreign", None)
            if opener is None:
                plain = self.crypto_provider.decrypt(envelope, self.passphrase, aad=aad)
            else:
                plain = opener(envelope, self.passphrase, aad=aad)
            exact, canonical = json.loads(plain)
            return str(exact), str(canonical)
        except Exception:
            return None

    def _drop_keyless_policy_records(self, cursor: Any) -> List[str]:
        """In the adoption transaction of a salt-less file (R7-3): drop the ``vault_meta`` policy records
        the file carries, since nobody signed them, exactly as the legacy-MAC re-sign drops them
        (``_drop_untrusted_stored_quorum``). A planted ``verification_quorum`` would otherwise be
        MAC-signed by this open as the vault's stored policy (above the default: every later plain open
        refused until the operator matches it; below it: adopted as a one-account quorum by the open the
        refusal suggests); a planted ``quorum_dropped_from`` would become a floor; a planted
        ``journal_high_water`` would refuse every append (R7-4). Each is logged at WARNING with its
        value. The person loses nothing: the next verdict run under their ``KIBISIS_VERIFICATION_QUORUM``
        pins the quorum under the full-set MAC, and the head this adoption signs sets the mark.

        ``redaction_pubkey_pin`` is dropped the same way unless a stored redaction record carries a
        signature that verifies under it: a pin no record was signed with would lock the redaction of
        older journal rows behind a key the person never had. Returns the names dropped."""
        dropped: List[str] = []
        names = ["verification_quorum", "quorum_dropped_from", "journal_high_water"]
        if self._meta(REDACTION_PUBKEY_META) is not None and not self._redaction_pin_vouched_for(cursor):
            names.append(REDACTION_PUBKEY_META)
        for name in names:
            planted = self._meta(name)
            if planted is None:
                continue
            logger.warning(
                "%s: vault_meta.%s = %r came from a file with no salt, which nobody signed: dropped before the "
                "adoption is signed",
                self.db_path, name, planted,
            )
            cursor.execute("DELETE FROM vault_meta WHERE key = ?", (name,))
            dropped.append(name)
        # Rows under a key that is not text (#56) are read by nothing, and the keyed vault this adoption
        # makes is refused while it holds one (_check_vault_meta). The adoption report names them
        # (it was read before this runs); they are not carried into the keyed vault.
        unread = cursor.execute("SELECT key, typeof(key) FROM vault_meta WHERE typeof(key) != 'text'").fetchall()
        if unread:
            logger.warning(
                "%s: %d vault_meta row(s) stored under a key that is not text (%s) came from a file with no salt: "
                "dropped before the adoption is signed",
                self.db_path, len(unread), ", ".join(f"{r[0]!r} ({r[1]})" for r in unread),
            )
            cursor.execute("DELETE FROM vault_meta WHERE typeof(key) != 'text'")
        self.quorum_dropped_from = None
        return dropped

    def _key_check_value(self) -> str:
        return hmac.new(self._signing_key, b"kibisis key check v2", hashlib.sha256).hexdigest()

    #: What a Kibisis 0.1.0a5 file never has (checked against ``tests/fixtures/vault-0.1.0a5-fallback.sqlite``,
    #: whose ``vault_meta`` holds ``kdf_salt`` alone): tables, columns and ``vault_meta`` keys that only
    #: integrity format 2 and later, or the schema upgrade of a later release, write.
    _A5_FOREIGN_TABLES: Tuple[str, ...] = ("audit_head",)
    _A5_FOREIGN_COLUMNS: Tuple[Tuple[str, str], ...] = (("audit_journal", "format"), ("rejected_value_tombstones", "tombstone_mac"))
    _A5_FOREIGN_META: Tuple[str, ...] = (
        "key_check", "meta_mac", "journal_format_floor", "journal_anchored", "journal_high_water", "verification_quorum",
        "quorum_dropped_from", "term_index_format", "search_index_format",
    )

    def _refuse_unless_genuine_a5(self, passphrase: str) -> Optional[Tuple[bytes, Tuple[bytes, bytes, bytes]]]:
        """The one discriminator between a genuine Kibisis 0.1.0a5 file and a keyed (integrity format 2+)
        file reset to look like one, run on the plain file BEFORE ``_init_schema`` adds what a later
        release's schema has. It applies to a file whose ``vault_meta`` carries ``kdf_salt`` but no
        ``key_check`` and claims integrity format below 2: that is what a5 wrote, and also what a file
        writer (r/w on the plain SQLite file, no passphrase) leaves after deleting the key check, meta
        MAC and integrity format, blanking the signatures and re-chaining the journal headless in
        format 1 (R2-B1, R3-AB2, R4-1), hoping to re-enter the format 1 migration, which authenticates
        nothing but the entries it opens and then signs whatever it finds. Only a file that is provably
        an a5 file is let into that migration; any failure is a :class:`VaultIntegrityError` that names
        every witness found, and nothing is written. Returns ``(salt, derived keys)`` when the file
        passed (so the open need not derive them again), or None when the file is not a candidate (no
        ``vault_meta``, no salt, or a key check present: the ordinary checks in ``_upgrade_integrity``
        decide those).

        Witnesses, each enough on its own, and why:

        * table ``audit_head`` exists: the signed journal head arrived after a5 (the migration would
          otherwise sign a headless chain; a headless format 1 chain has no keyed element at all);
        * column ``audit_journal.format``: the journal format label arrived with integrity format 2+;
        * column ``rejected_value_tombstones.tombstone_mac``: tombstone MACs are integrity format 3;
        * ``vault_meta`` ``key_check``, ``meta_mac``, ``journal_format_floor``, ``journal_anchored`` or
          ``verification_quorum`` (:data:`_A5_FOREIGN_META`), or ``integrity_format`` of 2 or more:
          a5's ``vault_meta`` holds the salt alone;
        * an entity row with ``is_encrypted != 1``: a5 sealed every entry of a vault with a passphrase
          (the fixture: 6 of 6), so a plaintext row in a keyed format 1 file was edited (the R3-AB2
          flip, or R4-1's flip plus a blanked envelope);
        * an entity row whose envelope is NULL, empty or does not parse: no sealed content to
          authenticate the row with (R4-1);
        * an envelope carrying the format 2 binding (``ENTRY_BINDING``): a5 never wrote it, and it is
          inside the ciphertext's authenticated data, so it cannot be removed without the key; an
          envelope whose binding string was scrubbed from the text still opens only under that
          associated data (``entry_aad``), and is counted the same way;
        * a sealed envelope that does not open under the passphrase-derived key the way a5 sealed it
          (no binding): every a5 row is its own proof of the passphrase. When no sealed row opens at
          all the passphrase is wrong (or every envelope was replaced): ``ValueError`` ("Failed to
          authenticate ..."), the same refusal as for any wrong passphrase;
        * the entity table is empty while the journal holds any event or the tombstone table any row:
          a5 wrote tombstone rows with plain digests and journal events under any author, and a
          migration of an empty table would MAC-sign the tombstones and chain the events into a
          signed head on nobody's word (R5-2). An a5 file with no entries has nothing to lose.

        What is left to a file writer on this (salt-present) door is the reset that satisfies all of
        these: a headless journal with no event, no tombstone row and no entry, which is an empty
        vault; it is admitted, and its migration writes a ``migrate`` event that tells it from a vault
        created fresh (SECURITY.md). The ``tenant_sig`` column is not a witness: the fixture holds an
        a5 row without one.

        This discriminator does not see the second door. A file whose ``vault_meta`` was deleted whole
        (salt included) is not a candidate here: it reads as a vault that never had a passphrase, and
        the format 1 migration adopts its plaintext rows. That door is guarded separately by
        :meth:`_refuse_unadopted_keyless_rows` (also run before ``_init_schema``): a keyless file with
        rows is refused unless the open passed ``adopt_keyless=True``, every adopted row becomes a
        ``candidate`` with its attestations reset, a tombstone row refuses the open, and the
        ``migrate`` event's ``entries_adopted_from_keyless_vault`` is surfaced by ``health`` and
        ``review list``. Sealed rows without a salt are refused by
        :meth:`_refuse_keyed_records_without_salt` before anything is written (R5-3).
        """
        from .crypto import AESGCMCryptoEnvelopeProvider, derive_vault_keys

        conn = self._conn
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()}
        if "vault_meta" not in tables:
            return None
        meta = {r[0]: r[1] for r in conn.execute("SELECT key, value FROM vault_meta").fetchall()}
        if meta.get("kdf_salt") is None or meta.get("key_check") is not None:
            return None
        salt = bytes(meta["kdf_salt"])
        found: List[str] = []
        try:
            stored_format = int(meta.get("integrity_format") or 0)
        except (TypeError, ValueError):
            stored_format = 0
        if stored_format >= 2:
            found.append(f"vault_meta.integrity_format = {stored_format}")
        for table in self._A5_FOREIGN_TABLES:
            if table in tables:
                found.append(f"a table {table}")
        for table, column in self._A5_FOREIGN_COLUMNS:
            if table in tables and column in {r[1] for r in conn.execute(f"PRAGMA table_info({table})").fetchall()}:
                found.append(f"a column {table}.{column}")
        for name in self._A5_FOREIGN_META:
            if meta.get(name) is not None:
                found.append(f"vault_meta.{name}")
        rows = (
            conn.execute(
                "SELECT category, key, scope, is_encrypted, encrypted_envelope_json FROM entities ORDER BY id"
            ).fetchall()
            if "entities" in tables
            else []
        )
        plaintext = bound = unparsable = 0
        openable: List[Tuple[Any, EncryptedEnvelope]] = []
        for r in rows:
            if r["is_encrypted"] != 1:
                plaintext += 1
            try:
                envelope = EncryptedEnvelope.model_validate_json(r["encrypted_envelope_json"] or "")
            except Exception:
                unparsable += int(r["is_encrypted"] == 1)  # a plaintext row is counted once, above
                continue
            if envelope.binding == ENTRY_BINDING:
                bound += 1
            else:
                openable.append((r, envelope))
        if plaintext:
            found.append(f"{plaintext} of {len(rows)} entries marked plaintext (is_encrypted != 1)")
        if unparsable:
            found.append(f"{unparsable} of {len(rows)} entries whose sealed envelope is missing or malformed")
        if bound:
            found.append(f"{bound} of {len(rows)} entries sealed with its binding (an integrity format 2 seal)")
        provider = AESGCMCryptoEnvelopeProvider(salt=salt, require_fips=self._require_fips)
        opened = 0
        closed: List[str] = []
        rebound = 0
        for r, envelope in openable:
            try:
                provider.decrypt(envelope, passphrase, aad=None)
                opened += 1
                continue
            except Exception:
                pass
            try:
                # The binding string was scrubbed from the envelope text but the ciphertext still carries the
                # format 2 associated data: the seal itself is the witness.
                provider.decrypt(envelope, passphrase, aad=entry_aad(r["scope"], r["category"], r["key"]))
                rebound += 1
            except Exception:
                closed.append(f"{r['category']}:{r['key']} [scope={r['scope']}]")
        if rebound:
            found.append(f"{rebound} of {len(rows)} entries whose seal opens only under its binding (an integrity format 2 seal)")
        if closed and not opened and not found:
            # Nothing else is wrong with the file and no sealed row opens: the passphrase is wrong (or every
            # envelope was replaced, which the right passphrase cannot tell apart); refused as a wrong passphrase.
            raise ValueError("Failed to authenticate or decrypt vault database with provided passphrase")
        if closed:
            found.append(
                f"{len(closed)} of {len(rows)} sealed entries that do not open under the passphrase, first {closed[0]}"
            )
        if not rows:
            # "An empty vault" means empty (R5-2): no tombstone row (it would be MAC-signed) and no journal
            # event (it would be chained into a signed head) on top of no entry.
            if "rejected_value_tombstones" in tables:
                n_tombstones = conn.execute("SELECT count(*) FROM rejected_value_tombstones").fetchone()[0]
                if n_tombstones:
                    found.append(f"an entity table that is empty beside {n_tombstones} tombstone rows")
            if "audit_journal" in tables:
                n_events = conn.execute("SELECT count(*) FROM audit_journal").fetchone()[0]
                if n_events:
                    first = conn.execute(
                        "SELECT action, category, key, scope FROM audit_journal ORDER BY sequence ASC LIMIT 1"
                    ).fetchone()
                    found.append(
                        f"an entity table that is empty beside a journal of {n_events} events, first "
                        f"'{first['action']}' on '{first['category']}:{first['key']}' [scope={first['scope']}]"
                    )
        if found:
            raise VaultIntegrityError(
                f"{self.db_path}: the vault is keyed (kdf_salt present) but has no key check, and it is not a "
                f"0.1.0a5 file: it holds {'; '.join(found)}. Only a genuine 0.1.0a5 file is migrated; the "
                "integrity records were removed. Refusing to migrate; restore the records before opening."
            )
        return salt, derive_vault_keys(
            passphrase, salt, scheme=self._subkey_scheme(), require_fips=self._require_fips
        )

    def _upgrade_integrity(self) -> None:
        """Check the passphrase, then bring an older vault up to INTEGRITY_FORMAT, then check the records.

        Order matters. The key check (``vault_meta.key_check``) is compared first, before any migration
        writes, so a wrong passphrase can never re-key a vault; a keyed vault without a key check is
        refused (:class:`VaultIntegrityError`): one that reports integrity format 2 or higher outright,
        and one that reports format 1 but carries a ``kdf_salt`` unless the one a5 discriminator
        (:meth:`_refuse_unless_genuine_a5`, run on the plain file before ``_init_schema``) proved it
        is a genuine 0.1.0a5 file. A vault at format 1 is
        migrated to 2 (:meth:`_migrate_integrity`; it authenticates through the entries it opens and
        refuses when its journal does not verify), then any vault below 3 is brought to 3
        (:meth:`_upgrade_to_format_3`). A vault already at format 3 must carry a meta MAC that verifies.
        Finally every tombstone row's MAC is checked and the journal's tombstone events are reconciled
        with the rows (:meth:`_check_tombstones`).
        """
        stored_format = self._integrity_format_record()
        stored = self._meta("key_check")
        if stored is not None:
            if not hmac.compare_digest(str(stored), self._key_check_value()):
                raise ValueError("Failed to authenticate or decrypt vault database with provided passphrase")
        elif stored_format >= 2:
            raise VaultIntegrityError(
                f"{self.db_path}: the vault is keyed (integrity format {stored_format}) but has no key check; "
                "refusing to open"
            )
        elif self._was_keyed:
            # A salt with no key check and a format 1 claim: a 0.1.0a5 vault looks like this, and so does a
            # keyed vault whose key check, meta MAC and integrity format were all removed to re-enter the
            # format 1 migration (which would re-sign whatever the editor left). The one discriminator,
            # ``_refuse_unless_genuine_a5``, ran on the plain file before ``_init_schema`` and refused
            # anything that is not provably an a5 file; it must have run for the migration to be allowed.
            if not getattr(self, "_a5_checked", False):
                raise VaultIntegrityError(
                    f"{self.db_path}: the vault is keyed (kdf_salt present) but has no key check, and it was not "
                    "checked as a 0.1.0a5 file before the schema upgrade; refusing to migrate."
                )
        if stored_format < 2 and (stored is not None or self._meta("meta_mac") is not None):
            # Format 1 wrote neither record. A vault that carries one while claiming format 1 had its
            # integrity_format edited down; migrating it would re-sign under the editor's story.
            raise VaultIntegrityError(
                f"{self.db_path}: vault_meta.integrity_format says {stored_format} but the vault carries a key "
                "check or meta MAC, which only integrity format 2 and later write; the integrity record was "
                "edited. Refusing to migrate; restore the record before opening."
            )
        if stored_format < 2:
            self.integrity_upgrade = self._migrate_integrity()
            stored_format = self._integrity_format_record()
        if stored_format < INTEGRITY_FORMAT:
            self._upgrade_to_format_3()
        else:
            self._verify_meta_mac()
        self._integrity_format = INTEGRITY_FORMAT
        self._journal_anchored = bool(int(self._meta("journal_anchored") or 0))
        self._ensure_journal_high_water()
        self._check_tombstones()

    def _ensure_journal_high_water(self) -> None:
        """A keyed vault whose meta MAC does not yet bind a journal high-water mark (written before
        R7-4, or just re-signed from the legacy key set, which never covered one) gets it from the
        signed head at this writable open: the head is the last sequence anybody signed, so the mark
        can only ever be that or higher from now on. Only runs when the head verifies and names the
        last row (``verify_audit_chain``); a journal that fails is left as it is, for the caller to see
        through ``verify_audit_chain`` and for every append to refuse (``_refuse_discontinued_journal``)."""
        if not self._keyed or getattr(self, "read_only", False) or self._journal_high_water() is not None:
            return
        head = self._conn.execute("SELECT sequence FROM audit_head WHERE id = 1").fetchone()
        if head is None or not self.verify_audit_chain():
            return
        with self._write_tx() as cursor:
            self._raise_journal_high_water(cursor, int(head["sequence"]))

    # --- vault_meta MAC (integrity format 3) ------------------------------------------------------------

    #: The shape of every ``vault_meta`` key the library writes. A text key of another shape (upper
    #: case, a trailing NUL or space) is read by nothing and is reported as a stray row.
    _META_KEY_SHAPE = re.compile(r"[a-z0-9_]+")

    def _check_vault_meta(self) -> None:
        """Refuse a keyed vault whose ``vault_meta`` is not the table the library writes (#56).

        The meta MAC covers values looked up by text key. It says nothing about the table itself, so
        each of these left the MAC valid and changed what the vault did:

        - the table recreated without its PRIMARY KEY: every ``INSERT OR REPLACE`` then added a row and
          every read took the oldest one, so the signed journal high-water mark stopped moving;
        - a row stored under a BLOB or NULL key: no text lookup and no uniqueness rule sees it as the
          key it spells;
        - a NULL value, which every reader takes for "no such record";
        - a ``vault_id`` that is not the text of a UUID: the value is an identity and is never built
          from another storage class.

        Each is a :class:`VaultIntegrityError`. Rows under a text key the library never writes (an
        upper-case name, a trailing NUL or space) are read by nothing; they are listed in
        ``vault_meta_stray_keys`` and logged at WARNING, so they are reported instead of ignored.

        Only a file that holds a ``kdf_salt`` is judged here. A file without one is not a keyed vault
        yet: the keyless door refuses or adopts it and names its ``vault_meta`` rows, and the adoption
        drops the rows under a key that is not text. A vault opened with no passphrase has no MAC and
        nothing in its ``vault_meta`` is signed, so there is nothing to hold the table against.

        Runs on the file as it is, before ``_init_schema``, so a refused file is not written to."""
        self.vault_meta_stray_keys = []
        if not self._table_exists("vault_meta"):
            return
        rows = self._conn.execute("SELECT key, typeof(key), typeof(value), value FROM vault_meta").fetchall()
        if not any(r[0] == "kdf_salt" and r[1] == "text" and r[2] != "null" for r in rows):
            return
        columns = self._conn.execute("PRAGMA table_info(vault_meta)").fetchall()
        primary = [r[1] for r in columns if r[5]]
        if primary != ["key"]:
            raise VaultIntegrityError(
                f"{self.db_path}: vault_meta has no PRIMARY KEY on its key column (the table was recreated); "
                "without it a record can be stored twice and the older one is read. Refusing to open; restore "
                "the table before opening."
            )
        not_text = [f"{r[0]!r} ({r[1]})" for r in rows if r[1] != "text"]
        if not_text:
            raise VaultIntegrityError(
                f"{self.db_path}: vault_meta holds {len(not_text)} row(s) under a key that is not text: "
                f"{', '.join(not_text)}; the library stores every key as text. Refusing to open; remove the "
                "row(s) before opening."
            )
        without_value = [str(r[0]) for r in rows if r[2] == "null"]
        if without_value:
            raise VaultIntegrityError(
                f"{self.db_path}: vault_meta holds a NULL value under {', '.join(repr(k) for k in without_value)}; "
                "the library never stores one. Refusing to open; restore the record(s) before opening."
            )
        for key, _key_type, value_type, value in rows:
            if key != "vault_id":
                continue
            try:
                canonical = value_type == "text" and str(uuid.UUID(value)) == value
            except (ValueError, AttributeError, TypeError):
                canonical = False
            if not canonical:
                raise VaultIntegrityError(
                    f"{self.db_path}: vault_meta.vault_id is not the text of a UUID (stored as {value_type}); the "
                    "vault's identity is never read from anything else. Refusing to open; restore the record "
                    "before opening."
                )
        stray = sorted(repr(r[0]) for r in rows if not self._META_KEY_SHAPE.fullmatch(r[0]))
        if stray:
            self.vault_meta_stray_keys = stray
            logger.warning(
                "%s: vault_meta holds %d row(s) under a key the library never writes (%s); nothing reads them. "
                "Remove them, or find out what wrote them",
                self.db_path, len(stray), ", ".join(stray),
            )

    def _meta_rows(self, names: Tuple[str, ...]) -> Dict[str, Any]:
        """The values stored under ``names`` (None where there is no row), read in ONE statement.

        Read one by one, the values could come from two states of the file: another process commits a
        bound value and the MAC over it together (every journal append moves the high-water mark), and
        a check that read the MAC before that commit and a value after it failed for a vault nobody
        edited (#57)."""
        marks = ", ".join("?" for _ in names)
        found: Dict[str, Any] = {}
        for row in self._conn.execute(f"SELECT key, value FROM vault_meta WHERE key IN ({marks})", tuple(names)):
            found.setdefault(row[0], row[1])  # the first row, as _meta reads it
        return {name: found.get(name) for name in names}

    def _meta_mac_fields(self) -> Dict[str, Any]:
        return self._meta_rows(VAULT_META_BOUND_KEYS + VAULT_META_BOUND_OPTIONAL)

    def _ensure_vault_id(self) -> None:
        """Give a keyed vault its ``vault_id`` at the first writable open, with the meta MAC over it in
        the same transaction.

        The id used to be made the first time ``vault.vault_id`` was read (in practice at the first
        merge). Until then a raw copy of the file had no id either, each copy made up its own, and the
        "same vault" refusal of a merge did not fire. Assigned here, every copy taken after the first
        open carries the id.

        Not done for a vault opened without a passphrase: it has no MAC to bind the id, and a
        ``vault_meta`` row in a file with no salt makes the first open with a passphrase ask for
        ``adopt_keyless``. Such a vault keeps getting its id when the property is first read."""
        if not self._keyed or getattr(self, "read_only", False) or self._meta("vault_id") is not None:
            return
        with self._write_tx() as cursor:
            if self._meta("vault_id") is not None:
                return  # another process assigned it first
            self._set_meta(cursor, "vault_id", str(uuid.uuid4()))
            self._write_meta_mac(cursor)

    def _drop_unsigned_vault_id(self, cursor: Any) -> None:
        """Drop a ``vault_id`` found beside a legacy meta MAC, before the re-sign.

        The legacy set never covered ``vault_id``, and any copy of a vault's old legacy MAC stays
        valid over the legacy set. Re-signing the stored id would turn a value the file's writer chose
        into the vault's signed identity (the id peers keep their baselines and cursors under). The
        row is dropped instead, as a stored quorum is, and ``_ensure_vault_id`` gives the vault a new
        id under the full-set MAC. A vault that really carries a legacy MAC has no ``vault_id``: the
        id was only ever written together with a full-set MAC.

        ``journal_high_water`` is NOT handled here: it is still re-signed as stored, so a legacy MAC
        put back over a lowered mark is accepted (SIDE-03, second half, open)."""
        if self._meta("vault_id") is None:
            return
        logger.warning(
            "%s: the meta MAC predates the vault_id, so the stored vault_id is not covered by it: dropped, and "
            "the vault gets a new one. Peers that merged with this vault see it as a new vault",
            self.db_path,
        )
        cursor.execute("DELETE FROM vault_meta WHERE key = 'vault_id'")

    def _write_meta_mac(self, cursor: Any) -> None:
        """Sign the bound ``vault_meta`` values as they stand now; every change to one of them ends here.
        Nothing is written for a vault without a passphrase: it has no secret to sign with."""
        if not self._keyed:
            return
        self._set_meta(cursor, "meta_mac", vault_meta_mac(self._signing_key, self._meta_mac_fields()))

    def _verify_meta_mac(self) -> None:
        """Refuse a keyed vault whose meta MAC is missing or does not cover the stored values.

        A MAC written before ``verification_quorum`` was one of the bound values (the legacy set,
        :data:`VAULT_META_BOUND_KEYS_V1`) is accepted once, logged at WARNING, and replaced by one over
        the full set when the vault is open writable; a read-only open accepts it as it is. Such a MAC
        never covered the stored quorum, and any pre-upgrade copy of it stays valid over the legacy set,
        so no stored quorum is trusted while it holds, whatever its value (R3-AB4, R4-2): it is ignored
        (``_stored_quorum``, which logs the value) and dropped before the re-sign
        (``_drop_untrusted_stored_quorum``), so the new MAC never signs a value nobody signed. The
        person loses nothing: the next review verdict run under their ``KIBISIS_VERIFICATION_QUORUM``
        pins it again, under the full-set MAC.
        """
        # The MAC and the values it covers in one statement: see _meta_rows.
        fields = self._meta_rows(VAULT_META_BOUND_KEYS + VAULT_META_BOUND_OPTIONAL + ("meta_mac",))
        stored = fields.pop("meta_mac")
        if stored is None:
            raise VaultIntegrityError(f"{self.db_path}: the vault's meta MAC is missing; refusing to open")
        if hmac.compare_digest(str(stored), vault_meta_mac(self._signing_key, fields)):
            return
        if hmac.compare_digest(str(stored), vault_meta_mac(self._signing_key, fields, VAULT_META_BOUND_KEYS_V1)):
            self._meta_mac_legacy = True
            self._refuse_cosigning_under_legacy_mac()
            if getattr(self, "read_only", False):
                logger.warning(
                    "%s: the meta MAC predates the bound verification quorum, so the stored quorum is not covered "
                    "by it; re-signed at the next writable open",
                    self.db_path,
                )
                return
            logger.warning(
                "%s: the meta MAC predates the bound verification quorum; a stored quorum is not covered by it and "
                "is dropped, and the MAC is re-signed over the full set",
                self.db_path,
            )
            with self._write_tx() as cursor:
                self._drop_untrusted_stored_quorum(cursor)
                self._drop_unsigned_vault_id(cursor)
                self._write_meta_mac(cursor)
            self._meta_mac_legacy = False  # what is stored now is what the new MAC covers
            return
        raise VaultIntegrityError(
            f"{self.db_path}: the vault's meta MAC does not cover its integrity records (integrity format, "
            "salt, key check, journal floor, term index format or verification quorum were changed); refusing to open"
        )

    def _refuse_cosigning_under_legacy_mac(self) -> None:
        """Refuse a vault that holds a pinned redaction key or a co-signed redaction record under a
        meta MAC over the legacy key set.

        The legacy set never covered ``redaction_pubkey_pin``, and a copy of a vault's old legacy MAC
        stays valid for as long as the six legacy values do. Re-signing would bind whatever pin the
        file holds now, or its absence, so a file writer could remove the co-signing rule or point
        it at another key. The stored quorum and ``vault_id`` are dropped in that position; a pin
        cannot be dropped, because the records signed under it would then verify without it. A
        vault that really carries a legacy MAC has neither a pin nor a signed record: both were only
        ever written together with a full-set MAC.
        """
        pinned = self._meta(REDACTION_PUBKEY_META) is not None
        signed = False
        if self._table_exists("audit_redactions"):
            signed = self._conn.execute(
                "SELECT 1 FROM audit_redactions WHERE signature IS NOT NULL OR sig_scheme IS NOT NULL LIMIT 1"
            ).fetchone() is not None
        if pinned or signed:
            raise VaultIntegrityError(
                f"{self.db_path}: the vault's meta MAC is of the older form, which does not cover the redaction "
                "co-signing key, yet the vault holds a pinned key or co-signed redaction records; refusing to open"
            )

    def _upgrade_to_format_3(self) -> None:
        """Bring a format 2 vault (or a vault just migrated to 2) to format 3, in one transaction.

        The journal must verify first, under the rule it was written with (a journal from before
        0.1.0a10 may have no head); a journal that fails is refused, never re-signed. A journal that
        verified but has no head gets one for its last row, since from now on the head is demanded.
        Every tombstone row then gets its MAC, the journal's format floor is pinned at the lowest
        format the journal holds (3 for a journal with no legacy rows), the journal is marked anchored
        if it holds a row, and the meta MAC is written. The passphrase was checked before this runs.
        An empty vault reports nothing (``integrity_upgrade`` stays None); one with data adds
        ``tombstones_signed`` and ``journal_format_floor`` to the report.
        """
        with self._write_tx() as cursor:
            if self._integrity_format_record() >= INTEGRITY_FORMAT:
                self._verify_meta_mac()
                return  # another process upgraded it first
            if not self.verify_audit_chain():
                raise VaultIntegrityError(
                    f"{self.db_path}: the audit journal does not verify ({self.last_chain_error}); refusing to "
                    "upgrade it to integrity format 3. Verify the journal and repair it before opening."
                )
            signed = 0
            for t in cursor.execute(
                "SELECT id, category, key, scope, value_sha256, canonical_sha256, origin_class FROM rejected_value_tombstones"
            ).fetchall():
                cursor.execute(
                    "UPDATE rejected_value_tombstones SET tombstone_mac = ? WHERE id = ?",
                    (self._tombstone_mac(t["scope"], t["category"], t["key"], t["value_sha256"], t["canonical_sha256"],
                                         t["origin_class"] or "principal"),
                     t["id"]),
                )
                signed += 1
            lowest = cursor.execute("SELECT MIN(format), COUNT(*) FROM audit_journal").fetchone()
            floor = int(lowest[0]) if lowest[0] is not None else JOURNAL_FORMAT
            if lowest[1]:
                last = cursor.execute(
                    "SELECT sequence, event_hash FROM audit_journal ORDER BY sequence DESC LIMIT 1"
                ).fetchone()
                if cursor.execute("SELECT 1 FROM audit_head WHERE id = 1").fetchone() is None:
                    self._write_audit_head(cursor, last["sequence"], last["event_hash"])
                # The journal verified up to its last row: that is the high-water mark the MAC below binds (R7-4).
                self._set_meta(cursor, "journal_high_water", int(last["sequence"]))
            self._set_meta(cursor, "journal_format_floor", floor)
            self._set_meta(cursor, "journal_anchored", 1 if lowest[1] else 0)
            self._set_meta(cursor, "integrity_format", INTEGRITY_FORMAT)
            self._set_meta(cursor, "key_check", self._key_check_value())
            self._write_meta_mac(cursor)
        if not (signed or lowest[1]):
            return
        if self.integrity_upgrade is None:
            self.integrity_upgrade = {}
        self.integrity_upgrade["tombstones_signed"] = signed
        self.integrity_upgrade["journal_format_floor"] = floor

    # --- tombstone MACs ------------------------------------------------------------------------------

    def _tombstone_mac(
        self, scope: str, category: str, key: str, value_sha256: str, canonical_sha256: str,
        origin_class: str = "principal",
    ) -> str:
        """MAC of a tombstone row under this vault's signing key (see :func:`kibisis.crypto.tombstone_mac`)."""
        return tombstone_mac(self._signing_key, scope, category, key, value_sha256, canonical_sha256 or "", origin_class)

    def _verify_tombstone_row(self, row: Any) -> None:
        """Raise :class:`VaultIntegrityError` unless ``row`` (with scope, category, key, value_sha256,
        canonical_sha256, tombstone_mac) carries a MAC under this vault's key. A vault still below
        integrity format 3 has unsigned rows; they are signed by the upgrade before any lookup runs."""
        if self._integrity_format < 3:
            return
        if not verify_tombstone_mac(
            self._signing_key, row["scope"], row["category"], row["key"], row["value_sha256"],
            row["canonical_sha256"] or "", row["tombstone_mac"], row["origin_class"] or "principal",
        ):
            raise VaultIntegrityError(
                f"{self.db_path}: tombstone '{row['category']}:{row['key']}' [scope={row['scope']}] "
                f"{'has no MAC' if not row['tombstone_mac'] else 'fails its MAC'}: the tombstone table was changed "
                "outside kibisis"
            )

    def _check_tombstones(self) -> None:
        """At open: every tombstone row must carry a valid MAC, and every ``tombstone`` event in the journal
        that no later ``tombstone_lifted`` event undid must still have its row (by category, key, value
        digest and scope) at no lower a class than the event journaled (``metadata.origin_class``). A row
        removed, edited or replaced by an older lower-class copy behind the vault's back raises
        :class:`VaultIntegrityError`. Other journal actions are not consulted, except that a row of any
        action in ``JOURNAL_PROTECTED_ACTIONS`` that is marked redacted raises the same error: those
        rows are never redacted through the API, and the mark is not authenticated.

        A ``tombstone_lifted`` event names the row it removed. Events written by earlier releases from a
        lower-class lift (``_lift_lower_class_tombstones``) named the writer's entry instead and put the
        row's ``category:key`` and scope in ``metadata.tombstone`` / ``tombstone_scope``; those are
        matched through the metadata so such vaults still open (R3-AB1): by the named ``category:key``
        when it differs from the event's own, and by the named scope whenever it differs from the
        event's (a global ``'*'`` row lifted by a write under the same ``category:key``, R4-3)."""
        from ._vault_audit import JOURNAL_PROTECTED_ACTIONS
        from ._vault_review import ORIGIN_CLASSES, _class_rank

        # The ``redacted`` column is under no hash or MAC, so it must not take an event out of this
        # check. The redaction API refuses these actions; a flag on one was set outside kibisis.
        protected = sorted(JOURNAL_PROTECTED_ACTIONS)
        # A file written before the column existed and opened read-only has no marked row.
        has_flag = any(c[1] == "redacted" for c in self._conn.execute("PRAGMA table_info(audit_journal)"))
        flagged = self._conn.execute(
            "SELECT sequence FROM audit_journal WHERE COALESCE(redacted, 0) != 0 "
            f"AND action IN ({', '.join('?' for _ in protected)}) ORDER BY sequence ASC LIMIT 1",
            protected,
        ).fetchone() if has_flag else None
        if flagged is not None:
            raise VaultIntegrityError(
                f"{self.db_path}: journal row {int(flagged['sequence'])} of a protected action is marked redacted: "
                "the journal was changed outside kibisis"
            )

        rows = self._conn.execute(
            "SELECT category, key, scope, value_sha256, canonical_sha256, origin_class, tombstone_mac "
            "FROM rejected_value_tombstones"
        ).fetchall()
        for row in rows:
            self._verify_tombstone_row(row)
        present = {(r["category"], r["key"], r["value_sha256"], r["scope"]): r["origin_class"] or "principal" for r in rows}
        expected: Dict[Tuple[str, str, str, str], Tuple[int, Optional[str]]] = {}
        for ev in self._conn.execute(
            "SELECT sequence, action, category, key, scope, value_sha256, metadata_json FROM audit_journal "
            "WHERE action IN ('tombstone', 'tombstone_lifted') ORDER BY sequence ASC"
        ).fetchall():
            ident = (ev["category"], ev["key"], ev["value_sha256"], ev["scope"])
            try:
                meta = json.loads(ev["metadata_json"] or "{}")
            except ValueError:
                meta = {}
            if not isinstance(meta, dict):
                meta = {}
            if ev["action"] == "tombstone":
                klass = meta.get("origin_class")
                expected[ident] = (ev["sequence"], klass if klass in ORIGIN_CLASSES else None)
                continue
            expected.pop(ident, None)
            named = meta.get("tombstone")
            named_scope = meta.get("tombstone_scope")
            row_scope = named_scope if isinstance(named_scope, str) and named_scope else ev["scope"]
            if isinstance(named, str) and ":" in named and named != f"{ev['category']}:{ev['key']}":
                for cut in (i for i, ch in enumerate(named) if ch == ":"):
                    expected.pop((named[:cut], named[cut + 1:], ev["value_sha256"], row_scope), None)
            if row_scope != ev["scope"]:
                # R4-3: a legacy lift of a row in another scope (a global '*' row) under the event's own
                # category:key names only the scope; pop that row whatever the name test said.
                expected.pop((ev["category"], ev["key"], ev["value_sha256"], row_scope), None)
        missing = [ident for ident in expected if ident not in present]
        if missing:
            category, key, _, scope = missing[0]
            raise VaultIntegrityError(
                f"{self.db_path}: {len(missing)} journaled tombstone(s) have no row, first '{category}:{key}' "
                f"[scope={scope}] (journal sequence {expected[missing[0]][0]}): the tombstone table was changed outside "
                "kibisis"
            )
        for ident, (sequence, klass) in expected.items():
            if klass is not None and _class_rank(present[ident]) < _class_rank(klass):
                category, key, _, scope = ident
                raise VaultIntegrityError(
                    f"{self.db_path}: tombstone '{category}:{key}' [scope={scope}] is of class {present[ident]} but "
                    f"the journal records it as {klass} (sequence {sequence}): an older copy of the row was put back "
                    "outside kibisis"
                )

    def _migrate_integrity(self) -> Optional[Dict[str, Any]]:
        """Upgrade a vault written by Kibisis 0.1.0a5 or earlier to integrity format 2, in one transaction.

        Entries: each entry whose format 1 signature verifies is re-sealed with its scope, category and
        key bound to the ciphertext and signed with the PBKDF2-derived key. An entry without a signature
        is adopted only when the file was SQLCipher-encrypted before this open, because then nothing
        without the passphrase could have removed a signature; otherwise it stays as it is and reads
        refuse it until :meth:`adopt_unsigned_entries`. Entries whose signature fails, or whose content
        does not decrypt, are left untouched and refused. Journal and tombstones: every plain SHA-256
        value digest becomes its keyed form, the journal's hashes are recomputed in order, and digest
        prefixes in refusal records are dropped. A ``migrate`` event records the counts, the old chain
        head and whether the old chain verified. Returns the counts, or None for a vault with nothing
        to migrate that never had a salt (a fresh vault). A salted file with nothing in it (the one
        reset the a5 discriminator admits) gets the ``migrate`` event too, with every count at zero,
        so it is told from a fresh vault (R5-2).

        A file with no salt (never keyed, or a keyed vault whose ``vault_meta`` and seals a file
        writer removed: nothing in the file tells them apart, R5-1) reaches this only with
        ``adopt_keyless=True`` (:meth:`_refuse_unadopted_keyless_rows`). Its rows are adopted
        regardless of signature, since the keyless signing key is computable from the path, and each
        is stored as a model-origin ``put`` stores an agent's write (:meth:`_demote_adopted_row`: a
        ``candidate``, ``origin_class`` ``agent``, ``act_class`` ``inform``, reserved and principal-only
        metadata dropped or moved under ``agent_metadata``, supersession links cleared, R6-2):
        ``entries_adopted_from_keyless_vault`` counts them, ``journal_events_adopted_from_keyless_vault``
        counts the file's journal events chained under the signed head on its word (R6-1), and a
        person's verdict is what makes any of them ``verified`` again. A keyless file with a journal
        and no rows is refused here as well as at the gate.
        """
        counts: Dict[str, Any] = {
            "entries_resealed": 0,
            "entries_adopted_unsigned": 0,
            "entries_left_unsigned": 0,
            "entries_failed_signature": 0,
            "entries_undecryptable": 0,
            "tombstones_rekeyed": 0,
            "journal_events_rekeyed": 0,
        }
        digest_key = self._digest_key
        if digest_key is None:
            raise EncryptionRequiredError("Integrity upgrade requires a derived vault digest key.")
        trust_unsigned = self._sqlcipher_active and not self._converted_to_sqlcipher
        with self._write_tx() as cursor:
            if self._integrity_format_record() >= 2:
                return None  # another process upgraded it first
            rows = cursor.execute(
                "SELECT id, category, key, scope, content, is_encrypted, encrypted_envelope_json, tenant_sig FROM entities"
            ).fetchall()
            tombstones = cursor.execute(
                "SELECT id, category, key, scope, value_sha256, canonical_sha256, origin_class FROM rejected_value_tombstones"
            ).fetchall()
            events = cursor.execute(
                "SELECT sequence, timestamp, action, category, key, scope, value_sha256, prev_hash, event_hash, "
                "author_id, metadata_json, format FROM audit_journal ORDER BY sequence ASC"
            ).fetchall()
            if not (rows or tombstones or events):
                adopted_meta: List[str] = []
                if not self._was_keyed:
                    adopted_meta = self._keyless_content()[3]
                    if getattr(self, "_wrote_subkey_kdf", False):
                        # With FIPS required this open wrote the key derivation record with the salt
                        # (_vault_salt), and the file held no such row before. A new vault is still a
                        # new vault, and an adopted file's event names only what the file carried.
                        adopted_meta = [k for k in adopted_meta if k != _fips.SUBKEY_KDF_META]
                self._set_meta(cursor, "integrity_format", 2)
                self._set_meta(cursor, "key_check", self._key_check_value())
                if not self._was_keyed and not adopted_meta:
                    return None  # a fresh vault: nothing was here before this open
                if not self._was_keyed:
                    # A keyless file with no rows and no journal but vault_meta records a first keyed open
                    # never writes (a pinned quorum, say): admitted only with the opt-in
                    # (_refuse_unadopted_keyless_rows); say so in the journal (R6-1). Its policy records
                    # are named there and dropped (R7-3): nobody signed them.
                    self._drop_keyless_policy_records(cursor)
                    self._record_audit_event(
                        cursor=cursor, action="migrate", category="", key="", scope="*", value_sha256="",
                        metadata={"integrity_format": 2, "previous_head": "0" * 64, "previous_chain_valid": True,
                                  "empty_keyless_file": True, "vault_meta_keys_adopted": adopted_meta,
                                  "entries_adopted_from_keyless_vault": 0,
                                  "journal_events_adopted_from_keyless_vault": 0, **counts},
                    )
                    return {"empty_keyless_file": True, "vault_meta_keys_adopted": adopted_meta,
                            "entries_adopted_from_keyless_vault": 0, "journal_events_adopted_from_keyless_vault": 0,
                            **counts}
                # A salted file with nothing in it: the one reset the a5 discriminator admits (or a vault
                # that was emptied). Say so in the journal, so it never reads as a vault created fresh.
                self._record_audit_event(
                    cursor=cursor, action="migrate", category="", key="", scope="*", value_sha256="",
                    metadata={"integrity_format": 2, "previous_head": "0" * 64, "previous_chain_valid": True,
                              "empty_keyed_file": True, **counts},
                )
                return {"empty_keyed_file": True, **counts}

            # A vault that never had a passphrase holds only plaintext entries, signed (if at all) with a key
            # anyone can compute, so its first open with a passphrase is where trust starts. A keyed vault
            # whose vault_meta (salt included) and seals were removed by a file writer looks the same, so the
            # open had to pass adopt_keyless=True to get here, and what is adopted is adopted as a candidate
            # with its trust facts reset: nothing in the file vouches for them (R5-1).
            # Otherwise decide every entry before changing anything, and stop under a wrong passphrase: an
            # upgrade under the wrong key would re-key the tombstones and the journal beyond repair.
            was_keyed = self._was_keyed or any(r["is_encrypted"] == 1 for r in rows)
            if not was_keyed and rows and not getattr(self, "_adopt_keyless", False):
                raise VaultIntegrityError(
                    f"{self.db_path}: this file has {len(rows)} plaintext entries and no salt; a keyed vault whose "
                    "records were removed looks the same; pass adopt_keyless=True to adopt them as candidates"
                )
            if not was_keyed and tombstones:
                raise VaultIntegrityError(
                    f"{self.db_path}: this file has no salt but holds {len(tombstones)} tombstone rows; a tombstone "
                    "adopted from a keyless file would be signed on nobody's word. Lift the tombstones in the "
                    "keyless vault (open it without a passphrase) before giving it one."
                )
            if not was_keyed and events and not rows:
                # The same rule _refuse_unadopted_keyless_rows applies before _init_schema (R6-1), kept here
                # so no caller order can chain a keyless journal with nothing to adopt under the signed head.
                raise VaultIntegrityError(
                    f"{self.db_path}: this file has no salt, no entries and a journal of {len(events)} events; a "
                    "keyless file with a journal and no entries is not adoptable: the events would be chained under "
                    "a signed head on nobody's word. Start a new vault, or open this one without a passphrase."
                )
            # With a salt present the file passed ``_refuse_unless_genuine_a5`` before ``_init_schema``: every
            # row is sealed the way a5 sealed it and opens under the passphrase, and an empty table has no
            # unpurged entry event behind it. The chain check below is necessary (a journal that does not
            # verify is never re-signed) but it admits nothing on its own: a headless format 1 chain has no
            # keyed element, so the opened rows are what authenticate the file (R2-B1, R3-AB2, R4-1).
            if not was_keyed:
                counts["entries_adopted_from_keyless_vault"] = 0
                # The file's journal is chained under the signed head below only because rows were adopted
                # with the opt-in; the count says how many events were taken on the file's word (R6-1).
                counts["journal_events_adopted_from_keyless_vault"] = len(events)
            reseal: List[Tuple[Any, str]] = []
            opened = verified = 0
            for r in rows:
                try:
                    content = self._open_legacy(r)
                except Exception:
                    counts["entries_undecryptable"] += 1
                    continue
                if not was_keyed:
                    counts["entries_adopted_from_keyless_vault"] += 1
                    reseal.append((r, content))
                    continue
                opened += int(r["is_encrypted"] == 1)
                signature = r["tenant_sig"]
                if signature:
                    entity_id = f"{r['category']}:{r['key']}"
                    if not verify_tenant_payload(self._legacy_signing_key, r["scope"], entity_id, content, signature):
                        counts["entries_failed_signature"] += 1
                        continue
                    verified += 1
                elif trust_unsigned:
                    counts["entries_adopted_unsigned"] += 1
                else:
                    counts["entries_left_unsigned"] += 1
                    continue
                reseal.append((r, content))
            sealed_rows = sum(1 for r in rows if r["is_encrypted"] == 1)
            signed_rows = sum(1 for r in rows if r["tenant_sig"])
            if was_keyed and ((sealed_rows and not opened) or (signed_rows and not verified)):
                raise ValueError("Failed to authenticate or decrypt vault database with provided passphrase")

            for r, content in reseal:
                # R7-1: an adopted row is stored as a model-origin put stores an agent's write, sealed
                # included; its plaintext (and the FTS words the triggers keep in step) leave the file here.
                self._write_sealed(
                    cursor, r, content,
                    encrypt=r["is_encrypted"] == 1 or (not was_keyed and self.crypto_provider is not None),
                )
                counts["entries_resealed"] += 1
                if not was_keyed:
                    self._demote_adopted_row(cursor, r["id"])

            for t in tombstones:
                exact, canonical = t["value_sha256"], t["canonical_sha256"] or ""
                new_exact = keyed_value_digest(digest_key, exact)
                new_canonical = keyed_value_digest(digest_key, canonical)
                klass = t["origin_class"] or "principal"
                cursor.execute(
                    "UPDATE rejected_value_tombstones SET value_sha256 = ?, canonical_sha256 = ?, sealed_digests = ?, "
                    "tombstone_mac = ? WHERE id = ?",
                    (
                        new_exact,
                        new_canonical,
                        self._seal_digests(t["scope"], t["category"], t["key"], exact, canonical),
                        self._tombstone_mac(t["scope"], t["category"], t["key"], new_exact, new_canonical, klass),
                        t["id"],
                    ),
                )
                counts["tombstones_rekeyed"] += 1

            old_head = events[-1]["event_hash"] if events else "0" * 64
            # The format 1 journal head was signed under the legacy key: the passphrase's for a vault that had
            # one, the path's for a vault opened without. A vault that carries a salt was keyed, so its chain
            # must verify under the passphrase's key alone: the path's key is one a file writer computes
            # (R3-AB2). Only a vault with no salt is tried under the path's key.
            chain_was_valid = False
            current_key = self._signing_key
            candidates = [self._legacy_signing_key]
            if not self._was_keyed:
                candidates.append(hashlib.sha256(f"kibisis-tenant-sig:{self.db_path}".encode("utf-8")).digest())
            try:
                for candidate in candidates:
                    self._signing_key = candidate
                    if self.verify_audit_chain():
                        chain_was_valid = True
                        break
            finally:
                self._signing_key = current_key
            if not chain_was_valid:
                raise VaultIntegrityError(
                    f"{self.db_path}: the audit journal does not verify ({self.last_chain_error}); refusing to "
                    "upgrade it to integrity format 2, which would re-sign it. Verify and repair the journal first."
                )
            prev_hash = "0" * 64
            # A redacted row has no clear fields to hash again. A format 4 row keeps its commitments
            # (its salt is gone) and is re-linked; an older row keeps the hash its redaction record
            # names and only its link is rewritten. The records' MACs are re-issued below.
            redacted_rows = {
                int(r["sequence"]): r
                for r in cursor.execute(
                    "SELECT sequence, locator_commitment, value_commitment, meta_commitment FROM audit_journal "
                    "WHERE redacted = 1"
                ).fetchall()
            }
            for ev in events:
                if int(ev["sequence"]) in redacted_rows:
                    if int(ev["format"] or 1) == 4:
                        from ._vault_audit import _event_hash_v4

                        kept = redacted_rows[int(ev["sequence"])]
                        event_hash = _event_hash_v4(
                            ev["sequence"], ev["timestamp"], ev["action"], ev["scope"], kept["locator_commitment"],
                            kept["value_commitment"], prev_hash, ev["author_id"], kept["meta_commitment"],
                        )
                    else:
                        event_hash = ev["event_hash"]
                    cursor.execute(
                        "UPDATE audit_journal SET prev_hash = ?, event_hash = ? WHERE sequence = ?",
                        (prev_hash, event_hash, ev["sequence"]),
                    )
                    prev_hash = event_hash
                    continue
                value = keyed_value_digest(digest_key, ev["value_sha256"])
                metadata = json.loads(ev["metadata_json"] or "{}")
                if _rekey_metadata(metadata, digest_key) or value != ev["value_sha256"]:
                    counts["journal_events_rekeyed"] += 1
                if int(ev["format"] or 1) == 4:
                    from ._vault_audit import (
                        _canonical_metadata_json,
                        _event_hash_v4,
                        _locator_commitment_v4,
                        _meta_commitment_v4,
                        _value_commitment_v4,
                    )
                    meta_json = _canonical_metadata_json(metadata)
                    salt_bytes = _fips.random_bytes(32) if getattr(self, "_require_fips", False) else os.urandom(32)
                    salt_hex = salt_bytes.hex()
                    loc_c = _locator_commitment_v4(salt_hex, ev["scope"], ev["category"], ev["key"])
                    val_c = _value_commitment_v4(salt_hex, value)
                    meta_c = _meta_commitment_v4(salt_hex, meta_json)
                    event_hash = _event_hash_v4(
                        ev["sequence"], ev["timestamp"], ev["action"], ev["scope"],
                        loc_c, val_c, prev_hash, ev["author_id"], meta_c,
                    )
                    cursor.execute(
                        "UPDATE audit_journal SET value_sha256 = ?, prev_hash = ?, event_hash = ?, "
                        "metadata_json = ?, commitment_salt = ?, locator_commitment = ?, "
                        "value_commitment = ?, meta_commitment = ? WHERE sequence = ?",
                        (value, prev_hash, event_hash, meta_json, salt_hex, loc_c, val_c, meta_c, ev["sequence"]),
                    )
                else:
                    event_hash = _event_hash(
                        ev["sequence"], ev["timestamp"], ev["action"], ev["category"], ev["key"], ev["scope"],
                        value, prev_hash, ev["author_id"], metadata, fmt=ev["format"],
                    )
                    cursor.execute(
                        "UPDATE audit_journal SET value_sha256 = ?, prev_hash = ?, event_hash = ?, metadata_json = ? "
                        "WHERE sequence = ?",
                        (value, prev_hash, event_hash, json.dumps(metadata, sort_keys=True), ev["sequence"]),
                    )
                prev_hash = event_hash
            if events:
                # The chain was rewritten under this vault's keys, so its head must be too, before the
                # migrate event below checks that the head names the last row (R7-4). A keyless file's
                # head was signed with the path-derived key; a salted file's with the passphrase's.
                self._write_audit_head(cursor, int(events[-1]["sequence"]), prev_hash)
            if redacted_rows:
                # The redaction records of older rows were MAC'd under the key the chain verified
                # with above; what they cover has not changed, so each gets the same MAC under this
                # vault's key. A co-signature covers the same bytes and stays valid.
                for seq, payload, _rec in self._redaction_record_payloads(cursor):
                    cursor.execute(
                        "UPDATE audit_redactions SET hmac_mac = ? WHERE sequence = ?",
                        (_redaction_mac_v2(self._signing_key, payload), seq),
                    )
                counts["journal_events_redacted_kept"] = len(redacted_rows)
            if not was_keyed:
                if REDACTION_PUBKEY_META in self._drop_keyless_policy_records(cursor):
                    counts["redaction_pin_dropped_from_keyless_vault"] = 1
                # Merge records the keyless file wrote are whole entries in plain JSON that nothing
                # vouches for: dropped, not sealed (a later merge holds the differences again).
                counts["merge_records_dropped_from_keyless_vault"] = self._drop_unsealed_merge_records(cursor)
            self._record_audit_event(
                cursor=cursor,
                action="migrate",
                category="",
                key="",
                scope="*",
                value_sha256="",
                metadata={
                    "integrity_format": 2,
                    "previous_head": old_head,
                    "previous_chain_valid": chain_was_valid,
                    **counts,
                },
            )
            self._set_meta(cursor, "integrity_format", 2)
            if opened or verified or self._sqlcipher_active or not was_keyed:
                self._set_meta(cursor, "key_check", self._key_check_value())
            if self.db_path != ":memory:":
                self._owe_scrub(cursor)  # the replaced digests and envelopes: erased by the scrub below
        if counts["entries_left_unsigned"]:
            logger.warning(
                "%s: %d entries have no signature and the file had no whole-file encryption, so they cannot "
                "be told apart from tampered entries; reads refuse them until adopt_unsigned_entries() "
                "accepts them",
                self.db_path,
                counts["entries_left_unsigned"],
            )
        if self.db_path != ":memory:":
            self.scrub()  # drop the replaced digests and envelopes from free pages and the write-ahead log
        return counts

    def integrity_status(self) -> Dict[str, int]:
        """Counts of stored entries that reads refuse, found without decrypting anything (for a vault
        opened with its passphrase): ``unsigned`` (no signature), ``legacy_signature`` (a format 1
        signature) and ``unbound`` (sealed before format 2)."""
        rows = self._conn.execute("SELECT tenant_sig, is_encrypted, encrypted_envelope_json FROM entities").fetchall()

        def unbound(r: Any) -> bool:
            try:
                return json.loads(r["encrypted_envelope_json"] or "{}").get("binding") != ENTRY_BINDING
            except ValueError:
                return True

        return {
            "integrity_format": self._integrity_format,
            "entries": len(rows),
            "unsigned": sum(1 for r in rows if not r["tenant_sig"]),
            "legacy_signature": sum(
                1 for r in rows if r["tenant_sig"] and not str(r["tenant_sig"]).startswith(ENTRY_SIGNATURE_PREFIX)
            ),
            "unbound": sum(1 for r in rows if r["is_encrypted"] == 1 and unbound(r)),
        }

    def adopt_unsigned_entries(self, scope: Optional[str] = None, author_id: Optional[str] = None) -> int:
        """Sign, and bind to their entries, stored entries that carry no signature, after a person has
        checked them. Returns how many were adopted; each is journaled as an ``adopt`` event.

        Needed only for a vault upgraded from Kibisis 0.1.0a5 or earlier that ran without SQLCipher and
        holds entries written before signatures existed, or plaintext entries written while it had no
        passphrase. Kibisis cannot tell such an entry from one whose signature was removed or forged, so
        reads refuse it until it is adopted. Entries whose format 1 signature verifies under no key are
        damaged or tampered and are never adopted. ``scope`` limits adoption to one scope (``None`` or
        ``"*"``: every scope).
        """
        if not self._keyed:
            raise EncryptionRequiredError("adopt_unsigned_entries needs a vault opened with its passphrase.")
        keyless_key = hashlib.sha256(f"kibisis-tenant-sig:{self.db_path}".encode("utf-8")).digest()
        sql = (
            "SELECT id, category, key, scope, content, is_encrypted, encrypted_envelope_json, tenant_sig "
            "FROM entities WHERE (tenant_sig IS NULL OR tenant_sig = '' OR tenant_sig NOT LIKE 'v2:%')"
        )
        params: List[Any] = []
        if scope not in (None, "*"):
            sql += " AND scope = ?"
            params.append(scope)
        adopted = 0
        had_plaintext = False
        with self._write_tx() as cursor:
            for r in cursor.execute(sql, params).fetchall():
                try:
                    content = self._open_legacy(r)
                except Exception:
                    continue  # does not decrypt under this passphrase: nothing to adopt
                signature, entity_id = r["tenant_sig"], f"{r['category']}:{r['key']}"
                has_legacy_passphrase_sig = bool(
                    signature and verify_tenant_payload(self._legacy_signing_key, r["scope"], entity_id, content, signature)
                )
                if signature and not (
                    has_legacy_passphrase_sig
                    or verify_tenant_payload(keyless_key, r["scope"], entity_id, content, signature)
                ):
                    continue
                if r["is_encrypted"] != 1:
                    had_plaintext = True
                self._write_sealed(
                    cursor, r, content, encrypt=r["is_encrypted"] == 1 or self.crypto_provider is not None
                )
                if not has_legacy_passphrase_sig:
                    self._demote_adopted_row(cursor, r["id"])
                self._record_audit_event(
                    cursor=cursor,
                    action="adopt",
                    category=r["category"],
                    key=r["key"],
                    scope=r["scope"],
                    value_sha256=self._digests(content)[0],
                    author_id=author_id,
                    metadata={"reason": "unsigned entry accepted by a person"},
                )
                adopted += 1
            if had_plaintext and self.db_path != ":memory:":
                self._owe_scrub(cursor)
        if had_plaintext and self.db_path != ":memory:":
            self.scrub()
        return adopted
