"""Spill purge with evidence, and page key rotation (``rekey``).

``spill_purge`` is the one operation a person runs when a value that must not be kept has reached
the vault. It finds the value (by entry, by the value itself, or by a search pattern), tombstones it
in every scope, deletes every stored copy, scrubs the search indexes, the write-ahead log and the
free pages, removes its vectors from any dense cache it is given, optionally rotates the SQLCipher
page key, checks the result, and returns an evidence record that holds counts, keyed digests and
key fingerprints and no content, no entry names and no pattern.

What it does not do is listed in the record itself (``outstanding`` and ``limits``): the journal
keeps the category and key of purged entries in clear, snapshot and backup copies are not tracked,
and nothing outside the vault file (transcripts, logs, the storage medium) is touched.

Key rotation. The page key is the only key that protects stale blocks on the medium (old file
images and write-ahead frames are SQLCipher pages), so that is the key ``rekey`` changes. The keys
the vault derives from its passphrase for other purposes (the entry envelope key and the signing,
digest and term keys) are kept, wrapped under a key derived from the new passphrase and stored in
``vault_meta``; the journal, the entry signatures and the tombstone digests therefore stay valid
and nothing is rewritten. None of the kept keys can be turned into a page key, old or new.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import time
import uuid
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple, Union

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import fips as _fips
from .crypto import AESGCMCryptoEnvelopeProvider
from .keys import MIN_PASSPHRASE_LENGTH

KEY_WRAP = "key_wrap"
KEY_WRAP_PENDING = "key_wrap_pending"
_WRAP_SALT_SUFFIX = b"|kibisis key wrap v1"
_WRAP_AAD = b"kibisis key wrap v1|"
_FINGERPRINT_SALT_SUFFIX = b"|kibisis page key fingerprint v1"
_RECORD_MAC_LABEL = b"kibisis spill purge record v1:"

SPILL_CATEGORY = "spill_purge"
EVIDENCE_SCHEMA_ID = "kibisis.spill_purge/v1"
ARGUS_EVENT_TYPE = "kibisis.spill_purge"

_INCIDENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_AUTHOR_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}$")
_WORD_RE = re.compile(r"\w{4,}", re.UNICODE)


def validate_incident_id(incident_id: Any) -> str:
    """Return ``incident_id`` when it is 1 to 64 letters, digits, '.', '_' or '-' starting with a
    letter or digit; raise ``ValueError`` otherwise. The id is written to the journal in clear and
    is never redacted, so free text (which could hold the value being removed) is not taken."""
    if not isinstance(incident_id, str) or not _INCIDENT_RE.fullmatch(incident_id):
        raise ValueError("incident_id must be 1 to 64 letters, digits, '.', '_' or '-', starting with a letter or digit")
    return incident_id


def refuse_ids_that_hold_a_value(
    incident_id: str, author_id: str, values: Iterable[str], pattern: Optional[str] = None
) -> None:
    """Raise ``ValueError`` when the incident id or the author id would carry a purged value.

    Both ids are written in clear into rows the purge itself adds (the tombstone, the
    ``journal_redaction`` event, the ``spill_purge`` event) and into the evidence record, and the
    first two kinds of row are never redacted. An id that contains a value to be purged would
    therefore put the value back where no later command removes it. ``values`` are the values the
    purge located: the ones given, the content of the named entries and the strings its pattern
    found. With ``pattern``, an id the pattern matches is refused as well. The comparison is
    case-folded. The refusal names which id, never the value or the pattern.

    ``spill_purge`` and the ``spill-purge`` command both pass the pattern."""
    needle = pattern.casefold() if isinstance(pattern, str) and pattern else None
    folded_values = [v.casefold() for v in values if isinstance(v, str) and v]
    for label, option, ident in (
        ("incident id", "choose another incident id", incident_id),
        ("author id", "run the purge under another author id", author_id),
    ):
        folded = str(ident).casefold()
        if any(v in folded for v in folded_values):
            raise ValueError(
                f"the {label} contains a value this purge is asked to remove, and the {label} is written "
                f"into the journal and the evidence record; {option}. Nothing was changed"
            )
        if needle is not None and needle in folded:
            raise ValueError(
                f"the {label} matches the pattern this purge is asked to remove, and the {label} is written "
                f"into the journal and the evidence record; {option}. Nothing was changed"
            )


_INDEX_TABLE_PREFIXES = ("entities_fts", "entities_search", "entities_terms")
_MAX_DISTINCTIVE_WORDS = 200

#: What the software cannot establish, stated in every record.
LIMITS = ("storage_medium_not_erased", "stores_outside_vault_not_covered", "prior_copying_not_detectable")


class WrappedKeyProvider(AESGCMCryptoEnvelopeProvider):
    """The vault's entry envelope provider after a rekey: the envelope key is the one the vault has
    always used, handed over unwrapped, instead of a key derived from the (new) passphrase."""

    def __init__(self, salt: bytes, content_key: bytes, *, require_fips: Optional[bool] = None) -> None:
        super().__init__(salt=salt, require_fips=require_fips)
        self._content_key = bytes(content_key)

    def _derive_key(self, passphrase: str, salt: bytes, iterations: Optional[int] = None) -> bytes:
        if salt == self._salt and iterations in (None, self.ITERATIONS):
            return self._content_key
        return super()._derive_key(passphrase, salt, iterations)


def _wrap_key(passphrase: str, salt: bytes, require_fips: Optional[bool] = None) -> bytes:
    return AESGCMCryptoEnvelopeProvider(require_fips=require_fips).stretched_key(passphrase, salt + _WRAP_SALT_SUFFIX)


def wrap_keys(passphrase: str, salt: bytes, keys: Sequence[bytes], *, require_fips: Optional[bool] = None) -> str:
    """Seal the vault's four working keys (envelope, signing, digest, term) under ``passphrase``.

    ``require_fips`` (``None`` reads ``KIBISIS_REQUIRE_FIPS``): the OpenSSL provider generates the
    IV (see :mod:`kibisis.fips`). The stored wrap has the same form and opens either way."""
    if len(keys) != 4 or any(len(k) != 32 for k in keys):
        raise ValueError("a key wrap holds four 32-byte keys")
    if _fips.required(require_fips):
        nonce, ciphertext, tag = _fips.seal(
            _wrap_key(passphrase, salt, True), b"".join(keys), _WRAP_AAD + salt
        )
        sealed = ciphertext + tag
    else:
        nonce = os.urandom(12)
        sealed = AESGCM(_wrap_key(passphrase, salt, False)).encrypt(nonce, b"".join(keys), _WRAP_AAD + salt)
    return json.dumps({
        "v": 1, "nonce": base64.b64encode(nonce).decode("ascii"), "ct": base64.b64encode(sealed).decode("ascii"),
    })


def unwrap_keys(
    passphrase: str, salt: bytes, blob: Any, *, require_fips: Optional[bool] = None
) -> Optional[Tuple[bytes, bytes, bytes, bytes]]:
    """The four keys of a wrap that opens under ``passphrase``, or None (another passphrase, or damage).

    With FIPS required, a process or passphrase that does not meet it raises
    :class:`kibisis.fips.FipsRequiredError` instead of reading as "not this passphrase"."""
    if _fips.required(require_fips):
        _fips.check()
        _fips.check_passphrase(passphrase)
        require_fips = True
    else:
        require_fips = False
    try:
        if isinstance(blob, (bytes, bytearray, memoryview)):
            blob = bytes(blob).decode("utf-8")
        doc = json.loads(blob)
        if doc.get("v") != 1:
            return None
        plain = AESGCM(_wrap_key(passphrase, salt, require_fips)).decrypt(
            base64.b64decode(doc["nonce"]), base64.b64decode(doc["ct"]), _WRAP_AAD + salt
        )
    except Exception:  # noqa: BLE001 - any failure means "not this passphrase"
        return None
    if len(plain) != 128:
        return None
    return plain[:32], plain[32:64], plain[64:96], plain[96:]


def key_fingerprint(passphrase: str, salt: bytes) -> str:
    """A short identifier of a passphrase for this vault. Testing a guess against it costs a full
    PBKDF2 run, the same as testing it against the file."""
    stretched = AESGCMCryptoEnvelopeProvider(require_fips=False).stretched_key(passphrase, salt + _FINGERPRINT_SALT_SUFFIX)
    return hashlib.sha256(stretched).hexdigest()[:16]


def _canonical(record: Dict[str, Any]) -> bytes:
    return json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def serialize_record(record: Dict[str, Any]) -> bytes:
    """The bytes an evidence record is written as; the Argus event carries their SHA-256."""
    return (json.dumps(record, sort_keys=True, indent=2, ensure_ascii=True) + "\n").encode("ascii")


def _write_private(path: Union[str, Path], data: bytes) -> None:
    """Write ``data`` to ``path`` with mode 0600: a temp beside it, fsync, rename, fsync the directory."""
    path = str(path)
    directory = os.path.dirname(path) or "."
    temp = os.path.join(directory, f".{os.path.basename(path)}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp")
    fd = os.open(temp, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    try:
        try:
            view = memoryview(data)
            while view:
                view = view[os.write(fd, view):]
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(temp, path)
    except BaseException:
        try:
            os.unlink(temp)
        except OSError:
            pass
        raise
    try:
        dir_fd = os.open(directory, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except OSError:
        pass


def _fold(text: Any) -> bytes:
    if isinstance(text, str):
        return text.casefold().encode("utf-8", "replace")
    if isinstance(text, (bytes, bytearray, memoryview)):
        return bytes(text).lower()
    return b""


#: Top-level metadata fields the vault writes on its own account, beside the reserved ones in
#: ``vault.RESERVED_METADATA_KEYS`` (which a caller cannot set at all). Their values are plain words
#: (``admit``, ``direct``, ``verified``), so comparing them would delete every entry when such a word
#: is purged. A caller who files text under one of these three names is not covered by the delete;
#: the after-check reads the stored metadata as text and counts that entry as left.
_VAULT_WRITTEN_FIELDS = frozenset({"admission_disposition", "admission_provenance", "trust_capped_from"})


def _vault_written_field(name: Any) -> bool:
    from .vault import RESERVED_METADATA_KEYS, RESERVED_METADATA_PREFIX

    return isinstance(name, str) and (
        name in RESERVED_METADATA_KEYS or name in _VAULT_WRITTEN_FIELDS or name.startswith(RESERVED_METADATA_PREFIX)
    )


def _value_leaves(value: Any) -> Iterable[str]:
    """Every string VALUE inside a JSON-like value, at any depth. Key names are left out: in a journal
    row they are the vault's own field names (``version``, ``reason``), never text a caller filed."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from _value_leaves(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _value_leaves(item)


def _journal_row_holds(row: Any, needle: str) -> bool:
    """True when ``needle`` (already case-folded) is part of the row's category, its key or a string
    value of its metadata: the test ``_spill_locate`` applies to entries, as plain text and not as a
    regular expression."""
    if needle in str(row["category"] or "").casefold() or needle in str(row["key"] or "").casefold():
        return True
    try:
        meta = json.loads(row["metadata_json"] or "{}")
    except (TypeError, ValueError):
        return False
    return any(needle in leaf.casefold() for leaf in _value_leaves(meta))


class SpillPurgeMixin:
    """``rekey``, ``spill_purge`` and the key wrap the open path reads."""

    _key_wrap_source: Optional[str] = None

    # --- key wrap (read by the open path) ------------------------------------------------------------

    def _unwrapped_keys(self, passphrase: str, salt: bytes) -> Optional[Tuple[bytes, bytes, bytes, bytes]]:
        """(envelope, signing, digest, term) keys from the vault's key wrap, or None when the vault has
        none that opens under ``passphrase`` (never rekeyed: the keys are derived from the passphrase).

        A pending wrap is the one a rekey writes before it changes the page key. It opens only under
        the new passphrase, so it is used when the rekey was cut short after the page key changed and
        ignored when it was cut short before.
        """
        for name in (KEY_WRAP, KEY_WRAP_PENDING):
            try:
                blob = self._meta(name)
            except Exception:  # noqa: BLE001 - no vault_meta yet: nothing was ever wrapped
                return None
            if blob is None:
                continue
            keys = unwrap_keys(passphrase, salt, blob, require_fips=self._require_fips)
            if keys is not None:
                self._key_wrap_source = name
                return keys
        return None

    def _finish_pending_rekey(self) -> None:
        """At a writable open: a rekey that changed the page key and was killed before it recorded the
        wrap as current is completed here (the vault opened through the pending wrap)."""
        if self._key_wrap_source != KEY_WRAP_PENDING or getattr(self, "read_only", False):
            return
        salt = bytes(self._meta("kdf_salt"))
        with self._write_tx() as cursor:
            self._set_meta(cursor, KEY_WRAP, self._meta(KEY_WRAP_PENDING))
            cursor.execute("DELETE FROM vault_meta WHERE key = ?", (KEY_WRAP_PENDING,))
            self._record_audit_event(
                cursor=cursor, action="rekey", category="vault", key="page_key", scope="*", value_sha256="",
                author_id=None,
                metadata={"new_key_fingerprint": key_fingerprint(self.passphrase, salt), "resumed": True},
            )
        self._key_wrap_source = KEY_WRAP

    # --- rekey ------------------------------------------------------------------------------------------

    def _rekey_preflight(self, new_passphrase: Any) -> None:
        """Every reason a rekey would be refused, checked before anything is written."""
        if getattr(self, "read_only", False):
            raise ValueError("rekey needs a writable vault")
        if self.db_path == ":memory:":
            raise ValueError("rekey needs a vault on disk")
        if not getattr(self, "_sqlcipher_active", False) or not self._keyed or not self.passphrase:
            raise ValueError(
                "rekey needs a SQLCipher vault opened with its passphrase: without page encryption there is "
                "no page key to rotate"
            )
        if type(self.crypto_provider) not in (AESGCMCryptoEnvelopeProvider, WrappedKeyProvider):
            raise ValueError("rekey cannot carry the keys of a caller-supplied crypto provider")
        if not isinstance(new_passphrase, str) or not new_passphrase.strip():
            raise ValueError("the new passphrase must be a non-empty string")
        # The rules an open applies, in the same order, and before anything is stretched: a
        # passphrase the next open would refuse must not become the vault's passphrase.
        if len(new_passphrase) < MIN_PASSPHRASE_LENGTH:
            raise ValueError(f"passphrase must be at least {MIN_PASSPHRASE_LENGTH} characters")
        if getattr(self, "_require_fips", False):
            _fips.check_passphrase(new_passphrase)
        if hmac.compare_digest(new_passphrase.encode("utf-8"), self.passphrase.encode("utf-8")):
            raise ValueError("the new passphrase is the current one")
        if self._conn.in_transaction:
            raise ValueError("rekey cannot run inside a transaction")

    def _rekey_pages(self, passphrase: str) -> None:
        """Re-encrypt every page under ``passphrase`` (SQLCipher runs this as one transaction)."""
        self._conn.execute("PRAGMA rekey = '%s'" % passphrase.replace("'", "''"))

    def _page_key_opens(self, passphrase: str) -> bool:
        """True when a fresh connection keyed with ``passphrase`` can read the file."""
        from . import vault as _vault_module

        conn = _vault_module.sqlcipher3.connect(self.db_path, timeout=30.0)
        try:
            conn.execute("PRAGMA key = '%s'" % passphrase.replace("'", "''"))
            conn.execute("SELECT count(*) FROM sqlite_master").fetchall()
            return True
        except Exception:  # noqa: BLE001 - "file is not a database": the key does not fit
            return False
        finally:
            conn.close()

    def rekey(
        self, new_passphrase: str, *, author_id: Optional[str] = None, origin: Optional[str] = None
    ) -> Dict[str, Any]:
        """Rotate the SQLCipher page key to one derived from ``new_passphrase``.

        After it returns, the file opens only under the new passphrase, and so does this vault object.
        The caller owns both passphrases: storing the new one where the next open will read it, and
        destroying every copy of the old one, are the caller's steps (the old page key exists for as
        long as the old passphrase does). Other connections to the file stop working; run it with
        every other process that uses the vault stopped.

        Principal only (``origin`` as on :meth:`tombstone`). Returns the fingerprints of both keys and
        whether each still opens the file. The journal gets a ``rekey`` event with the fingerprints.
        """
        if self._requester_class(origin) != "principal":
            raise PermissionError(f"a {origin} request cannot rekey the vault")
        with self._op_lock:
            self._rekey_preflight(new_passphrase)
            old_passphrase = self.passphrase
            salt = bytes(self._meta("kdf_salt"))
            old_fp = key_fingerprint(old_passphrase, salt)
            new_fp = key_fingerprint(new_passphrase, salt)
            content_key = self.crypto_provider.stretched_key(old_passphrase, salt)
            blob = wrap_keys(
                new_passphrase, salt, (content_key, self._signing_key, self._digest_key, self._term_key),
                require_fips=self._require_fips,
            )
            try:
                with self._write_tx() as cursor:
                    self._set_meta(cursor, KEY_WRAP_PENDING, blob)
                self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                self._rekey_pages(new_passphrase)
            except BaseException:
                self._leave_failed_transaction()
                raise
            self.passphrase = new_passphrase
            self.crypto_provider = WrappedKeyProvider(salt, content_key, require_fips=self._require_fips)
            with self._write_tx() as cursor:
                self._set_meta(cursor, KEY_WRAP, blob)
                cursor.execute("DELETE FROM vault_meta WHERE key = ?", (KEY_WRAP_PENDING,))
                self._record_audit_event(
                    cursor=cursor, action="rekey", category="vault", key="page_key", scope="*", value_sha256="",
                    author_id=author_id, metadata={"old_key_fingerprint": old_fp, "new_key_fingerprint": new_fp},
                )
            self._key_wrap_source = KEY_WRAP
            self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            self._restrict_permissions()
            return {
                "old_key_fingerprint": old_fp,
                "new_key_fingerprint": new_fp,
                "old_key_opens": self._page_key_opens(old_passphrase),
                "new_key_opens": self._page_key_opens(new_passphrase),
            }

    # --- spill purge ------------------------------------------------------------------------------------

    def _spill_locate(
        self, cursor: Any, entries: Sequence[Tuple[str, str, str]], values: Sequence[str], pattern: Optional[str]
    ) -> Tuple[List[str], int]:
        """The distinct values to purge, in a stable order, and how many named entries were not found."""
        from ._vault_tombstone import _ROW_COLUMNS, string_leaves

        located: Dict[str, None] = {}
        not_found = 0
        for category, key, scope in entries:
            row = self._fetch_row(cursor, category, key, scope)
            content = self._readable_content(row) if row is not None else None
            if content is None:
                not_found += 1
                continue
            located[content] = None
        for value in values:
            located[value] = None
        if pattern:
            needle = pattern.casefold()
            cursor.execute(f"SELECT {_ROW_COLUMNS} FROM entities")
            for row in cursor.fetchall():
                content = self._readable_content(row)
                if content is None:
                    continue
                try:
                    meta = json.loads(row["metadata_json"] or "{}")
                except (TypeError, ValueError):
                    meta = {}
                # Each match is purged as the string that carries it: the content, the key (a value
                # from now on, wherever it is filed), or the metadata string. A match in the category
                # alone takes the content with it, since the row has to go.
                matched = False
                if needle in content.casefold():
                    located[content] = None
                    matched = True
                if needle in (row["key"] or "").casefold():
                    located[row["key"]] = None
                    matched = True
                for leaf in string_leaves(meta):
                    if needle in leaf.casefold():
                        located[leaf] = None
                        matched = True
                if not matched and needle in (row["category"] or "").casefold():
                    located[content] = None
            # The merge records hold whole entries too (conflict snapshots, baselines): a string there
            # that carries the pattern is a value to purge, as in a stored row.
            for snap in self._merge_record_snapshots(cursor):
                if not snap:
                    continue
                content = str(snap.get("content") or "")
                key = str(snap.get("key") or "")
                matched = False
                for text in (content, key, *string_leaves(snap.get("metadata") or {})):
                    if text and needle in text.casefold():
                        located[text] = None
                        matched = True
                if not matched and content and needle in str(snap.get("category") or "").casefold():
                    located[content] = None
        return [v for v in located if v], not_found

    def spill_entries_not_found(self, entries: Iterable[Tuple[str, str, str]]) -> List[Tuple[str, str, str]]:
        """The ``(category, key, scope)`` names among ``entries`` under which a spill purge would find
        no value: no such entry, or one whose content cannot be read. Reads only.

        For a caller that wants to refuse a mistyped name before it asks anything: ``spill_purge``
        itself counts such a name and carries on with the rest."""
        missing: List[Tuple[str, str, str]] = []
        with self._op_lock:
            cursor = self._conn.cursor()
            try:
                for category, key, scope in entries:
                    name = (str(category), str(key), str(scope))
                    row = self._fetch_row(cursor, *name)
                    if row is None or self._readable_content(row) is None:
                        missing.append(name)
            finally:
                cursor.close()
        return missing

    def _spill_filed_elsewhere(self, cursor: Any, values: Sequence[str]) -> List[Dict[str, Any]]:
        """Stored rows that hold one of ``values`` where a tombstone does not look: as their category,
        or as a string (key name or value, at any depth) of their metadata.

        ``_value_copies`` compares the content, the key and the caller's ``agent_metadata``. A library
        caller's free metadata fields sit at the top level, and a category is free text too, so a
        value filed there outlived the purge. The comparison is the one ``_value_copies`` makes (exact
        or canonical digest). Top-level fields the vault writes itself are not compared: no caller can
        file text there, and their values are plain words (``agent``, ``direct``) that would match
        every entry. Each row comes back with the digest that matched, as ``exact``.
        """
        from ._vault_tombstone import _ROW_COLUMNS, string_leaves

        exact_of: Dict[str, str] = {}
        canonical_of: Dict[str, str] = {}
        for value in values:
            val_hash, can_hash = self._digests(value)
            exact_of[val_hash] = val_hash
            if can_hash:
                canonical_of[can_hash] = val_hash
        seen: Dict[str, Optional[str]] = {}

        def matched(text: str) -> Optional[str]:
            if text not in seen:
                exact, canonical = self._digests(text)
                seen[text] = exact_of.get(exact) or canonical_of.get(canonical)
            return seen[text]

        holders: List[Dict[str, Any]] = []
        cursor.execute(f"SELECT {_ROW_COLUMNS} FROM entities")
        for row in cursor.fetchall():
            try:
                meta = json.loads(row["metadata_json"] or "{}")
            except (TypeError, ValueError):
                meta = {}
            if isinstance(meta, dict):
                meta = {k: v for k, v in meta.items() if not _vault_written_field(k)}
            hit: Optional[str] = None
            for text in [row["category"], *string_leaves(meta)]:
                if text:
                    hit = matched(text)
                    if hit:
                        break
            if hit:
                holders.append({
                    "id": row["id"], "category": row["category"], "key": row["key"], "scope": row["scope"],
                    "exact": hit,
                })
        return holders

    def _spill_content_check(self, values: Sequence[str], pattern: Optional[str]) -> Dict[str, int]:
        """Count what is left of the purged values inside the vault file (reads only).

        ``entries``: rows that still hold a value by digest, or hold a value or the pattern in their
        content, name or metadata. ``index``: search index cells that hold a value, the pattern, or a
        word that only the purged values contained. ``journal`` and ``other_tables``: cells of the
        journal and of every remaining table that hold a value or the pattern.
        """
        from ._vault_tombstone import _ROW_COLUMNS

        needles = [n for n in {_fold(v) for v in values} | ({_fold(pattern)} if pattern else set()) if n]
        conn = self._conn
        out = {"entries": 0, "index": 0, "journal": 0, "other_tables": 0}
        cursor = conn.cursor()
        hit_ids: Set[int] = set()
        remaining_words: Set[str] = set()
        cursor.execute(f"SELECT {_ROW_COLUMNS} FROM entities")
        for row in cursor.fetchall():
            content = self._readable_content(row) or ""
            cells = [content, row["key"], row["category"], row["scope"], row["metadata_json"]]
            if any(n in _fold(cell) for cell in cells for n in needles):
                hit_ids.add(row["id"])
            for cell in (content, row["key"], row["category"]):
                remaining_words.update(w.casefold() for w in _WORD_RE.findall(cell or ""))
        for value in values:
            val_hash, can_hash = self._digests(value)
            hit_ids.update(c["id"] for c in self._value_copies(cursor, "*", val_hash, can_hash))
        out["entries"] = len(hit_ids)

        distinctive: List[bytes] = []
        for value in values:
            for word in _WORD_RE.findall(value):
                folded = word.casefold()
                if folded not in remaining_words and len(distinctive) < _MAX_DISTINCTIVE_WORDS:
                    distinctive.append(folded.encode("utf-8", "replace"))
        tables = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()]
        for table in tables:
            if table == "entities":
                continue
            is_index = table.startswith(_INDEX_TABLE_PREFIXES)
            wanted = needles + distinctive if is_index else needles
            if not wanted:
                continue
            try:
                rows = conn.execute(f'SELECT * FROM "{table}"').fetchall()
            except Exception:  # noqa: BLE001 - a virtual table read through its shadow tables instead
                continue
            bucket = "index" if is_index else ("journal" if table == "audit_journal" else "other_tables")
            for row in rows:
                for cell in tuple(row):
                    folded = _fold(cell)
                    if folded and any(n in folded for n in wanted):
                        out[bucket] += 1
        if needles and self._keyed:
            # Merge records are sealed, so the cell scan above cannot read them: they are opened and
            # compared here. A record that cannot be opened counts, since it cannot be shown clean.
            out["other_tables"] += self._merge_records_holding(self._text_matcher(needles))
        return out

    def spill_purge(
        self,
        *,
        incident_id: str,
        author_id: str,
        entries: Iterable[Tuple[str, str, str]] = (),
        values: Iterable[str] = (),
        pattern: Optional[str] = None,
        new_passphrase: Optional[str] = None,
        passphrase_source: Optional[str] = None,
        commit_passphrase_source: Optional[Callable[[], Any]] = None,
        dense_caches: Iterable[Union[str, Path]] = (),
        evidence_path: Optional[Union[str, Path]] = None,
        origin: Optional[str] = None,
        redact_journal: bool = True,
        redaction_signing_key: Optional[bytes] = None,
    ) -> Dict[str, Any]:
        """Remove values from every store inside the vault file and return the evidence record.

        What to purge is named by ``entries`` (``(category, key, scope)``: the value each one holds),
        by ``values`` (the text itself) and by ``pattern`` (a case-insensitive substring looked for in
        every entry's content, key, category and metadata). Every copy of each value found is deleted
        in every scope, live or archived, and the value is tombstoned in every scope, so it cannot be
        written again or imported from a snapshot. An entry that carries a value as its category or
        in its metadata is deleted like one that holds it as content (fields the vault writes itself
        are not compared). The pattern and the values are held in memory only: they are not journaled,
        not sent to Argus and not in the record.

        With ``redact_journal`` the journal rows that name a deleted entry, carry a purged value's
        digest, or hold the pattern (as text, in their category, key or a metadata value) are redacted.
        Rows of the actions in ``JOURNAL_PROTECTED_ACTIONS`` are left as they are, because a later check
        reads them back: the ``spill_purge`` event counts them as ``journal_protected_rows``, and one
        that still holds the text keeps ``after_check.passed`` false. A vault that co-signs the
        redaction records of its older rows needs ``redaction_signing_key`` here; without it the purge
        is refused with ``ValueError`` before anything is committed.

        ``new_passphrase`` rotates the page key afterwards (:meth:`rekey`; SQLCipher vaults only, and
        checked before anything is deleted). ``commit_passphrase_source`` is called once the rekey has
        succeeded, to put the new passphrase where the next open reads it (a key file, for instance);
        the record says whether that happened, and names the destruction of the old passphrase as
        outstanding when it did not. ``dense_caches`` are paths of dense vector cache files
        (:class:`kibisis._dense.EmbedCache`) to remove the values' vectors from.

        Principal only: a request with a ``model``, ``tool`` or ``unknown`` origin is refused with
        ``PermissionError`` before anything is read. The record is returned, written to
        ``evidence_path`` (mode 0600) when one is given, noted in the journal as a ``spill_purge``
        event, and mirrored to the Argus ledger as ``kibisis.spill_purge`` with the record's SHA-256.
        """
        from . import __version__
        from ._dense import purge_texts_in_cache_file
        from ._vault_audit import JOURNAL_PROTECTED_ACTIONS, _argus_append

        requester = self._requester_class(origin)
        if requester != "principal":
            raise PermissionError(f"a {origin} request cannot run a spill purge; a person runs it")
        if not isinstance(incident_id, str) or not _INCIDENT_RE.fullmatch(incident_id):
            raise ValueError("incident_id must be 1 to 64 characters of letters, digits, '.', '_' or '-'")
        if not isinstance(author_id, str) or not _AUTHOR_RE.fullmatch(author_id):
            raise ValueError("author_id must be 1 to 128 characters of letters, digits, '.', '_', ':', '@' or '-'")
        entries = [(str(c), str(k), str(s)) for c, k, s in entries]
        values = [v for v in values if isinstance(v, str) and v]
        if pattern is not None and (not isinstance(pattern, str) or len(pattern.strip()) < 3):
            raise ValueError("pattern must be at least 3 characters")
        if not entries and not values and not pattern:
            raise ValueError("name at least one entry, value or pattern to purge")
        if getattr(self, "read_only", False) or self.db_path == ":memory:":
            raise ValueError("a spill purge needs a writable vault on disk")
        dense_caches = [str(p) for p in dense_caches]
        for cache in dense_caches:
            if not os.path.isfile(cache):
                raise FileNotFoundError(cache)

        started = time.time()
        with self._op_lock:
            if self._conn.in_transaction:
                raise ValueError("a spill purge cannot run inside a transaction")
            if new_passphrase is not None:
                self._rekey_preflight(new_passphrase)

            # Before the write transaction: an incident id or author id that would carry a value being
            # purged is refused with nothing written. The values are located once here, read-only, for
            # that question alone; the transaction below locates them again and asks again.
            reader = self._conn.cursor()
            try:
                refuse_ids_that_hold_a_value(
                    incident_id, author_id, self._spill_locate(reader, entries, values, pattern)[0], pattern
                )
            finally:
                reader.close()

            # Locate and contain: tombstones and deletes commit together, with the scrub debt.
            deleted_ids: Set[int] = set()
            protected_rows = 0
            names: Set[Tuple[str, str, str]] = set()
            scopes: Set[str] = set()
            digests: List[str] = []
            with self._write_tx() as cursor:
                located, not_found = self._spill_locate(cursor, entries, values, pattern)
                # Asked again under the write lock, before the first write: a refusal here rolls back.
                refuse_ids_that_hold_a_value(incident_id, author_id, located, pattern)
                for number, value in enumerate(located, 1):
                    val_hash, can_hash = self._digests(value)
                    for copy in self._value_copies(cursor, "*", val_hash, can_hash):
                        deleted_ids.add(copy["id"])
                        scopes.add(copy["scope"])
                        names.add((copy["scope"], copy["category"], copy["key"]))
                    self.tombstone(
                        SPILL_CATEGORY, f"{incident_id}.{number}", reason=f"spill purge {incident_id}",
                        author_id=author_id, content=value, scope="*", origin=origin,
                    )
                    digests.append(val_hash)

                # A tombstone removes the copies it compares (content, key, agent metadata). A value
                # filed as a category or in other metadata is removed here, and its journal rows are
                # then redacted by name with the rest.
                for holder in self._spill_filed_elsewhere(cursor, located):
                    cursor.execute("DELETE FROM entities WHERE id = ?", (holder["id"],))
                    if not cursor.rowcount:
                        continue
                    deleted_ids.add(holder["id"])
                    scopes.add(holder["scope"])
                    names.add((holder["scope"], holder["category"], holder["key"]))
                    self._record_audit_event(
                        cursor=cursor, action="purge", category=holder["category"], key=holder["key"],
                        scope=holder["scope"], value_sha256=holder["exact"], author_id=author_id,
                        metadata={"reason": "copy of tombstoned value", "tombstone": f"{SPILL_CATEGORY}:{incident_id}"},
                    )
                    self._owe_scrub(cursor)

                # Each tombstone above removed its value from the merge records by digest. This pass
                # removes what a digest cannot match (the value inside a longer string, or in a field
                # the write gate does not compare) and drops records that cannot be opened.
                sweep = [n for n in {_fold(v) for v in located} | ({_fold(pattern)} if pattern else set()) if n]
                if sweep:
                    self._purge_merge_records(
                        cursor, self._text_matcher(sweep), author_id=author_id, drop_unreadable=True
                    )
                if names or sweep:
                    self._purge_graph_records(cursor, names, sweep)

                if redact_journal and (names or digests or pattern is not None):
                    needle = pattern.casefold() if pattern is not None else None
                    digest_set = set(digests)
                    seqs_to_redact: List[int] = []
                    for jr in cursor.execute(
                        "SELECT sequence, action, scope, category, key, value_sha256, metadata_json "
                        "FROM audit_journal WHERE redacted = 0"
                    ).fetchall():
                        if jr["action"] == "tombstone" and jr["category"] == SPILL_CATEGORY:
                            continue
                        if not (
                            (jr["scope"], jr["category"], jr["key"]) in names
                            or jr["value_sha256"] in digest_set
                            or (needle is not None and _journal_row_holds(jr, needle))
                        ):
                            continue
                        if jr["action"] in JOURNAL_PROTECTED_ACTIONS:
                            # Another check reads this event back (an ordinary tombstone, an earlier
                            # redaction, a merge): it stays, and the count says so.
                            protected_rows += 1
                            continue
                        seqs_to_redact.append(int(jr["sequence"]))
                    if seqs_to_redact:
                        self._redact_journal_rows_in_tx(
                            cursor,
                            incident_id=incident_id,
                            author_id=author_id,
                            sequences=seqs_to_redact,
                            cause="spill_purge",
                            redaction_signing_key=redaction_signing_key,
                        )

            # Erase: indexes rebuilt, write-ahead log truncated, free pages gone.
            self.scrub()
            vectors = {"vectors_removed": 0, "links_removed": 0, "remaining": 0}
            for cache in dense_caches:
                for name, count in purge_texts_in_cache_file(cache, located).items():
                    vectors[name] += count

            rekey: Dict[str, Any] = {
                "performed": False, "old_key_fingerprint": None, "new_key_fingerprint": None,
                "old_key_opens": None, "new_key_opens": None, "passphrase_source": None,
                "passphrase_source_updated": None,
            }
            if new_passphrase is not None:
                rekey.update(self.rekey(new_passphrase, author_id=author_id, origin=origin))
                rekey["performed"] = True
                rekey["passphrase_source"] = passphrase_source or "caller"
                rekey["passphrase_source_updated"] = False
                if commit_passphrase_source is not None:
                    commit_passphrase_source()
                    rekey["passphrase_source_updated"] = True

            check: Dict[str, Any] = dict(self._spill_content_check(located, pattern))
            check["vectors"] = vectors["remaining"]
            names_retained = 0
            if names:
                for scope, category, key in names:
                    names_retained += self._conn.execute(
                        "SELECT COUNT(*) FROM audit_journal WHERE scope = ? AND category = ? AND key = ?",
                        (scope, category, key),
                    ).fetchone()[0]
            record_id = uuid.uuid4().hex
            with self._write_tx() as cursor:
                event = self._record_audit_event(
                    cursor=cursor, action="spill_purge", category=SPILL_CATEGORY, key=incident_id, scope="*",
                    value_sha256="", author_id=author_id,
                    metadata={
                        "record_id": record_id, "values": len(located), "entries_deleted": len(deleted_ids),
                        "rekeyed": bool(rekey["performed"]),
                        "content_matches_left": int(sum(check[k] for k in ("entries", "index", "journal", "other_tables"))),
                        # Journal rows the purge selected and left clear because a later check reads
                        # them back. One that holds the text itself is also in ``content_matches_left``.
                        "journal_protected_rows": int(protected_rows),
                    },
                )
            self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            wal_path = self.db_path + "-wal"
            check["freelist_count"] = int(self._conn.execute("PRAGMA freelist_count").fetchone()[0])
            check["wal_bytes"] = os.path.getsize(wal_path) if os.path.exists(wal_path) else 0
            check["scrub_debt_cleared"] = not self.scrub_owed()
            check["journal_chain_valid"] = bool(self.verify_audit_chain())
            check["passed"] = bool(
                not any(check[k] for k in ("entries", "index", "journal", "other_tables", "vectors"))
                and check["freelist_count"] == 0 and check["wal_bytes"] == 0
                and check["scrub_debt_cleared"] and check["journal_chain_valid"]
                and (not rekey["performed"] or (rekey["old_key_opens"] is False and rekey["new_key_opens"] is True))
            )

            outstanding: List[Dict[str, Any]] = [
                {"code": "journal_names_retained", "count": int(names_retained)},
                {"code": "copies_not_tracked", "count": None},
                {"code": "stores_outside_vault", "count": None},
            ]
            if not rekey["performed"]:
                outstanding.append({"code": "rekey_not_performed", "count": None})
            elif not rekey["passphrase_source_updated"]:
                outstanding.append({"code": "old_passphrase_held_by_operator", "count": None})

            keyed_digests = self._digest_key is not None
            cipher = None
            if getattr(self, "_sqlcipher_active", False):
                row = self._conn.execute("PRAGMA cipher_version").fetchone()
                cipher = str(row[0]) if row and row[0] else None
            record: Dict[str, Any] = {
                "schema": EVIDENCE_SCHEMA_ID,
                "record_id": record_id,
                "incident_id": incident_id,
                "operator": {"author_id": author_id, "origin_class": requester},
                "started_at": started,
                "finished_at": time.time(),
                "software": {"kibisis": __version__, "sqlcipher": cipher},
                "vault": {
                    "page_encryption": bool(getattr(self, "_sqlcipher_active", False)),
                    "digest_scheme": "hmac-sha256" if keyed_digests else "none",
                    "digest_key_id": self._digest_key_id(),
                },
                "scopes": sorted(scopes),
                "counts": {
                    "values": len(located),
                    "entries_deleted": len(deleted_ids),
                    "entries_not_found": int(not_found),
                    "tombstones_written": len(located),
                    "vectors_removed": int(vectors["vectors_removed"]),
                    "vector_links_removed": int(vectors["links_removed"]),
                    "dense_caches": len(dense_caches),
                },
                # A plain SHA-256 of a short value can be confirmed by guessing, so a vault with no
                # digest key lists none.
                "value_digests": list(digests) if keyed_digests else [],
                "after_check": check,
                "rekey": rekey,
                "outstanding": outstanding,
                "limits": list(LIMITS),
                "journal": {"sequence": int(event.sequence), "event_hash": event.event_hash},
                "record_mac": None,
            }
            if self._keyed:
                record["record_mac"] = {
                    "alg": "hmac-sha256", "key_id": self._digest_key_id(), "value": self._evidence_mac(record),
                }
            data = serialize_record(record)
            if evidence_path is not None:
                _write_private(evidence_path, data)
            _argus_append(ARGUS_EVENT_TYPE, author_id, {
                "schema": EVIDENCE_SCHEMA_ID, "incident_id": incident_id, "record_id": record_id,
                "record_sha256": hashlib.sha256(data).hexdigest(), "values": len(located),
                "entries_deleted": len(deleted_ids), "rekeyed": bool(rekey["performed"]),
                "passed": bool(check["passed"]), "journal_sequence": int(event.sequence),
            })
            return record

    def _evidence_mac(self, record: Dict[str, Any]) -> str:
        body = {k: v for k, v in record.items() if k != "record_mac"}
        return hmac.new(self._signing_key, _RECORD_MAC_LABEL + _canonical(body), hashlib.sha256).hexdigest()

    def verify_evidence_record(self, record: Dict[str, Any]) -> bool:
        """True when ``record`` carries this vault's MAC over its contents as they stand."""
        mac = record.get("record_mac") if isinstance(record, dict) else None
        if not self._keyed or not isinstance(mac, dict) or not isinstance(mac.get("value"), str):
            return False
        return hmac.compare_digest(mac["value"], self._evidence_mac(record))

    def _purge_graph_records(
        self,
        cursor: Any,
        names: Set[Tuple[str, str, str]],
        sweep: Sequence[str],
    ) -> None:
        """Remove edges and inverted anchors tied to purged entries or holding purged text."""
        def _holds(text: Optional[str]) -> bool:
            if not text or not sweep:
                return False
            folded = _fold(text)
            return any(needle in folded for needle in sweep)

        tables = {
            str(r[0]) for r in cursor.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()
        }
        if "entity_edges" in tables:
            edge_ids: List[int] = []
            for row in cursor.execute(
                "SELECT id, scope, source_category, source_key, target_category, target_key, metadata_json "
                "FROM entity_edges"
            ).fetchall():
                src_ref = (row["scope"], row["source_category"], row["source_key"])
                tgt_ref = (row["scope"], row["target_category"], row["target_key"])
                matched = src_ref in names or tgt_ref in names
                if not matched and sweep:
                    matched = any(
                        _holds(text)
                        for text in (
                            row["source_category"],
                            row["source_key"],
                            row["target_category"],
                            row["target_key"],
                            row["metadata_json"] or "",
                        )
                    )
                if matched:
                    edge_ids.append(int(row["id"]))
            for start in range(0, len(edge_ids), 500):
                chunk = edge_ids[start:start + 500]
                marks = ",".join("?" for _ in chunk)
                cursor.execute(f"DELETE FROM entity_edges WHERE id IN ({marks})", chunk)

        if "entity_anchors" in tables:
            for scope, category, key in names:
                cursor.execute(
                    "DELETE FROM entity_anchors WHERE scope = ? AND category = ? AND key = ?",
                    (scope, category, key),
                )
            if sweep:
                anchor_rows: List[Tuple[str, str, str, str]] = []
                for row in cursor.execute("SELECT anchor, scope, category, key FROM entity_anchors").fetchall():
                    if any(_holds(text) for text in (row["anchor"], row["category"], row["key"])):
                        anchor_rows.append((row["anchor"], row["scope"], row["category"], row["key"]))
                for anchor, scope, category, key in anchor_rows:
                    cursor.execute(
                        "DELETE FROM entity_anchors WHERE anchor = ? AND scope = ? AND category = ? AND key = ?",
                        (anchor, scope, category, key),
                    )
