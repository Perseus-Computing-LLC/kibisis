"""R8 — Symmetric 3-way merge and conflict resolution for disconnected Kibisis vaults.

Two vaults with distinct identities (and optionally distinct passphrases / keys) can diverge
offline and synchronize symmetrically:

1. Preflight fails closed: principal-only authority, both audit chains must verify, self-merge
   and identical-``vault_id`` clones are refused, and the peer must continue the journal history
   merged last (an older copy of the peer, or a copy that went its own way, is refused).
2. Tombstones (including ``spill_purge``) reach the receiving vault with the reach they have in the
   vault that made them: peer tombstones are unsealed with the peer's key, re-keyed under the local
   vault's digest and signing keys, and matching local entries (by content, key or caller metadata,
   in the tombstone's scope) are purged, unless a request of the tombstone's class could not have
   deleted them. Spill tombstones also trigger N2 journal redaction + ``scrub()``. A peer tombstone
   that cannot be carried over refuses the merge.
3. Entity 3-way merge compares Local (``A``) and Peer (``B``) against their last common baseline
   stored in ``merge_peers``:
   - Unchanged on ``A``, changed on ``B`` -> apply ``B`` through the tombstone gate. ``verified`` is
     kept only when the entry's attestations meet the quorum in force here; model-origin entries
     are never auto-promoted.
   - Changed identically on both -> converged; reconcile review state (``verified`` vs
     ``disputed`` is held as an ``epistemic_divergence`` conflict).
   - Divergent edits or edit-vs-archive -> held in ``merge_conflicts`` without overwriting ``A``.
4. Both vaults keep their own independent Format 4 audit chains. ``merge_vaults(A, B)`` captures
   pre-merge snapshots of both sides so bidirectional sync is strictly commutative.

Everything a merge decides on is read inside the one write transaction that applies it. Merge
records (conflict snapshots and baselines) hold whole entries: they are sealed under the vault's
key, never read on trust, and cleaned by every tombstone and spill purge as ``entities`` is.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import time
import uuid
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable, Dict, Iterator, List, Optional, Set, Tuple

from .models import EpistemicState
from ._vault_crypto import VaultIntegrityError, value_digests
from ._vault_review import ORIGIN_CLASSES, _class_rank, _row_origin_class
from ._vault_spill import SPILL_CATEGORY
from ._vault_tombstone import CALLER_METADATA_KEY, protected_reason, string_leaves

if TYPE_CHECKING:
    from .vault import SQLiteMemoryVault

# Metadata keys that belong to local bookkeeping / provenance rather than semantic content.
_EPHEMERAL_META_KEYS = frozenset(
    {
        "author_id",
        "human_reviews",
        "attestations",
        "last_verified_at",
        "supersession_approved_by",
        "pending_supersession_by",
        "verification_pending",
        "quorum_at_verification",
        "trust_capped_from",
        "merged_from_vault_id",
        "merged_peer_head_hash",
    }
)

#: Review records that belong to one content: dropped when a person writes new content by hand.
_REVIEW_META_KEYS = (
    "human_reviews", "attestations", "last_verified_at", "verification_pending", "quorum_at_verification",
    "trust_capped_from",
)

_MERGE_AAD_PREFIX = b"kibisis:r8:merge:"

#: What a vault that has no ``vault_id`` yet reports (a read-only open, a dry run): never stored.
_UNASSIGNED = "unassigned"

_SNAPSHOT_SIDES = ("local", "peer", "base")


class _DryRun(Exception):
    """Raised inside the merge transaction of a dry run so everything it did is rolled back."""

    def __init__(self, summary: Dict[str, Any]) -> None:
        super().__init__("dry run")
        self.summary = summary


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _semantic_meta(meta: Dict[str, Any]) -> Dict[str, Any]:
    return {k: v for k, v in (meta or {}).items() if k not in _EPHEMERAL_META_KEYS}


def _entity_signature(snap: Dict[str, Any]) -> Tuple[Any, ...]:
    """Logical content/lifecycle signature for 3-way merge equality."""
    exact_hex, _ = value_digests(snap["content"])
    return (
        exact_hex,
        bool(snap["archived"]),
        snap.get("valid_from"),
        snap.get("valid_until"),
        hashlib.sha256(_canonical_json(_semantic_meta(snap.get("metadata") or {})).encode("utf-8")).hexdigest(),
    )


def _merge_epistemic(state_a: str, state_b: str) -> Tuple[Optional[str], bool]:
    """Reconcile epistemic states when content signatures match.

    Returns ``(merged_state, is_conflict)``.
    ``verified`` vs ``disputed`` is a hard conflict; ``revoked`` wins over non-revoked;
    ``verified`` or ``disputed`` wins over ``candidate``.
    """
    if state_a == state_b:
        return state_a, False
    pair = {state_a, state_b}
    if pair == {EpistemicState.VERIFIED.value, EpistemicState.DISPUTED.value}:
        return None, True
    if EpistemicState.REVOKED.value in pair:
        return EpistemicState.REVOKED.value, False
    if EpistemicState.VERIFIED.value in pair:
        return EpistemicState.VERIFIED.value, False
    if EpistemicState.DISPUTED.value in pair:
        return EpistemicState.DISPUTED.value, False
    return state_a, False


def _same_db_file(path_a: Any, path_b: Any) -> bool:
    sa, sb = str(path_a), str(path_b)
    if sa == ":memory:" or sb == ":memory:":
        return False
    try:
        return os.path.samefile(sa, sb)
    except OSError:
        return Path(sa).resolve() == Path(sb).resolve()


def _snapshot_row(snap: Dict[str, Any]) -> Dict[str, Any]:
    """A captured entry in the shape the removal rules read (state, metadata, origin)."""
    return {
        "epistemic_state": snap.get("epistemic_state"),
        "metadata_json": json.dumps(snap.get("metadata") or {}),
        "origin": snap.get("origin") or "unknown",
    }


def _snapshot_text(snap: Dict[str, Any]) -> List[str]:
    """Every string a captured entry holds: content, key, category, scope and all metadata strings."""
    texts = [str(snap.get(name) or "") for name in ("content", "key", "category", "scope")]
    texts.extend(string_leaves(snap.get("metadata") or {}))
    return [t for t in texts if t]


def _distinct(items: Any) -> List[Any]:
    """``items`` without repeats, in first-seen order (items are JSON values)."""
    out: List[Any] = []
    seen: Set[str] = set()
    for item in items or []:
        mark = _canonical_json(item)
        if mark not in seen:
            seen.add(mark)
            out.append(item)
    return out


def _is_confidential(meta: Optional[Dict[str, Any]]) -> bool:
    """True when an entry's metadata marks it confidential, at the top level or in the caller's own
    metadata (the two places the layers above the vault file it)."""
    for holder in (meta or {}, (meta or {}).get(CALLER_METADATA_KEY) or {}):
        if not isinstance(holder, dict):
            continue
        if holder.get("confidential") is True:
            return True
        value = holder.get("sensitivity")
        if isinstance(value, str) and value.strip().casefold() == "confidential":
            return True
    return False


def _same_entry(one: Optional[Dict[str, Any]], other: Optional[Dict[str, Any]]) -> bool:
    if one is None or other is None:
        return one is None and other is None
    return _entity_signature(one) == _entity_signature(other) and one.get("epistemic_state") == other.get(
        "epistemic_state"
    )


class MergeMixin:
    """Symmetric 3-way merge and conflict resolution methods mixed into SQLiteMemoryVault."""

    def _peek_vault_id(self: Any) -> Optional[str]:
        """The stored ``vault_id``, or None when none has been assigned (reads only).

        While the meta MAC verifies only over the legacy key set the stored id is not covered by it
        (a read-only open cannot re-sign), so it is reported as not assigned: a file writer could
        otherwise name the vault as any peer's."""
        if getattr(self, "_meta_mac_legacy", False):
            return None
        existing = self._meta("vault_id")
        return str(existing) if existing else None

    @property
    def vault_id(self: Any) -> str:
        """Stable UUIDv4 identifying this vault file across disconnected merges.

        A keyed vault is given one (bound by the ``vault_meta`` MAC) at its first writable open; a
        vault opened without a passphrase gets it the first time this is read on a writable handle.
        A read-only open of a vault that has none reports ``'unassigned'``: an id made up for the
        call would differ on every read and could never match a baseline."""
        existing = self._peek_vault_id()
        if existing:
            return existing
        if getattr(self, "read_only", False):
            return _UNASSIGNED
        new_id = str(uuid.uuid4())
        with self._write_tx() as cursor:
            # Re-check inside write tx in case another handle wrote it concurrently.
            cur_val = self._meta("vault_id")
            if cur_val:
                return str(cur_val)
            self._set_meta(cursor, "vault_id", new_id)
            self._write_meta_mac(cursor)
        return new_id

    def rotate_vault_id(self: Any, *, author_id: Optional[str] = None, origin: str = "user") -> str:
        """Assign a fresh ``vault_id`` (use after cloning a vault file with ``cp`` so it can merge).

        Principal only, and journaled: the id is what every peer's baseline and cursor are kept
        under, so a new one makes this vault a stranger to all of them."""
        if self._requester_class(origin) != "principal":
            raise PermissionError("rotating the vault_id requires principal authority (origin='user')")
        new_id = str(uuid.uuid4())
        with self._write_tx() as cursor:
            previous = self._meta("vault_id")
            self._set_meta(cursor, "vault_id", new_id)
            self._write_meta_mac(cursor)
            self._record_audit_event(
                cursor=cursor,
                action="vault_id_rotated",
                category="_merge",
                key=new_id,
                scope="*",
                value_sha256="",
                author_id=author_id,
                metadata={"previous_vault_id": str(previous) if previous else "", "vault_id": new_id},
            )
        return new_id

    # ------------------------------------------------------------------ merge records

    def _seal_merge_blob(self: Any, aad_tag: str, payload: Dict[str, Any]) -> str:
        raw = _canonical_json(payload).encode("utf-8")
        if self._keyed and self.crypto_provider is not None and self.passphrase:
            env = self.crypto_provider.encrypt(raw, self.passphrase, aad=_MERGE_AAD_PREFIX + aad_tag.encode("utf-8"))
            return env.model_dump_json()
        return raw.decode("utf-8")

    def _open_merge_blob(self: Any, aad_tag: str, stored: Optional[str]) -> Optional[Dict[str, Any]]:
        """Open a stored merge record (a conflict snapshot or a baseline).

        In a keyed vault the record must open under the vault's key with the tag it was sealed for.
        Anything else (plain JSON written into the column, a record sealed for another conflict or
        another role, a cut envelope) raises :class:`VaultIntegrityError`: ``take_peer`` applies a
        conflict record to the vault and a baseline decides what the next merge overwrites, so
        neither is read on trust."""
        if not stored:
            return None
        what = aad_tag.split(":", 1)[0]
        if self._keyed and self.crypto_provider is not None and self.passphrase:
            from .models import EncryptedEnvelope

            try:
                env = EncryptedEnvelope.model_validate_json(stored)
                raw = self.crypto_provider.decrypt(
                    env, self.passphrase, aad=_MERGE_AAD_PREFIX + aad_tag.encode("utf-8")
                )
                opened = json.loads(raw.decode("utf-8"))
            except Exception:
                raise VaultIntegrityError(
                    f"{self.db_path}: a merge {what} record does not open under this vault's key: it was "
                    "changed or written outside kibisis"
                ) from None
        else:
            try:
                opened = json.loads(stored)
            except ValueError:
                raise VaultIntegrityError(f"{self.db_path}: a merge {what} record is not readable") from None
        if not isinstance(opened, dict):
            raise VaultIntegrityError(f"{self.db_path}: a merge {what} record has the wrong shape")
        return opened

    def _drop_unsealed_merge_records(self: Any, cursor: Any, author_id: Optional[str] = None) -> int:
        """Discard merge records that are not sealed under this vault's key (written while the vault
        had none). Called when a keyless file is adopted under a key. Unlike an entry, such a record
        carries no signature to check before sealing it, so it is not kept: a conflict it belonged to is closed
        and a baseline is removed (journaled as ``merge_peer_reset``; the next merge with that peer
        holds every difference as a conflict). Returns how many records went."""
        if not (self._keyed and self.crypto_provider is not None and self.passphrase):
            return 0
        dropped = 0
        now = time.time()
        for r in cursor.execute(
            "SELECT conflict_id, local_envelope_json, peer_envelope_json, base_envelope_json FROM merge_conflicts"
        ).fetchall():
            cid = r["conflict_id"]
            bad = 0
            for side in _SNAPSHOT_SIDES:
                try:
                    self._open_merge_blob(f"conflict:{cid}:{side}", r[f"{side}_envelope_json"])
                except VaultIntegrityError:
                    bad += 1
            if bad:
                dropped += 1  # one record, however many of its snapshots were unsealed
                self._close_conflict(cursor, cid, "purged", author_id, "closed: its record was not sealed", now)
        for r in cursor.execute("SELECT peer_vault_id, baseline_envelope_json FROM merge_peers").fetchall():
            try:
                self._open_merge_blob(f"baseline:{r['peer_vault_id']}", r["baseline_envelope_json"])
            except VaultIntegrityError:
                dropped += 1
                self._reset_merge_peer_in_tx(cursor, r["peer_vault_id"], author_id, "baseline was not sealed")
        if dropped:
            self._owe_scrub(cursor)
        return dropped

    def _journal_conflict_closed(
        self: Any, cursor: Any, conflict_id: str, status: str, author_id: Optional[str]
    ) -> None:
        """Journal that a conflict left the open set. The event names the conflict only (no entry
        name, no note), so it never has to be redacted and ``_journaled_open_conflicts`` can rely
        on it."""
        self._record_audit_event(
            cursor=cursor,
            action="merge_conflict_closed",
            category="_merge",
            key=conflict_id,
            scope="*",
            value_sha256="",
            author_id=author_id,
            metadata={"conflict_id": conflict_id, "status": status},
        )

    def _merge_tables_present(self: Any) -> bool:
        """False only on a read-only open of a file written before the merge tables existed (a
        writable open creates them). Such a vault has no merge records; its journal still says
        whether a merge ever left a conflict open."""
        if not getattr(self, "read_only", False):
            return True
        return bool(self._table_exists("merge_conflicts") and self._table_exists("merge_peers"))

    def _journaled_open_conflicts(self: Any, cursor: Any) -> Dict[str, str]:
        """The open conflicts as the journal records them: ``{conflict_id: peer_vault_id}``.

        ``merge_conflicts`` rows carry no MAC and ``status`` is a plain column, so the table alone
        cannot say which conflicts are open: a writer to the file could delete a row, mark it
        resolved, or put a resolved one back. The journal can: every ``vault_merge`` event lists the
        conflicts that merge left open, and every way out of the open set writes a
        ``merge_conflict_closed`` event. The rows read here are not verified one by one; a forged or
        removed journal row is what ``verify_audit_chain`` reports."""
        opened: Dict[str, str] = {}
        rows = cursor.execute(
            f"SELECT sequence, action, key, metadata_json, {self._journal_redacted_sql()} AS redacted FROM audit_journal "
            "WHERE (category = '_merge' AND action IN ('vault_merge', 'merge_conflict_closed')) "
            "OR action = 'merge_conflict_resolved' ORDER BY sequence ASC"
        ).fetchall()
        for r in rows:
            action = r["action"]
            try:
                meta = json.loads(r["metadata_json"] or "{}")
            except ValueError:
                meta = None
            if action == "merge_conflict_resolved":
                # Carries the entry's name, so a purge may redact it; the closed event written with
                # it is the record relied on. Read when present for conflicts resolved before the
                # closed event existed.
                if isinstance(meta, dict) and not r["redacted"]:
                    opened.pop(str(meta.get("conflict_id")), None)
                continue
            if r["redacted"] or not isinstance(meta, dict):
                # The flag is a plain column: it is never a reason to skip an event.
                raise VaultIntegrityError(
                    f"{self.db_path}: journal row {r['sequence']} ({action}) is marked redacted or is not "
                    "readable; the set of open merge conflicts cannot be established"
                )
            if action == "vault_merge":
                ids = meta.get("conflict_ids") or []
                if not isinstance(ids, list):
                    raise VaultIntegrityError(
                        f"{self.db_path}: journal row {r['sequence']} (vault_merge) has the wrong shape"
                    )
                for cid in ids:
                    opened[str(cid)] = str(r["key"])
            else:
                opened.pop(str(r["key"]), None)
        return opened

    def _check_open_conflicts(self: Any, cursor: Any) -> None:
        """Raise :class:`VaultIntegrityError` when the open rows of ``merge_conflicts`` are not the
        open conflicts the journal records (see ``_journaled_open_conflicts``)."""
        expected = self._journaled_open_conflicts(cursor)
        actual = set()
        if self._merge_tables_present():
            actual = {
                str(r["conflict_id"])
                for r in cursor.execute("SELECT conflict_id FROM merge_conflicts WHERE status = 'open'").fetchall()
            }
        missing = sorted(set(expected) - actual)
        extra = sorted(actual - set(expected))
        if not missing and not extra:
            return
        peers = sorted({expected[cid] for cid in missing})
        parts = []
        if missing:
            parts.append(
                f"{len(missing)} conflict(s) the journal records as open are missing or marked closed "
                f"({', '.join(missing[:5])}; peer vault(s) {', '.join(peers)})"
            )
        if extra:
            parts.append(f"{len(extra)} open conflict(s) were not opened by a journaled merge ({', '.join(extra[:5])})")
        raise VaultIntegrityError(
            f"{self.db_path}: merge_conflicts does not match the journal: {'; '.join(parts)}. The table was "
            "changed outside kibisis. The next merge closes open rows no journaled merge opened; a merge with "
            "the peer vault finds a lost conflict again and records the loss."
        )

    def _close_conflict(
        self: Any, cursor: Any, conflict_id: str, status: str, author_id: Optional[str], note: str, now: float,
        *, blank_name: bool = False,
    ) -> None:
        """Close a conflict and clear its snapshots: a closed conflict keeps no entry text, so a
        status edited back to ``open`` has nothing to apply. A conflict that was open is journaled
        as closed.

        ``blank_name`` also clears the entry's category and key from the record. A purge sets it:
        the value being removed may be part of the entry's name, and the row would keep it in
        clear. The journal still says, by conflict id, that the conflict left the open set."""
        was = cursor.execute("SELECT status FROM merge_conflicts WHERE conflict_id = ?", (conflict_id,)).fetchone()
        if was is not None and was["status"] == "open":
            self._journal_conflict_closed(cursor, conflict_id, status, author_id)
        cursor.execute(
            """
            UPDATE merge_conflicts
            SET local_envelope_json = '', peer_envelope_json = '', base_envelope_json = NULL,
                status = ?, resolved_at = ?, resolved_by = ?, resolution_note = ?
            WHERE conflict_id = ?
            """,
            (status, now, author_id, note, conflict_id),
        )
        if blank_name:
            cursor.execute("UPDATE merge_conflicts SET category = '', key = '' WHERE conflict_id = ?", (conflict_id,))

    def _snapshot_digests(self: Any, snap: Dict[str, Any]) -> List[Tuple[str, str]]:
        """Digests of every place a captured entry holds a value: the ones the write gate matches."""
        return self._entry_digests(
            str(snap.get("key") or ""), str(snap.get("content") or ""), snap.get("metadata") or {}
        )

    def _digest_matcher(
        self: Any, scope: str, stored_exact: str, stored_canonical: str
    ) -> Callable[[Dict[str, Any]], bool]:
        """A snapshot test: does the entry, in the tombstone's scope, hold the value with these digests?"""

        def matches(snap: Dict[str, Any]) -> bool:
            if scope != "*" and snap.get("scope") != scope:
                return False
            return any(
                exact == stored_exact or (bool(stored_canonical) and canonical == stored_canonical)
                for exact, canonical in self._snapshot_digests(snap)
            )

        return matches

    def _merge_gate(self: Any, cursor: Any, snap: Dict[str, Any]) -> Tuple[Optional[Any], List[Any]]:
        """The tombstone gate for an entry a merge or a conflict resolution is about to store.

        Returns ``(blocking, lifted)``: ``blocking`` is a tombstone that refuses the entry (None when
        none does) and ``lifted`` the tombstones the write overrides. The rule is the one a tombstone
        request meets in a single vault (:func:`~kibisis._vault_tombstone.protected_reason`): a
        tombstone refuses an entry its class could have deleted, and an entry it could not have
        deleted (a person's, against an agent's tombstone) overrides it."""
        cursor.execute("SELECT EXISTS (SELECT 1 FROM rejected_value_tombstones)")
        if not cursor.fetchone()[0]:
            return None, []
        tombs = self._tombstones_matching(cursor, snap["scope"], self._snapshot_digests(snap))
        row = _snapshot_row(snap)
        for tomb in tombs:
            if protected_reason(row, tomb["origin_class"] or "principal") is None:
                return tomb, []
        return None, tombs

    def _refuse_tombstoned(self: Any, cursor: Any, snap: Dict[str, Any], author_id: Optional[str]) -> List[Any]:
        """Raise :class:`~kibisis.vault.TombstonedValueError` when a tombstone refuses ``snap``;
        otherwise return the lower-class tombstones the write lifts."""
        from .vault import TombstonedValueError  # vault.py imports this module

        blocking, lifted = self._merge_gate(cursor, snap)
        if blocking is not None:
            raise TombstonedValueError(
                f"Write rejected by tombstone: entity '{snap['category']}:{snap['key']}' [scope={snap['scope']}] "
                f"holds a rejected value (digest: {blocking['value_sha256'][:12]}..., tombstone class: "
                f"{blocking['origin_class']})",
                category=snap["category"],
                key=snap["key"],
                scope=snap["scope"],
                digest=blocking["value_sha256"],
                author_id=author_id,
            )
        return lifted

    def _purge_merge_records(
        self: Any,
        cursor: Any,
        matches: Callable[[Dict[str, Any]], bool],
        *,
        requester_class: str = "principal",
        author_id: Optional[str] = None,
        drop_unreadable: bool = False,
    ) -> int:
        """Remove every snapshot ``matches`` accepts from the merge records; return how many went.

        Conflict snapshots and baselines hold whole entries (content, key, metadata), so a value that
        is tombstoned or spill-purged has to leave them as it leaves ``entities``. A conflict that
        held the value is closed (status ``purged``) with all its snapshots cleared; a baseline loses
        the entry. A snapshot a ``requester_class`` request could not delete as a stored entry stays,
        as the entry would.

        A record that cannot be opened cannot be shown to be clean. It is left alone (the next read of
        it raises) unless ``drop_unreadable`` is set, as a spill purge sets it: then such a conflict is
        closed and such a baseline is removed (journaled as ``merge_peer_reset``)."""
        removed = 0
        now = time.time()

        def hit(snap: Optional[Dict[str, Any]]) -> bool:
            return bool(snap) and matches(snap) and protected_reason(_snapshot_row(snap), requester_class) is None

        for r in cursor.execute(
            "SELECT conflict_id, local_envelope_json, peer_envelope_json, base_envelope_json FROM merge_conflicts"
        ).fetchall():
            cid = r["conflict_id"]
            hits = 0
            for side in _SNAPSHOT_SIDES:
                try:
                    snap = self._open_merge_blob(f"conflict:{cid}:{side}", r[f"{side}_envelope_json"])
                except VaultIntegrityError:
                    hits += 1 if drop_unreadable else 0
                    continue
                if hit(snap):
                    hits += 1
            if hits:
                removed += hits
                self._close_conflict(
                    cursor, cid, "purged", author_id, "closed: a value it held was removed from the vault", now,
                    blank_name=True,
                )
        for r in cursor.execute("SELECT peer_vault_id, baseline_envelope_json FROM merge_peers").fetchall():
            pid = r["peer_vault_id"]
            try:
                payload = self._open_merge_blob(f"baseline:{pid}", r["baseline_envelope_json"]) or {}
            except VaultIntegrityError:
                if drop_unreadable:
                    removed += 1
                    self._reset_merge_peer_in_tx(cursor, pid, author_id, "baseline was not readable at a purge")
                continue  # otherwise left as it is: the next merge with that peer refuses it
            entries = list(payload.get("entries") or [])
            kept = [e for e in entries if not hit(e)]
            if len(kept) != len(entries):
                removed += len(entries) - len(kept)
                cursor.execute(
                    "UPDATE merge_peers SET baseline_envelope_json = ? WHERE peer_vault_id = ?",
                    (self._seal_merge_blob(f"baseline:{pid}", dict(payload, entries=kept)), pid),
                )
        if removed:
            self._owe_scrub(cursor)
        return removed

    def _merge_record_snapshots(self: Any, cursor: Any) -> Iterator[Optional[Dict[str, Any]]]:
        """Every snapshot the merge records hold; None stands for one that cannot be opened."""
        for r in cursor.execute(
            "SELECT conflict_id, local_envelope_json, peer_envelope_json, base_envelope_json FROM merge_conflicts"
        ).fetchall():
            for side in _SNAPSHOT_SIDES:
                stored = r[f"{side}_envelope_json"]
                if not stored:
                    continue
                try:
                    yield self._open_merge_blob(f"conflict:{r['conflict_id']}:{side}", stored)
                except VaultIntegrityError:
                    yield None
        for r in cursor.execute("SELECT peer_vault_id, baseline_envelope_json FROM merge_peers").fetchall():
            try:
                payload = self._open_merge_blob(f"baseline:{r['peer_vault_id']}", r["baseline_envelope_json"]) or {}
            except VaultIntegrityError:
                yield None
                continue
            yield from (payload.get("entries") or [])

    @staticmethod
    def _text_matcher(needles: List[bytes]) -> Callable[[Dict[str, Any]], bool]:
        """A snapshot test: does any string the entry holds (content, name, any metadata string)
        contain one of ``needles`` (case-folded UTF-8, as a spill purge's after-check compares)?"""

        def matches(snap: Dict[str, Any]) -> bool:
            for text in _snapshot_text(snap):
                folded = text.casefold().encode("utf-8", "replace")
                if any(n in folded for n in needles):
                    return True
            return False

        return matches

    def _merge_records_holding(self: Any, matches: Callable[[Dict[str, Any]], bool]) -> int:
        """How many merge-record snapshots ``matches`` accepts (reads only; a purge's after-check).
        A record that cannot be opened counts: it cannot be shown to be clean."""
        return sum(1 for snap in self._merge_record_snapshots(self._conn.cursor()) if snap is None or matches(snap))

    # ------------------------------------------------------------------ state capture

    @contextlib.contextmanager
    def _merge_read(self: Any) -> Iterator[Any]:
        """A cursor that sees one consistent state: the caller's open transaction, or a read
        transaction opened for the block and rolled back after it (nothing is written in it)."""
        with self._op_lock:
            cur = self._conn.cursor()
            if self._conn.in_transaction:
                yield cur
                return
            cur.execute("BEGIN")
            try:
                yield cur
            finally:
                if self._conn.in_transaction:
                    self._conn.rollback()

    def _read_merge_state(
        self: Any, cursor: Any, scope: Optional[str] = None
    ) -> Dict[Tuple[str, str, str], Dict[str, Any]]:
        """Every entry in ``scope`` (all scopes for None or ``'*'``), opened, keyed by locator."""
        columns = (
            "id, category, key, content, metadata_json, version, created_at, updated_at, archived, scope, "
            "is_encrypted, encrypted_envelope_json, valid_from, valid_until, epistemic_state, tenant_sig, origin"
        )
        if scope and scope != "*":
            rows = cursor.execute(f"SELECT {columns} FROM entities WHERE scope = ?", (scope,)).fetchall()
        else:
            rows = cursor.execute(f"SELECT {columns} FROM entities").fetchall()
        entities: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
        for r in rows:
            content = self._open_entry(r)
            meta = json.loads(r["metadata_json"]) if r["metadata_json"] else {}
            entities[(r["scope"], r["category"], r["key"])] = {
                "scope": r["scope"],
                "category": r["category"],
                "key": r["key"],
                "content": content,
                "metadata": meta,
                "version": int(r["version"]),
                "created_at": float(r["created_at"]),
                "updated_at": float(r["updated_at"]),
                "archived": bool(r["archived"]),
                "valid_from": r["valid_from"],
                "valid_until": r["valid_until"],
                "epistemic_state": r["epistemic_state"],
                "origin": r["origin"] or "unknown",
            }
        return entities

    def _capture_merge_state(
        self: Any, *, scope: Optional[str] = None, anchor_seq: Optional[int] = None, assign_id: bool = True
    ) -> Dict[str, Any]:
        """Extract an in-memory, decrypted snapshot of this vault's entities, tombstones, and head.

        Used both for one-way ``merge_from`` and pre-capture in bidirectional ``merge_vaults``. Read
        in one transaction, so entries, tombstones and the journal head describe one state. Each
        tombstone row is checked against its MAC before it is handed to another vault, and comes with
        its plain digests (the only form another vault's key can re-key); a row that has none is still
        listed, and the receiving vault refuses the merge rather than leave it behind.

        ``anchors`` maps journal sequences to event hashes, for the receiving vault's check that this
        is the vault it merged before and not an older copy: the one sequence ``anchor_seq`` when
        given (the receiving vault's cursor), every sequence otherwise. ``assign_id=False`` (a dry
        run) leaves a vault that has no ``vault_id`` yet without one.
        """
        if assign_id and not getattr(self, "read_only", False):
            vault_id: Optional[str] = self.vault_id
        else:
            vault_id = self._peek_vault_id()
        with self._merge_read() as cur:
            entities = self._read_merge_state(cur, scope)
            tomb_columns = (
                "id, category, key, value_sha256, canonical_sha256, reason, author_id, created_at, scope, "
                "sealed_digests, origin_class, tombstone_mac"
            )
            if scope and scope != "*":
                t_rows = cur.execute(
                    f"SELECT {tomb_columns} FROM rejected_value_tombstones WHERE scope = ? OR scope = '*' ORDER BY id",
                    (scope,),
                ).fetchall()
            else:
                t_rows = cur.execute(f"SELECT {tomb_columns} FROM rejected_value_tombstones ORDER BY id").fetchall()

            tombstones: List[Dict[str, Any]] = []
            for r in t_rows:
                self._verify_tombstone_row(r)
                plain_exact: Optional[str] = None
                plain_canon: Optional[str] = None
                if r["sealed_digests"]:
                    unsealed = self._unseal_digests(r["scope"], r["category"], r["key"], r["sealed_digests"])
                    if unsealed is not None:
                        plain_exact, plain_canon = unsealed
                elif not self._keyed:
                    plain_exact = r["value_sha256"]
                    plain_canon = r["canonical_sha256"] or ""
                origin_class = r["origin_class"] if r["origin_class"] in ORIGIN_CLASSES else "principal"
                tombstones.append(
                    {
                        "scope": r["scope"],
                        "category": r["category"],
                        "key": r["key"],
                        "plain_exact": plain_exact,
                        "plain_canonical": plain_canon,
                        "value_sha256": r["value_sha256"],
                        "canonical_sha256": r["canonical_sha256"] or "",
                        "reason": r["reason"],
                        "author_id": r["author_id"],
                        "created_at": float(r["created_at"]),
                        "origin_class": origin_class,
                        # A spill purge is a principal's act filed under its own category. The reason
                        # is a caller's free text and decides nothing: read as a spill marker, it let
                        # any tombstone request have the receiving vault redact journal rows.
                        "is_spill": r["category"] == SPILL_CATEGORY and origin_class == "principal",
                    }
                )

            head = cur.execute("SELECT sequence, event_hash FROM audit_head WHERE id = 1").fetchone()
            head_seq = int(head["sequence"]) if head is not None else 0
            head_hash = str(head["event_hash"]) if head is not None else "0" * 64
            if anchor_seq is None:
                a_rows = cur.execute("SELECT sequence, event_hash FROM audit_journal").fetchall()
            else:
                a_rows = cur.execute(
                    "SELECT sequence, event_hash FROM audit_journal WHERE sequence = ?", (int(anchor_seq),)
                ).fetchall()

            return {
                "vault_id": vault_id,
                "head_seq": head_seq,
                "head_hash": head_hash,
                "entities": entities,
                "tombstones": tombstones,
                "anchors": {int(r["sequence"]): str(r["event_hash"]) for r in a_rows},
            }

    def _merge_cursor_seq(self: Any, peer_vault_id: Optional[str]) -> Optional[int]:
        """The peer journal sequence this vault last merged from ``peer_vault_id`` (None when never)."""
        if not peer_vault_id:
            return None
        row = self._conn.execute(
            "SELECT last_peer_head_seq FROM merge_peers WHERE peer_vault_id = ?", (peer_vault_id,)
        ).fetchone()
        return int(row["last_peer_head_seq"]) if row is not None else None

    def _check_merge_cursor(self: Any, cursor: Any, peer_vault_id: str, peer_state: Dict[str, Any]) -> None:
        """Refuse a merge whose bookkeeping or peer does not continue the last merge with that peer.

        The cursor columns of ``merge_peers`` are plain. What authenticates them is the sealed
        baseline (which repeats them) and the journal's last ``vault_merge`` event for the peer (which
        names the baseline and the peer head). A row that disagrees with either, or is missing while
        the journal records a merge, raises :class:`VaultIntegrityError`. The peer must then be the
        same vault at or past the head merged last: an older head, or a different event at the merged
        sequence (a copy that went its own way, a rewound file), raises ``ValueError``. Without this
        the stale side of every entry counts as "changed on the peer" and overwrites the newer one."""
        peer_row = cursor.execute("SELECT * FROM merge_peers WHERE peer_vault_id = ?", (peer_vault_id,)).fetchone()
        last_event = cursor.execute(
            "SELECT action, metadata_json, COALESCE(redacted, 0) AS redacted FROM audit_journal "
            "WHERE category = '_merge' AND key = ? AND action IN ('vault_merge', 'merge_peer_reset') "
            "ORDER BY sequence DESC LIMIT 1",
            (peer_vault_id,),
        ).fetchone()
        journaled: Optional[Dict[str, Any]] = None
        if last_event is not None and last_event["action"] == "vault_merge":
            if last_event["redacted"]:
                # The flag is a plain column and merge events are never redacted: skipping the event
                # because of it would let a writer to the file switch this check off.
                raise VaultIntegrityError(
                    f"{self.db_path}: the journal's last merge event for vault {peer_vault_id} is marked "
                    "redacted; the merge cursor cannot be checked"
                )
            try:
                journaled = json.loads(last_event["metadata_json"] or "{}")
            except ValueError:
                journaled = {}
            if not isinstance(journaled, dict):
                journaled = {}
        remedy = (
            f"reset_merge_peer({peer_vault_id!r}) starts over with no baseline (every difference is then held "
            "as a conflict)"
        )
        if peer_row is None:
            if journaled is not None:
                raise VaultIntegrityError(
                    f"{self.db_path}: the journal records a merge with vault {peer_vault_id} and its merge "
                    f"bookkeeping row is gone; {remedy}"
                )
            return
        last_seq = int(peer_row["last_peer_head_seq"])
        last_hash = str(peer_row["last_peer_head_hash"])
        payload = self._open_merge_blob(f"baseline:{peer_vault_id}", peer_row["baseline_envelope_json"]) or {}
        expected = {
            "peer_vault_id": peer_vault_id,
            "peer_head_seq": last_seq,
            "peer_head_hash": last_hash,
            "baseline_id": peer_row["baseline_id"],
        }
        bound = payload.get("cursor")
        if bound is not None and bound != expected:
            raise VaultIntegrityError(
                f"{self.db_path}: the merge cursor for vault {peer_vault_id} does not match its sealed "
                f"baseline; {remedy}"
            )
        if journaled is not None and (
            journaled.get("baseline_id") != peer_row["baseline_id"]
            or journaled.get("peer_head_seq") != last_seq
            or journaled.get("peer_head_hash") != last_hash
        ):
            raise VaultIntegrityError(
                f"{self.db_path}: the merge cursor for vault {peer_vault_id} does not match the last merge "
                f"the journal records; {remedy}"
            )
        peer_head_seq = int(peer_state["head_seq"])
        if peer_head_seq < last_seq:
            raise ValueError(
                f"the peer vault {peer_vault_id} is an older copy than the one merged last (journal head "
                f"{peer_head_seq}, merged through {last_seq}); its entries would overwrite newer ones"
            )
        anchors = peer_state.get("anchors") or {}
        if last_seq > 0 and anchors.get(last_seq) != last_hash:
            raise ValueError(
                f"the peer vault {peer_vault_id} does not continue the journal history merged last (sequence "
                f"{last_seq} differs): it is another copy of that vault, or was rewound; {remedy}"
            )

    def _reset_merge_peer_in_tx(
        self: Any, cursor: Any, peer_vault_id: str, author_id: Optional[str], cause: str
    ) -> bool:
        cursor.execute("DELETE FROM merge_peers WHERE peer_vault_id = ?", (peer_vault_id,))
        removed = bool(cursor.rowcount)
        self._record_audit_event(
            cursor=cursor,
            action="merge_peer_reset",
            category="_merge",
            key=peer_vault_id,
            scope="*",
            value_sha256="",
            author_id=author_id,
            metadata={"peer_vault_id": peer_vault_id, "baseline_removed": removed, "cause": cause},
        )
        if removed:
            self._owe_scrub(cursor)
        return removed

    def reset_merge_peer(
        self: Any, peer_vault_id: str, *, author_id: Optional[str] = None, origin: str = "user"
    ) -> Dict[str, Any]:
        """Forget the baseline and cursor kept for ``peer_vault_id`` (principal only, journaled).

        The next merge with that vault starts with no common baseline: nothing is overwritten on
        either side, and every entry that differs is held as a conflict. Open conflicts stay."""
        if self._requester_class(origin) != "principal":
            raise PermissionError("resetting a merge peer requires principal authority (origin='user')")
        with self._write_tx() as cursor:
            removed = self._reset_merge_peer_in_tx(cursor, str(peer_vault_id), author_id, "operator request")
        if removed:
            self.scrub()
        return {"peer_vault_id": str(peer_vault_id), "baseline_removed": removed}

    # ------------------------------------------------------------------ review state across a merge

    def _merged_trust(
        self: Any, snap: Dict[str, Any], metadata: Dict[str, Any], quorum: int
    ) -> Tuple[str, Dict[str, Any]]:
        """The state and metadata an entry taken from a peer is stored with.

        ``verified`` is kept only when this vault's own rules would have reached it: the entry is of
        the principal class (an agent's or a tool's entry is verified by a review made here) and its
        attestations meet the quorum in force here. Otherwise it is stored as a candidate, with what
        it was on the peer in ``trust_capped_from`` and, for a principal-class entry, the count still
        needed in ``verification_pending``. Other states are stored as they are."""
        state = str(snap.get("epistemic_state") or EpistemicState.CANDIDATE.value)
        meta = dict(metadata)
        if state != EpistemicState.VERIFIED.value:
            return state, meta
        have = len(_distinct(meta.get("attestations")))
        principal = _row_origin_class(_snapshot_row(snap)) == "principal"
        if principal and (quorum <= 1 or have >= quorum):
            meta.pop("verification_pending", None)
            meta.pop("trust_capped_from", None)
            meta["quorum_at_verification"] = max(int(quorum), 1)
            return state, meta
        meta.pop("quorum_at_verification", None)
        meta["trust_capped_from"] = state
        if principal:
            meta["verification_pending"] = {"have": have, "need": int(quorum)}
        return EpistemicState.CANDIDATE.value, meta

    def _apply_merged_review(
        self: Any,
        cursor: Any,
        local: Dict[str, Any],
        peer: Dict[str, Any],
        merged_state: str,
        quorum: int,
        author_id: Optional[str],
        now: float,
    ) -> bool:
        """Both vaults hold the same entry: bring the peer's review of it here. Returns True when the
        stored row changed.

        The review records of both sides are united (they are facts about the same content). A move
        to ``verified`` needs a principal-class entry and united attestations that meet the quorum in
        force here; a move to ``disputed`` or ``revoked`` is taken as it is. Every state change is
        journaled as a ``state_transition`` with cause ``merge``."""
        meta_a = dict(local.get("metadata") or {})
        meta_b = peer.get("metadata") or {}
        previous = str(local["epistemic_state"])
        meta = dict(meta_a)
        reviews = _distinct([*(meta_a.get("human_reviews") or []), *(meta_b.get("human_reviews") or [])])
        attested = _distinct([*(meta_a.get("attestations") or []), *(meta_b.get("attestations") or [])])
        if reviews:
            meta["human_reviews"] = reviews
        if attested:
            meta["attestations"] = attested
        new_state = previous
        if merged_state == EpistemicState.VERIFIED.value:
            if previous != merged_state:
                principal = _row_origin_class(_snapshot_row(local)) == "principal"
                if principal and (quorum <= 1 or len(attested) >= quorum):
                    new_state = merged_state
                    meta.pop("verification_pending", None)
                    meta.pop("trust_capped_from", None)
                    meta["quorum_at_verification"] = max(int(quorum), 1)
                elif principal:
                    meta.pop("quorum_at_verification", None)
                    meta["verification_pending"] = {"have": len(attested), "need": int(quorum)}
        elif merged_state != previous:
            new_state = merged_state
        if new_state == previous and meta == meta_a:
            return False
        sc, cat, ky = local["scope"], local["category"], local["key"]
        cursor.execute(
            "UPDATE entities SET epistemic_state = ?, metadata_json = ?, updated_at = ? "
            "WHERE scope = ? AND category = ? AND key = ?",
            (new_state, _canonical_json(meta), now, sc, cat, ky),
        )
        row = cursor.execute(
            "SELECT * FROM entities WHERE scope = ? AND category = ? AND key = ?", (sc, cat, ky)
        ).fetchone()
        if row is not None:
            self._resign_entity_row_in_tx(cursor, row)
        if new_state != previous:
            self._record_state_transition(cursor, cat, ky, sc, previous, new_state, "user", author_id, cause="merge")
        return True

    # ------------------------------------------------------------------ the merge

    def _merge_from_captured(
        self: Any,
        peer_state: Dict[str, Any],
        *,
        scope: Optional[str] = None,
        author_id: Optional[str] = None,
        origin: str = "user",
        dry_run: bool = False,
        redaction_signing_key: Optional[bytes] = None,
    ) -> Dict[str, Any]:
        """Apply a pre-captured peer state into ``self`` via symmetric 3-way merge.

        Everything the merge decides on is read inside the one write transaction that applies it:
        the local entries, the tombstones, the baseline and the cursor. A dry run executes the same
        steps and rolls the transaction back, so its report is what a real run would do and nothing
        in the vault (entries, journal, ``vault_id``, bookkeeping) changes."""
        if self._requester_class(origin) != "principal":
            raise PermissionError("vault merge requires principal authority (origin='user')")
        if not self.verify_audit_chain():
            raise VaultIntegrityError(f"local vault audit chain failed verification: {self.last_chain_error}")
        if not dry_run:
            self.vault_id  # noqa: B018 - assigns the id before the merge transaction opens
        try:
            with self._write_tx() as cursor:
                summary = self._merge_in_tx(
                    cursor, peer_state, scope=scope, author_id=author_id, dry_run=dry_run,
                    redaction_signing_key=redaction_signing_key,
                )
                if dry_run:
                    raise _DryRun(summary)
        except _DryRun as done:
            done.summary.pop("_needs_scrub", None)
            return done.summary
        if summary.pop("_needs_scrub", False):
            self.scrub()
        return summary

    def _merge_in_tx(
        self: Any,
        cursor: Any,
        peer_state: Dict[str, Any],
        *,
        scope: Optional[str],
        author_id: Optional[str],
        dry_run: bool,
        redaction_signing_key: Optional[bytes],
    ) -> Dict[str, Any]:
        local_vault_id = self._peek_vault_id() or _UNASSIGNED
        peer_vault_id = str(peer_state.get("vault_id") or _UNASSIGNED)
        if peer_vault_id == _UNASSIGNED and not dry_run:
            raise ValueError("the peer vault has no vault_id yet; open it writable once so one is assigned")
        if peer_vault_id == local_vault_id and peer_vault_id != _UNASSIGNED:
            raise ValueError(
                "cannot merge vaults with identical vault_id (same vault or raw file clone); "
                "fork via export_snapshot/import_snapshot or call rotate_vault_id() on one copy"
            )
        peer_entities: Dict[Tuple[str, str, str], Dict[str, Any]] = peer_state["entities"]
        peer_tombstones: List[Dict[str, Any]] = peer_state["tombstones"]
        peer_head_seq = int(peer_state["head_seq"])
        peer_head_hash = str(peer_state["head_hash"])
        lost = [t for t in peer_tombstones if not t.get("plain_exact")]
        if lost:
            first = lost[0]
            raise VaultIntegrityError(
                f"{len(lost)} tombstone(s) of the peer vault cannot be carried into this one (first: "
                f"'{first['category']}:{first['key']}' [scope={first['scope']}]): the row holds no digest that "
                "another vault's key can re-key. Merging without them would let a rejected value come back"
            )
        self._check_merge_cursor(cursor, peer_vault_id, peer_state)
        now = time.time()
        quorum = int(self._quorum_in_force())
        needs_scrub = False

        # --- Step 1: the peer's tombstones, with the reach each has in the vault that made it -------
        tombstones_written = 0
        tombstones_not_applied = 0
        merge_records_purged = 0
        purged_locators: Set[Tuple[str, str, str]] = set()
        spill_purged_locators: Set[Tuple[str, str, str]] = set()
        spill_stored_exact: Set[str] = set()
        for pt in peer_tombstones:
            pe, pc = str(pt["plain_exact"]), str(pt.get("plain_canonical") or "")
            t_scope, t_cat, t_key = pt["scope"], pt["category"], pt["key"]
            oc = pt["origin_class"] if pt.get("origin_class") in ORIGIN_CLASSES else "principal"
            is_spill = bool(pt.get("is_spill")) and oc == "principal" and t_cat == SPILL_CATEGORY
            stored_ex, stored_ca = self._stored_digests(pe, pc)
            copies = self._value_copies(cursor, t_scope, stored_ex, stored_ca)
            if any(protected_reason(copy, oc) for copy in copies):
                # An entry here that a request of the tombstone's class could not have deleted (a
                # person verified or wrote it; the tombstone is an agent's). In one vault that request
                # is refused, so the tombstone is not taken; the entry reaches the peer and lifts it.
                tombstones_not_applied += 1
                continue
            existing_t = cursor.execute(
                "SELECT id, origin_class FROM rejected_value_tombstones "
                "WHERE category = ? AND key = ? AND value_sha256 = ? AND scope = ?",
                (t_cat, t_key, stored_ex, t_scope),
            ).fetchone()
            tmac = self._tombstone_mac(t_scope, t_cat, t_key, stored_ex, stored_ca, oc)
            written = False
            if existing_t is None:
                cursor.execute(
                    """
                    INSERT INTO rejected_value_tombstones
                    (category, key, value_sha256, canonical_sha256, reason, author_id, created_at, scope,
                     sealed_digests, tombstone_mac, origin_class)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        t_cat, t_key, stored_ex, stored_ca, pt["reason"], pt["author_id"] or author_id,
                        pt["created_at"], t_scope, self._seal_digests(t_scope, t_cat, t_key, pe, pc), tmac, oc,
                    ),
                )
                written = True
            elif _class_rank(oc) > _class_rank(existing_t["origin_class"] or "principal"):
                cursor.execute(
                    "UPDATE rejected_value_tombstones SET origin_class = ?, tombstone_mac = ? WHERE id = ?",
                    (oc, tmac, existing_t["id"]),
                )
                written = True
            if written:
                tombstones_written += 1
                self._record_audit_event(
                    cursor=cursor,
                    action="tombstone",
                    category=t_cat,
                    key=t_key,
                    scope=t_scope,
                    value_sha256=stored_ex,
                    author_id=author_id,
                    metadata={
                        "origin_class": oc,
                        "canonical_sha256": stored_ca,
                        "merged_from_vault_id": peer_vault_id,
                        "peer_head_hash": peer_head_hash,
                    },
                )
            if copies:
                for copy in copies:
                    loc = (copy["scope"], copy["category"], copy["key"])
                    purged_locators.add(loc)
                    if is_spill:
                        spill_purged_locators.add(loc)
                    if self._search_index or self._term_index:
                        self._unindex_entry(cursor, int(copy["id"]))
                self._purge_value_copies(
                    cursor, t_scope, stored_ex, stored_ca, author_id, f"{t_cat}:{t_key}", copies=copies
                )
                needs_scrub = True
            if is_spill:
                spill_stored_exact.add(stored_ex)
            merge_records_purged += self._purge_merge_records(
                cursor, self._digest_matcher(t_scope, stored_ex, stored_ca), requester_class=oc, author_id=author_id
            )

        # --- Step 2: a propagated spill purge redacts the journal rows that name what it removed ----
        redacted_seqs: List[int] = []
        journal_protected_rows = 0
        if spill_stored_exact or spill_purged_locators:
            from ._vault_audit import JOURNAL_PROTECTED_ACTIONS

            to_redact: List[int] = []
            for cr in cursor.execute(
                "SELECT sequence, action, scope, category, key, value_sha256 "
                "FROM audit_journal WHERE COALESCE(redacted, 0) = 0 ORDER BY sequence ASC"
            ).fetchall():
                if cr["action"] == "tombstone" and cr["category"] == SPILL_CATEGORY:
                    continue
                if not ((cr["scope"], cr["category"], cr["key"]) in spill_purged_locators or (
                    cr["value_sha256"] in spill_stored_exact
                )):
                    continue
                if cr["action"] in JOURNAL_PROTECTED_ACTIONS:
                    # A later check reads this event back (an ordinary tombstone, an earlier
                    # redaction, a merge). As in ``spill_purge`` it stays clear and is counted.
                    journal_protected_rows += 1
                    continue
                to_redact.append(int(cr["sequence"]))
            if to_redact:
                red_res = self._redact_journal_rows_in_tx(
                    cursor,
                    incident_id=f"MERGE-SPILL-{peer_vault_id[:8]}",
                    author_id=author_id,
                    sequences=to_redact,
                    cause="merge_spill_propagation",
                    redaction_signing_key=redaction_signing_key,
                )
                redacted_seqs = list(red_res["redacted_sequences"])
                needs_scrub = True

        # --- Step 3: 3-way entity merge against the state as it is now, under the write lock --------
        local_entities = self._read_merge_state(cursor, scope)
        base_map: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
        peer_row = cursor.execute(
            "SELECT baseline_envelope_json FROM merge_peers WHERE peer_vault_id = ?", (peer_vault_id,)
        ).fetchone()
        if peer_row is not None:
            raw_base = self._open_merge_blob(f"baseline:{peer_vault_id}", peer_row["baseline_envelope_json"]) or {}
            for item in raw_base.get("entries", []):
                base_map[(item["scope"], item["category"], item["key"])] = item

        applied = 0
        review_updates = 0
        trust_capped = 0
        peer_entities_refused = 0
        new_conflicts: List[Dict[str, Any]] = []
        converged: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
        if scope and scope != "*":
            # A merge of one scope keeps the baseline of the others.
            converged.update({loc: item for loc, item in base_map.items() if loc[0] != scope})

        def apply_peer(loc: Tuple[str, str, str], ent: Dict[str, Any], lifted: List[Any]) -> None:
            nonlocal applied, trust_capped
            if lifted:
                self._lift_lower_class_tombstones(
                    cursor, lifted, _row_origin_class(_snapshot_row(ent)), loc[1], loc[2], loc[0], author_id
                )
            meta = dict(ent.get("metadata") or {})
            meta["merged_from_vault_id"] = peer_vault_id
            meta["merged_peer_head_hash"] = peer_head_hash
            state = self._upsert_merged_entity_in_tx(cursor, ent, meta, author_id=author_id, now=now, quorum=quorum)
            if state != ent["epistemic_state"]:
                trust_capped += 1
            applied += 1
            converged[loc] = ent

        def hold(
            loc: Tuple[str, str, str], kind: str, ent_a: Dict[str, Any], ent_b: Dict[str, Any],
            ent_base: Optional[Dict[str, Any]],
        ) -> None:
            new_conflicts.append(
                {"scope": loc[0], "category": loc[1], "key": loc[2], "conflict_kind": kind,
                 "local": ent_a, "peer": ent_b, "base": ent_base}
            )
            if ent_base is not None:
                converged[loc] = ent_base

        for loc in sorted(set(local_entities) | set(peer_entities)):
            ent_a = local_entities.get(loc)
            ent_b = peer_entities.get(loc)
            ent_base = base_map.get(loc)
            lifted: List[Any] = []
            if ent_b is not None:
                blocking, lifted = self._merge_gate(cursor, ent_b)
                if blocking is not None:
                    # The peer still holds a value that is tombstoned here: it is not taken.
                    peer_entities_refused += 1
                    ent_b = None
            if ent_a is None and ent_b is None:
                continue
            if ent_a is None:
                assert ent_b is not None
                # Present only on B: new there, or removed here by a tombstone that has since been
                # lifted (a value still tombstoned was refused above).
                apply_peer(loc, ent_b, lifted)
                continue
            if ent_b is None:
                converged[loc] = ent_a
                continue

            sig_a = _entity_signature(ent_a)
            sig_b = _entity_signature(ent_b)
            sig_base = _entity_signature(ent_base) if ent_base is not None else None
            if sig_a == sig_b:
                merged_ep, ep_conflict = _merge_epistemic(ent_a["epistemic_state"], ent_b["epistemic_state"])
                if ep_conflict:
                    hold(loc, "epistemic_divergence", ent_a, ent_b, ent_base)
                    continue
                assert merged_ep is not None
                if self._apply_merged_review(cursor, ent_a, ent_b, merged_ep, quorum, author_id, now):
                    review_updates += 1
                converged[loc] = ent_a
            elif sig_base is not None and sig_a == sig_base:
                apply_peer(loc, ent_b, lifted)  # only B changed since the baseline
            elif sig_base is not None and sig_b == sig_base:
                # Only A changed since the baseline. The common value stays the old one until the peer
                # has taken A's edit (a later merge then finds both sides equal): recording A's value
                # as common here made the next one-way merge read the peer's unchanged entry as "only
                # the peer changed" and put the old value back.
                assert ent_base is not None
                converged[loc] = ent_base
            else:
                # Divergent edits (or concurrent creation with different values).
                kind = "edit_archive" if bool(ent_a["archived"]) != bool(ent_b["archived"]) else "edit_edit"
                hold(loc, kind, ent_a, ent_b, ent_base)

        # --- Step 4: conflicts, baseline, cursor, journal --------------------------------------------
        # Bring the open rows back in line with the journal first (see ``_journaled_open_conflicts``).
        # A journaled open conflict with this peer whose row is gone or marked closed is journaled as
        # lost: this merge finds the conflict again if it still exists. An open row no journaled merge
        # opened (a resolved conflict put back, an inserted row), for any peer, is closed, never kept:
        # its snapshots are not something this vault decided to hold.
        journaled_open = self._journaled_open_conflicts(cursor)
        open_rows = {
            str(r["conflict_id"])
            for r in cursor.execute("SELECT conflict_id FROM merge_conflicts WHERE status = 'open'").fetchall()
        }
        conflict_records_lost = 0
        for cid, pid in sorted(journaled_open.items()):
            if pid == peer_vault_id and cid not in open_rows:
                self._journal_conflict_closed(cursor, cid, "lost", author_id)
                conflict_records_lost += 1
        conflict_records_unjournaled = 0
        for cid in sorted(open_rows - set(journaled_open)):
            self._close_conflict(cursor, cid, "purged", author_id, "closed: not opened by a journaled merge", now)
            conflict_records_unjournaled += 1
            needs_scrub = True

        conflict_ids: List[str] = []
        still_open: Set[Tuple[str, str, str]] = set()
        for cf in new_conflicts:
            loc = (cf["scope"], cf["category"], cf["key"])
            still_open.add(loc)
            kept_id: Optional[str] = None
            for old in cursor.execute(
                "SELECT conflict_id, conflict_kind, local_envelope_json, peer_envelope_json FROM merge_conflicts "
                "WHERE scope = ? AND category = ? AND key = ? AND peer_vault_id = ? AND status = 'open'",
                (*loc, peer_vault_id),
            ).fetchall():
                old_id = old["conflict_id"]
                try:
                    same = (
                        kept_id is None
                        and old["conflict_kind"] == cf["conflict_kind"]
                        and _same_entry(
                            self._open_merge_blob(f"conflict:{old_id}:local", old["local_envelope_json"]), cf["local"]
                        )
                        and _same_entry(
                            self._open_merge_blob(f"conflict:{old_id}:peer", old["peer_envelope_json"]), cf["peer"]
                        )
                    )
                except VaultIntegrityError:
                    same = False
                if same:
                    kept_id = old_id  # the same conflict as last time keeps its id
                    cursor.execute(
                        "UPDATE merge_conflicts SET peer_head_seq = ?, peer_head_hash = ? WHERE conflict_id = ?",
                        (peer_head_seq, peer_head_hash, old_id),
                    )
                else:
                    self._journal_conflict_closed(cursor, old_id, "replaced", author_id)
                    cursor.execute("DELETE FROM merge_conflicts WHERE conflict_id = ?", (old_id,))
            if kept_id is not None:
                conflict_ids.append(kept_id)
                continue
            cid = str(uuid.uuid4())
            conflict_ids.append(cid)
            cursor.execute(
                """
                INSERT INTO merge_conflicts
                (conflict_id, scope, category, key, conflict_kind, peer_vault_id, peer_head_seq, peer_head_hash,
                 local_envelope_json, peer_envelope_json, base_envelope_json, status, detected_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', ?)
                """,
                (
                    cid, cf["scope"], cf["category"], cf["key"], cf["conflict_kind"], peer_vault_id,
                    peer_head_seq, peer_head_hash,
                    self._seal_merge_blob(f"conflict:{cid}:local", cf["local"]),
                    self._seal_merge_blob(f"conflict:{cid}:peer", cf["peer"]),
                    self._seal_merge_blob(f"conflict:{cid}:base", cf["base"]) if cf["base"] is not None else None,
                    now,
                ),
            )
        # An open conflict with this peer that this merge no longer finds is closed: its snapshots are
        # out of date, and applying them later would bring an old value back.
        for old in cursor.execute(
            "SELECT conflict_id, scope, category, key FROM merge_conflicts WHERE peer_vault_id = ? AND status = 'open'",
            (peer_vault_id,),
        ).fetchall():
            loc = (old["scope"], old["category"], old["key"])
            if loc in still_open or (scope and scope != "*" and old["scope"] != scope):
                continue
            self._close_conflict(
                cursor, old["conflict_id"], "superseded", author_id, "closed: no longer in conflict at a later merge", now
            )
            needs_scrub = True

        baseline_id = str(uuid.uuid4())
        baseline_payload = {
            "cursor": {
                "peer_vault_id": peer_vault_id,
                "peer_head_seq": peer_head_seq,
                "peer_head_hash": peer_head_hash,
                "baseline_id": baseline_id,
            },
            "entries": list(converged.values()),
        }
        cursor.execute(
            """
            INSERT INTO merge_peers
            (peer_vault_id, last_merged_at, last_peer_head_seq, last_peer_head_hash, baseline_id, baseline_envelope_json)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(peer_vault_id) DO UPDATE SET
                last_merged_at = excluded.last_merged_at,
                last_peer_head_seq = excluded.last_peer_head_seq,
                last_peer_head_hash = excluded.last_peer_head_hash,
                baseline_id = excluded.baseline_id,
                baseline_envelope_json = excluded.baseline_envelope_json
            """,
            (
                peer_vault_id, now, peer_head_seq, peer_head_hash, baseline_id,
                self._seal_merge_blob(f"baseline:{peer_vault_id}", baseline_payload),
            ),
        )
        self._record_audit_event(
            cursor=cursor,
            action="vault_merge",
            category="_merge",
            key=peer_vault_id,
            scope=scope or "*",
            value_sha256="",
            author_id=author_id,
            metadata={
                "peer_vault_id": peer_vault_id,
                "peer_head_seq": peer_head_seq,
                "peer_head_hash": peer_head_hash,
                "baseline_id": baseline_id,
                "tombstones_imported": tombstones_written,
                "tombstones_not_applied": tombstones_not_applied,
                "entities_purged": len(purged_locators),
                "peer_entities_refused": peer_entities_refused,
                "applied_count": applied,
                "conflict_ids": conflict_ids,
                "conflict_records_lost": conflict_records_lost,
                "conflict_records_unjournaled": conflict_records_unjournaled,
                "journal_protected_rows": journal_protected_rows,
            },
        )
        if needs_scrub or merge_records_purged:
            # The debt commits with the deletes: a process killed before its scrub leaves it for the
            # next open.
            self._owe_scrub(cursor)
        return {
            "dry_run": dry_run,
            "local_vault_id": local_vault_id,
            "peer_vault_id": peer_vault_id,
            "peer_head_seq": peer_head_seq,
            "peer_head_hash": peer_head_hash,
            "tombstones_imported": tombstones_written,
            "tombstones_not_applied": tombstones_not_applied,
            "entities_purged_by_tombstone": len(purged_locators),
            "peer_entities_refused": peer_entities_refused,
            "applied_count": applied,
            "epistemic_updated_count": review_updates,
            "trust_capped_count": trust_capped,
            "merge_records_purged": merge_records_purged,
            "conflicts_opened": len(new_conflicts),
            "conflict_ids": conflict_ids,
            "conflict_records_lost": conflict_records_lost,
            "conflict_records_unjournaled": conflict_records_unjournaled,
            "redacted_journal_sequences": redacted_seqs,
            "journal_protected_rows": journal_protected_rows,
            "baseline_id": baseline_id,
            "_needs_scrub": bool(needs_scrub or merge_records_purged),
        }

    def _upsert_merged_entity_in_tx(
        self: Any,
        cursor: Any,
        ent: Dict[str, Any],
        metadata: Dict[str, Any],
        *,
        author_id: Optional[str],
        now: float,
        quorum: Optional[int] = None,
    ) -> str:
        """Insert or update a merged entity under ``self``'s own encryption key, FTS index, and tenant_sig.

        The caller has passed the entry through the tombstone gate (:meth:`_merge_gate`). Returns the
        state it was stored with (:meth:`_merged_trust`). An entry that is confidential here stays
        confidential, whatever the incoming metadata says."""
        sc, cat, ky = ent["scope"], ent["category"], ent["key"]
        content = ent["content"]
        archived_int = 1 if ent["archived"] else 0
        origin = ent.get("origin") or "unknown"
        ep_state, metadata = self._merged_trust(
            ent, metadata, int(self._quorum_in_force()) if quorum is None else int(quorum)
        )

        existing = cursor.execute(
            "SELECT id, version, epistemic_state, metadata_json FROM entities WHERE scope = ? AND category = ? AND key = ?",
            (sc, cat, ky),
        ).fetchone()
        if existing is not None:
            try:
                local_meta = json.loads(existing["metadata_json"] or "{}")
            except ValueError:
                local_meta = {}
            if _is_confidential(local_meta) and not _is_confidential(metadata):
                metadata["sensitivity"] = "confidential"
        meta_json = _canonical_json(metadata)
        version = int(existing["version"]) + 1 if existing is not None else max(1, int(ent.get("version", 1)))
        created_at = float(ent.get("created_at", now))
        valid_from = ent.get("valid_from")
        valid_until = ent.get("valid_until")

        stored_content, is_encrypted, env_json, tenant_sig = self._seal(
            sc, cat, ky, content, encrypt=self.crypto_provider is not None
        )

        if existing is not None:
            row_id = int(existing["id"])
            cursor.execute(
                """
                UPDATE entities
                SET content = ?, metadata_json = ?, version = ?, updated_at = ?, archived = ?,
                    is_encrypted = ?, encrypted_envelope_json = ?, valid_from = ?, valid_until = ?,
                    epistemic_state = ?, tenant_sig = ?, origin = ?
                WHERE id = ?
                """,
                (
                    stored_content,
                    meta_json,
                    version,
                    now,
                    archived_int,
                    is_encrypted,
                    env_json,
                    valid_from,
                    valid_until,
                    ep_state,
                    tenant_sig,
                    origin,
                    row_id,
                ),
            )
        else:
            cursor.execute(
                """
                INSERT INTO entities
                (category, key, content, metadata_json, version, created_at, updated_at, archived, scope,
                 is_encrypted, encrypted_envelope_json, valid_from, valid_until, epistemic_state, tenant_sig, origin)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    cat,
                    ky,
                    stored_content,
                    meta_json,
                    version,
                    created_at,
                    now,
                    archived_int,
                    sc,
                    is_encrypted,
                    env_json,
                    valid_from,
                    valid_until,
                    ep_state,
                    tenant_sig,
                    origin,
                ),
            )
            row_id = int(cursor.lastrowid)

        if self._search_index or self._term_index:
            if archived_int:
                self._unindex_entry(cursor, row_id)
            else:
                self._index_entry(cursor, row_id, cat, ky, content, sc)

        exact_hex, _ = value_digests(content)
        self._record_audit_event(
            cursor=cursor,
            action="merge_apply",
            category=cat,
            key=ky,
            scope=sc,
            value_sha256=self.stored_digest(exact_hex),
            author_id=author_id,
            metadata={
                "merged_from_vault_id": metadata.get("merged_from_vault_id"),
                "peer_head_hash": metadata.get("merged_peer_head_hash"),
                "archived": bool(archived_int),
                "epistemic_state": ep_state,
                "origin": origin,
            },
        )
        if existing is not None and existing["epistemic_state"] != ep_state:
            self._record_state_transition(
                cursor, cat, ky, sc, str(existing["epistemic_state"]), ep_state, "user", author_id, cause="merge"
            )
        return ep_state

    def _resign_entity_row_in_tx(self: Any, cursor: Any, row: Any) -> None:
        if not self._keyed:
            return
        content = self._open_entry(row)
        _, _, _, sig = self._seal(
            row["scope"], row["category"], row["key"], content, encrypt=self.crypto_provider is not None
        )
        cursor.execute("UPDATE entities SET tenant_sig = ? WHERE id = ?", (sig, row["id"]))

    def merge_from(
        self: Any,
        peer: "SQLiteMemoryVault",
        *,
        scope: Optional[str] = None,
        author_id: Optional[str] = None,
        origin: str = "user",
        dry_run: bool = False,
        redaction_signing_key: Optional[bytes] = None,
    ) -> Dict[str, Any]:
        """One-way symmetric 3-way merge pulling changes from ``peer`` into ``self``."""
        if peer is self or _same_db_file(self.db_path, peer.db_path):
            raise ValueError("cannot self-merge the same vault")
        if self._requester_class(origin) != "principal":
            raise PermissionError("vault merge requires principal authority (origin='user')")
        if not peer.verify_audit_chain():
            raise VaultIntegrityError(f"peer vault audit chain failed verification: {peer.last_chain_error}")
        peer_id = peer._peek_vault_id() if dry_run or getattr(peer, "read_only", False) else peer.vault_id
        peer_state = peer._capture_merge_state(
            scope=scope, anchor_seq=self._merge_cursor_seq(peer_id), assign_id=not dry_run
        )
        return self._merge_from_captured(
            peer_state,
            scope=scope,
            author_id=author_id,
            origin=origin,
            dry_run=dry_run,
            redaction_signing_key=redaction_signing_key,
        )

    def list_merge_conflicts(
        self: Any,
        *,
        status: Optional[str] = "open",
        scope: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """List merge conflicts (decrypting local/peer/base snapshots for operator review).

        A closed conflict (resolved, purged or superseded) keeps no snapshots. A record that does not
        open under this vault's key raises :class:`VaultIntegrityError`, and so does a table whose
        open rows are not the open conflicts the journal records (a row deleted, marked closed or
        put back by a writer to the file)."""
        self._check_open_conflicts(self._conn)
        if not self._merge_tables_present():
            return []  # a file from before merges, opened read-only; the journal check above found none open
        clauses = []
        params: List[Any] = []
        if status is not None:
            clauses.append("status = ?")
            params.append(status)
        if scope is not None and scope != "*":
            clauses.append("scope = ?")
            params.append(scope)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        rows = self._conn.execute(
            f"SELECT * FROM merge_conflicts {where} ORDER BY detected_at ASC, conflict_id ASC",
            params,
        ).fetchall()
        out: List[Dict[str, Any]] = []
        for r in rows:
            cid = r["conflict_id"]
            out.append(
                {
                    "conflict_id": cid,
                    "scope": r["scope"],
                    "category": r["category"],
                    "key": r["key"],
                    "conflict_kind": r["conflict_kind"],
                    "peer_vault_id": r["peer_vault_id"],
                    "peer_head_seq": int(r["peer_head_seq"]),
                    "peer_head_hash": r["peer_head_hash"],
                    "local": self._open_merge_blob(f"conflict:{cid}:local", r["local_envelope_json"]),
                    "peer": self._open_merge_blob(f"conflict:{cid}:peer", r["peer_envelope_json"]),
                    "base": self._open_merge_blob(f"conflict:{cid}:base", r["base_envelope_json"]),
                    "status": r["status"],
                    "detected_at": float(r["detected_at"]),
                    "resolved_at": r["resolved_at"],
                    "resolved_by": r["resolved_by"],
                    "resolution_note": r["resolution_note"],
                }
            )
        return out

    def resolve_merge_conflict(
        self: Any,
        conflict_id: str,
        *,
        decision: str,
        author_id: str,
        origin: str = "user",
        merged_content: Optional[str] = None,
        note: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Resolve an open merge conflict (principal-only).

        ``decision`` is one of ``"keep_local"``, ``"take_peer"``, ``"edit_merged"``, or ``"reject_both"``.

        A resolution is a write and meets what any write meets. The conflict is read and decided in
        one transaction. ``take_peer`` and ``edit_merged`` pass the tombstone gate
        (:class:`~kibisis.vault.TombstonedValueError` leaves the conflict open). ``take_peer`` keeps
        ``verified`` only under the quorum in force here; ``edit_merged`` stores new text written by
        hand as a candidate with no review records. ``reject_both`` tombstones both values, so
        neither returns at the next merge. When the local entry is no longer the one the conflict
        recorded, the resolution is refused: merge again and decide on the current state.
        """
        if self._requester_class(origin) != "principal":
            raise PermissionError("resolving merge conflicts requires principal authority (origin='user')")
        if decision not in ("keep_local", "take_peer", "edit_merged", "reject_both"):
            raise ValueError(f"unsupported conflict decision: {decision!r}")
        if decision == "edit_merged" and merged_content is None:
            raise ValueError("merged_content is required when decision='edit_merged'")

        now = time.time()
        with self._write_tx() as cursor:
            row = cursor.execute(
                "SELECT * FROM merge_conflicts WHERE conflict_id = ?",
                (conflict_id,),
            ).fetchone()
            if row is None:
                raise ValueError(f"merge conflict not found: {conflict_id}")
            if row["status"] != "open":
                raise ValueError(f"merge conflict {conflict_id} is already {row['status']}")
            if conflict_id not in self._journaled_open_conflicts(cursor):
                # A resolved conflict put back into the table (its old sealed snapshots still open
                # under the key) must not be decided a second time.
                raise VaultIntegrityError(
                    f"{self.db_path}: merge conflict {conflict_id} is not an open conflict in the journal: "
                    "the conflict table was changed outside kibisis"
                )

            local_snap = self._open_merge_blob(f"conflict:{conflict_id}:local", row["local_envelope_json"])
            peer_snap = self._open_merge_blob(f"conflict:{conflict_id}:peer", row["peer_envelope_json"])
            locator = (row["scope"], row["category"], row["key"])
            for snap in (local_snap, peer_snap):
                # The row's own columns are plain; the sealed snapshots say which entry this is.
                if not snap or (snap.get("scope"), snap.get("category"), snap.get("key")) != locator:
                    raise VaultIntegrityError(
                        f"{self.db_path}: merge conflict {conflict_id} does not match its sealed record: the "
                        "conflict table was changed outside kibisis"
                    )
            assert local_snap is not None and peer_snap is not None
            scope, category, key = locator
            current = self._read_merge_state(cursor, scope).get(locator)
            if not _same_entry(current, local_snap):
                raise ValueError(
                    f"'{category}:{key}' [scope={scope}] changed since merge conflict {conflict_id} was "
                    "recorded; merge again and resolve the conflict that merge reports"
                )
            quorum = int(self._quorum_in_force())

            if decision == "take_peer":
                lifted = self._refuse_tombstoned(cursor, peer_snap, author_id)
                if lifted:
                    self._lift_lower_class_tombstones(
                        cursor, lifted, _row_origin_class(_snapshot_row(peer_snap)), category, key, scope, author_id
                    )
                meta = dict(peer_snap.get("metadata") or {})
                meta["merged_from_vault_id"] = row["peer_vault_id"]
                meta["merged_peer_head_hash"] = row["peer_head_hash"]
                self._upsert_merged_entity_in_tx(cursor, peer_snap, meta, author_id=author_id, now=now, quorum=quorum)
            elif decision == "edit_merged":
                assert merged_content is not None
                combined = dict(local_snap)
                combined["content"] = merged_content
                combined["archived"] = False
                combined["origin"] = "user"
                # New text written by hand is a person's unreviewed write: the reviews of either
                # side were of other text.
                combined["epistemic_state"] = EpistemicState.CANDIDATE.value
                meta = {k: v for k, v in (local_snap.get("metadata") or {}).items() if k not in _REVIEW_META_KEYS}
                meta["author_id"] = author_id
                meta["origin_class"] = "principal"
                if note:
                    meta["resolution_note"] = note
                combined["metadata"] = meta
                lifted = self._refuse_tombstoned(cursor, combined, author_id)
                if lifted:
                    self._lift_lower_class_tombstones(cursor, lifted, "principal", category, key, scope, author_id)
                self._upsert_merged_entity_in_tx(cursor, combined, meta, author_id=author_id, now=now, quorum=quorum)
            elif decision == "reject_both":
                # Both values are rejected: tombstoned under the entry's name, so the entry and every
                # copy go, and neither value comes back from the peer at the next merge.
                reason = f"merge conflict {conflict_id}: both values rejected"
                for value in _distinct([local_snap.get("content"), peer_snap.get("content")]):
                    if value:
                        self._tombstone_locked(
                            category, key, reason, str(value), author_id, scope, None, None, None, origin, "principal"
                        )

            self._close_conflict(
                cursor, conflict_id, "resolved", author_id, f"{decision}: {note}" if note else decision, now
            )
            self._owe_scrub(cursor)  # the cleared snapshots, and whatever the decision replaced or deleted
            self._record_audit_event(
                cursor=cursor,
                action="merge_conflict_resolved",
                category=category,
                key=key,
                scope=scope,
                value_sha256="",
                author_id=author_id,
                metadata={
                    "conflict_id": conflict_id,
                    "decision": decision,
                    "peer_vault_id": row["peer_vault_id"],
                    "note": note or "",
                },
            )
        self.scrub()

        return {
            "conflict_id": conflict_id,
            "decision": decision,
            "status": "resolved",
            "scope": scope,
            "category": category,
            "key": key,
        }


def merge_vaults(
    vault_a: "SQLiteMemoryVault",
    vault_b: "SQLiteMemoryVault",
    *,
    scope: Optional[str] = None,
    author_id: Optional[str] = None,
    origin: str = "user",
    dry_run: bool = False,
    redaction_signing_key: Optional[bytes] = None,
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Bidirectional, commutative symmetric 3-way merge between ``vault_a`` and ``vault_b``.

    Captures pre-merge state from both vaults before mutating either so ``merge_vaults(A, B)``
    and ``merge_vaults(B, A)`` converge to identical entities, tombstones, and open conflicts.
    Each vault's half is one transaction. Before either is changed, ``vault_b``'s half is run as a
    dry run, so a merge that ``vault_b`` would refuse changes neither vault.
    """
    if vault_a is vault_b or _same_db_file(vault_a.db_path, vault_b.db_path):
        raise ValueError("cannot self-merge the same vault")
    if vault_a._requester_class(origin) != "principal":
        raise PermissionError("vault merge requires principal authority (origin='user')")
    if not vault_a.verify_audit_chain():
        raise VaultIntegrityError(f"vault_a audit chain failed verification: {vault_a.last_chain_error}")
    if not vault_b.verify_audit_chain():
        raise VaultIntegrityError(f"vault_b audit chain failed verification: {vault_b.last_chain_error}")

    id_a = vault_a._peek_vault_id() if dry_run else vault_a.vault_id
    id_b = vault_b._peek_vault_id() if dry_run else vault_b.vault_id
    snap_a = vault_a._capture_merge_state(
        scope=scope, anchor_seq=vault_b._merge_cursor_seq(id_a), assign_id=not dry_run
    )
    snap_b = vault_b._capture_merge_state(
        scope=scope, anchor_seq=vault_a._merge_cursor_seq(id_b), assign_id=not dry_run
    )

    def half(vault: "SQLiteMemoryVault", peer_snapshot: Dict[str, Any], as_dry_run: bool) -> Dict[str, Any]:
        return vault._merge_from_captured(
            peer_snapshot,
            scope=scope,
            author_id=author_id,
            origin=origin,
            dry_run=as_dry_run,
            redaction_signing_key=redaction_signing_key,
        )

    if not dry_run:
        half(vault_b, snap_a, True)  # anything vault_b would refuse is raised before vault_a changes
    rep_a = half(vault_a, snap_b, dry_run)
    rep_b = half(vault_b, snap_a, dry_run)
    return rep_a, rep_b
