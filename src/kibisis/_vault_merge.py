"""R8 — Symmetric 3-way merge and conflict resolution for disconnected Kibisis vaults.

Two vaults with distinct identities (and optionally distinct passphrases / keys) can diverge
offline and synchronize symmetrically:

1. Preflight fails closed: principal-only authority, both audit chains must verify, self-merge
   and identical-``vault_id`` clones are refused.
2. Tombstones (including ``spill_purge``) always win: peer tombstones are unsealed with the peer's
   key, re-keyed under the local vault's digest and signing keys, and any matching local entities
   are purged immediately. Spill tombstones also trigger N2 journal redaction + ``scrub()``.
3. Entity 3-way merge compares Local (``A``) and Peer (``B``) against their last common baseline
   stored in ``merge_peers``:
   - Unchanged on ``A``, changed on ``B`` -> apply ``B`` (preserving ``origin`` & epistemic state;
     model-origin entries are never auto-promoted).
   - Changed identically on both -> converged; reconcile epistemic states (``verified`` vs
     ``disputed`` is held as an ``epistemic_divergence`` conflict).
   - Divergent edits or edit-vs-archive -> held in ``merge_conflicts`` without overwriting ``A``.
4. Both vaults keep their own independent Format 4 audit chains. ``merge_vaults(A, B)`` captures
   pre-merge snapshots of both sides so bidirectional sync is strictly commutative.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
import uuid
from pathlib import Path
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Set, Tuple

from .models import EpistemicState
from ._vault_crypto import VaultIntegrityError, value_digests
from ._vault_spill import SPILL_CATEGORY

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
        "merged_from_vault_id",
        "merged_peer_head_hash",
    }
)

_MERGE_AAD_PREFIX = b"kibisis:r8:merge:"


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


class MergeMixin:
    """Symmetric 3-way merge and conflict resolution methods mixed into SQLiteMemoryVault."""

    @property
    def vault_id(self: Any) -> str:
        """Stable UUIDv4 identifying this vault file across disconnected merges."""
        existing = self._meta("vault_id")
        if existing:
            return str(existing)
        new_id = str(uuid.uuid4())
        if not getattr(self, "read_only", False):
            with self._write_tx() as cursor:
                # Re-check inside write tx in case another handle wrote it concurrently.
                cur_val = self._meta("vault_id")
                if cur_val:
                    return str(cur_val)
                self._set_meta(cursor, "vault_id", new_id)
                self._write_meta_mac(cursor)
        return new_id

    def rotate_vault_id(self: Any) -> str:
        """Assign a fresh ``vault_id`` (use after cloning a vault file with ``cp`` so it can merge)."""
        new_id = str(uuid.uuid4())
        with self._write_tx() as cursor:
            self._set_meta(cursor, "vault_id", new_id)
            self._write_meta_mac(cursor)
        return new_id

    def _seal_merge_blob(self: Any, aad_tag: str, payload: Dict[str, Any]) -> str:
        raw = _canonical_json(payload).encode("utf-8")
        if self._keyed and self.crypto_provider is not None and self.passphrase:
            env = self.crypto_provider.encrypt(raw, self.passphrase, aad=_MERGE_AAD_PREFIX + aad_tag.encode("utf-8"))
            return env.model_dump_json()
        return raw.decode("utf-8")

    def _open_merge_blob(self: Any, aad_tag: str, stored: Optional[str]) -> Optional[Dict[str, Any]]:
        if not stored:
            return None
        if self._keyed and self.crypto_provider is not None and self.passphrase:
            from .models import EncryptedEnvelope

            try:
                env = EncryptedEnvelope.model_validate_json(stored)
                raw = self.crypto_provider.decrypt(
                    env, self.passphrase, aad=_MERGE_AAD_PREFIX + aad_tag.encode("utf-8")
                )
                return json.loads(raw.decode("utf-8"))
            except Exception:
                # Fallback only if stored unencrypted (keyless->keyed migration)
                pass
        return json.loads(stored)

    def _capture_merge_state(self: Any, *, scope: Optional[str] = None) -> Dict[str, Any]:
        """Extract an in-memory, decrypted snapshot of this vault's entities, tombstones, and head.

        Used both for one-way ``merge_from`` and pre-capture in bidirectional ``merge_vaults``.
        """
        with self._conn:
            cur = self._conn.cursor()
            if scope and scope != "*":
                e_rows = cur.execute(
                    "SELECT id, category, key, content, metadata_json, version, created_at, updated_at, "
                    "archived, scope, is_encrypted, encrypted_envelope_json, valid_from, valid_until, "
                    "epistemic_state, tenant_sig, origin FROM entities WHERE scope = ?",
                    (scope,),
                ).fetchall()
                t_rows = cur.execute(
                    "SELECT category, key, value_sha256, canonical_sha256, reason, author_id, created_at, "
                    "scope, sealed_digests, origin_class FROM rejected_value_tombstones "
                    "WHERE scope = ? OR scope = '*'",
                    (scope,),
                ).fetchall()
            else:
                e_rows = cur.execute(
                    "SELECT id, category, key, content, metadata_json, version, created_at, updated_at, "
                    "archived, scope, is_encrypted, encrypted_envelope_json, valid_from, valid_until, "
                    "epistemic_state, tenant_sig, origin FROM entities"
                ).fetchall()
                t_rows = cur.execute(
                    "SELECT category, key, value_sha256, canonical_sha256, reason, author_id, created_at, "
                    "scope, sealed_digests, origin_class FROM rejected_value_tombstones"
                ).fetchall()

            entities: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
            for r in e_rows:
                content = self._open_entry(r)
                meta = json.loads(r["metadata_json"]) if r["metadata_json"] else {}
                locator = (r["scope"], r["category"], r["key"])
                entities[locator] = {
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

            tombstones: List[Dict[str, Any]] = []
            for r in t_rows:
                plain_exact: Optional[str] = None
                plain_canon: Optional[str] = None
                if r["sealed_digests"]:
                    unsealed = self._unseal_digests(r["scope"], r["category"], r["key"], r["sealed_digests"])
                    if unsealed is not None:
                        plain_exact, plain_canon = unsealed
                elif not self._keyed:
                    plain_exact = r["value_sha256"]
                    plain_canon = r["canonical_sha256"] or ""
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
                        "origin_class": r["origin_class"] or "principal",
                        "is_spill": r["category"] == SPILL_CATEGORY
                        or "spill purge" in (r["reason"] or "").lower(),
                    }
                )

            head = cur.execute("SELECT sequence, event_hash FROM audit_head WHERE id = 1").fetchone()
            head_seq = int(head["sequence"]) if head is not None else 0
            head_hash = str(head["event_hash"]) if head is not None else "0" * 64

            return {
                "vault_id": self.vault_id,
                "head_seq": head_seq,
                "head_hash": head_hash,
                "entities": entities,
                "tombstones": tombstones,
            }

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
        """Apply a pre-captured peer state into ``self`` via symmetric 3-way merge."""
        if self._requester_class(origin) != "principal":
            raise PermissionError("vault merge requires principal authority (origin='user')")
        if not self.verify_audit_chain():
            raise VaultIntegrityError(f"local vault audit chain failed verification: {self.last_chain_error}")

        peer_vault_id = str(peer_state["vault_id"])
        if peer_vault_id == self.vault_id:
            raise ValueError(
                "cannot merge vaults with identical vault_id (same vault or raw file clone); "
                "fork via export_snapshot/import_snapshot or call rotate_vault_id() on one copy"
            )

        local_state = self._capture_merge_state(scope=scope)
        local_entities: Dict[Tuple[str, str, str], Dict[str, Any]] = local_state["entities"]
        peer_entities: Dict[Tuple[str, str, str], Dict[str, Any]] = peer_state["entities"]
        peer_tombstones: List[Dict[str, Any]] = peer_state["tombstones"]
        peer_head_seq = int(peer_state["head_seq"])
        peer_head_hash = str(peer_state["head_hash"])

        # Load common baseline from merge_peers (empty dict on first merge with this peer).
        peer_row = self._conn.execute(
            "SELECT baseline_id, baseline_envelope_json FROM merge_peers WHERE peer_vault_id = ?",
            (peer_vault_id,),
        ).fetchone()
        base_map: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
        if peer_row is not None:
            raw_base = self._open_merge_blob(f"baseline:{peer_vault_id}", peer_row["baseline_envelope_json"]) or {}
            for item in raw_base.get("entries", []):
                base_map[(item["scope"], item["category"], item["key"])] = item

        # --- Step 1: Collect propagated tombstones (peer tombstones ALWAYS win) ---
        imported_tombstones: List[Dict[str, Any]] = []
        spill_exact_plain: Set[str] = set()
        spill_canon_plain: Set[str] = set()
        all_tombstone_exact_plain: Set[str] = set()
        all_tombstone_canon_plain: Set[str] = set()

        # Include local tombstones' plain digests so peer entities matching local tombstones are never imported.
        for lt in local_state["tombstones"]:
            if lt["plain_exact"]:
                all_tombstone_exact_plain.add(lt["plain_exact"])
            if lt["plain_canonical"]:
                all_tombstone_canon_plain.add(lt["plain_canonical"])

        for pt in peer_tombstones:
            pe, pc = pt["plain_exact"], pt["plain_canonical"]
            if pe:
                all_tombstone_exact_plain.add(pe)
            if pc:
                all_tombstone_canon_plain.add(pc)
            if pt["is_spill"]:
                if pe:
                    spill_exact_plain.add(pe)
                if pc:
                    spill_canon_plain.add(pc)
            if pe is not None:
                imported_tombstones.append(pt)

        # Find local live entities killed by incoming tombstones
        purged_locators: Set[Tuple[str, str, str]] = set()
        spill_purged_locators: Set[Tuple[str, str, str]] = set()
        for loc, ent in local_entities.items():
            ex, ca = value_digests(ent["content"])
            if ex in all_tombstone_exact_plain or ca in all_tombstone_canon_plain:
                purged_locators.add(loc)
                if ex in spill_exact_plain or ca in spill_canon_plain:
                    spill_purged_locators.add(loc)

        # --- Step 2: 3-Way Entity Merge ---
        all_locators = sorted(set(local_entities.keys()) | set(peer_entities.keys()))
        to_apply: List[Tuple[Tuple[str, str, str], Dict[str, Any]]] = []
        epistemic_updates: List[Tuple[Tuple[str, str, str], str]] = []
        new_conflicts: List[Dict[str, Any]] = []
        converged_for_baseline: Dict[Tuple[str, str, str], Dict[str, Any]] = {}

        for loc in all_locators:
            if loc in purged_locators:
                continue
            ent_a = local_entities.get(loc)
            ent_b = peer_entities.get(loc)
            ent_base = base_map.get(loc)

            # Reject any peer entity whose value is tombstoned on either side.
            if ent_b is not None:
                b_ex, b_ca = value_digests(ent_b["content"])
                if b_ex in all_tombstone_exact_plain or b_ca in all_tombstone_canon_plain:
                    ent_b = None

            if ent_a is None and ent_b is None:
                continue
            if ent_a is None and ent_b is not None:
                # Present only on B (either newly added on B, or deleted on A? Hard-delete only happens via spill_purge
                # which already propagated its tombstone above; normal forget sets archived=True).
                to_apply.append((loc, ent_b))
                converged_for_baseline[loc] = ent_b
                continue
            if ent_a is not None and ent_b is None:
                converged_for_baseline[loc] = ent_a
                continue

            # Both A and B have this locator.
            assert ent_a is not None and ent_b is not None
            sig_a = _entity_signature(ent_a)
            sig_b = _entity_signature(ent_b)
            sig_base = _entity_signature(ent_base) if ent_base is not None else None

            if sig_a == sig_b:
                merged_ep, ep_conflict = _merge_epistemic(ent_a["epistemic_state"], ent_b["epistemic_state"])
                if ep_conflict:
                    new_conflicts.append(
                        {
                            "scope": loc[0],
                            "category": loc[1],
                            "key": loc[2],
                            "conflict_kind": "epistemic_divergence",
                            "local": ent_a,
                            "peer": ent_b,
                            "base": ent_base,
                        }
                    )
                    if ent_base is not None:
                        converged_for_baseline[loc] = ent_base
                else:
                    assert merged_ep is not None
                    if merged_ep != ent_a["epistemic_state"]:
                        epistemic_updates.append((loc, merged_ep))
                    merged_snap = dict(ent_a, epistemic_state=merged_ep)
                    converged_for_baseline[loc] = merged_snap
            elif sig_base is not None and sig_a == sig_base:
                # Only B changed since Base -> apply B!
                to_apply.append((loc, ent_b))
                converged_for_baseline[loc] = ent_b
            elif sig_base is not None and sig_b == sig_base:
                # Only A changed since Base -> keep A!
                converged_for_baseline[loc] = ent_a
            else:
                # Divergent edits (or concurrent creation with different values)!
                kind = "edit_archive" if bool(ent_a["archived"]) != bool(ent_b["archived"]) else "edit_edit"
                new_conflicts.append(
                    {
                        "scope": loc[0],
                        "category": loc[1],
                        "key": loc[2],
                        "conflict_kind": kind,
                        "local": ent_a,
                        "peer": ent_b,
                        "base": ent_base,
                    }
                )
                if ent_base is not None:
                    converged_for_baseline[loc] = ent_base

        summary: Dict[str, Any] = {
            "dry_run": dry_run,
            "local_vault_id": self.vault_id,
            "peer_vault_id": peer_vault_id,
            "peer_head_seq": peer_head_seq,
            "peer_head_hash": peer_head_hash,
            "tombstones_imported": len(imported_tombstones),
            "entities_purged_by_tombstone": len(purged_locators),
            "applied_count": len(to_apply),
            "epistemic_updated_count": len(epistemic_updates),
            "conflicts_opened": len(new_conflicts),
            "conflict_ids": [],
            "redacted_journal_sequences": [],
        }
        if dry_run:
            return summary

        now = time.time()
        baseline_id = str(uuid.uuid4())
        conflict_ids: List[str] = []
        redacted_seqs: List[int] = []
        needs_scrub = False

        with self._write_tx() as cursor:
            # 1) Persist re-keyed peer tombstones (idempotent upsert)
            for pt in imported_tombstones:
                pe = pt["plain_exact"]
                pc = pt["plain_canonical"] or ""
                assert pe is not None
                stored_ex, stored_ca = self._stored_digests(pe, pc)
                sealed = self._seal_digests(pt["scope"], pt["category"], pt["key"], pe, pc)
                oc = pt["origin_class"] or "principal"
                tmac = self._tombstone_mac(pt["scope"], pt["category"], pt["key"], stored_ex, stored_ca, oc)
                existing_t = cursor.execute(
                    "SELECT 1 FROM rejected_value_tombstones WHERE category = ? AND key = ? AND value_sha256 = ? AND scope = ?",
                    (pt["category"], pt["key"], stored_ex, pt["scope"]),
                ).fetchone()
                if existing_t is None:
                    cursor.execute(
                        """
                        INSERT INTO rejected_value_tombstones
                        (category, key, value_sha256, canonical_sha256, reason, author_id, created_at, scope,
                         sealed_digests, tombstone_mac, origin_class)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            pt["category"],
                            pt["key"],
                            stored_ex,
                            stored_ca,
                            pt["reason"],
                            pt["author_id"] or author_id,
                            pt["created_at"],
                            pt["scope"],
                            sealed,
                            tmac,
                            oc,
                        ),
                    )
                    self._record_audit_event(
                        cursor=cursor,
                        action="tombstone",
                        category=pt["category"],
                        key=pt["key"],
                        scope=pt["scope"],
                        value_sha256=stored_ex,
                        author_id=author_id,
                        metadata={
                            "origin_class": oc,
                            "merged_from_vault_id": peer_vault_id,
                            "peer_head_hash": peer_head_hash,
                        },
                    )

            # 2) Purge local live entities matching any propagated tombstone
            for loc in sorted(purged_locators):
                sc, cat, ky = loc
                row = cursor.execute(
                    "SELECT id FROM entities WHERE scope = ? AND category = ? AND key = ?",
                    (sc, cat, ky),
                ).fetchone()
                if row is not None:
                    if self._search_index or self._term_index:
                        self._unindex_entry(cursor, int(row["id"]))
                    cursor.execute("DELETE FROM entities WHERE id = ?", (row["id"],))
                    needs_scrub = True

            # 3) If spill tombstones arrived, redact matching unredacted journal rows via N2!
            if spill_exact_plain or spill_purged_locators:
                stored_spill_ex = {self.stored_digest(d) for d in spill_exact_plain}
                cand_rows = cursor.execute(
                    "SELECT sequence, action, scope, category, key, value_sha256 "
                    "FROM audit_journal WHERE COALESCE(redacted, 0) = 0 ORDER BY sequence ASC"
                ).fetchall()
                to_redact: List[int] = []
                for cr in cand_rows:
                    if cr["action"] == "tombstone" and cr["category"] == SPILL_CATEGORY:
                        continue
                    if (cr["scope"], cr["category"], cr["key"]) in spill_purged_locators or (
                        cr["value_sha256"] in stored_spill_ex
                    ):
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

            # 4) Apply winning peer entities into local vault
            for loc, ent in to_apply:
                sc, cat, ky = loc
                meta = dict(ent.get("metadata") or {})
                meta["merged_from_vault_id"] = peer_vault_id
                meta["merged_peer_head_hash"] = peer_head_hash
                self._upsert_merged_entity_in_tx(cursor, ent, meta, author_id=author_id, now=now)

            # 5) Apply reconciled epistemic states where content matched
            for loc, new_ep in epistemic_updates:
                sc, cat, ky = loc
                cursor.execute(
                    "UPDATE entities SET epistemic_state = ?, updated_at = ? WHERE scope = ? AND category = ? AND key = ?",
                    (new_ep, now, sc, cat, ky),
                )
                row = cursor.execute(
                    "SELECT * FROM entities WHERE scope = ? AND category = ? AND key = ?",
                    (sc, cat, ky),
                ).fetchone()
                if row is not None:
                    self._resign_entity_row_in_tx(cursor, row)

            # 6) Record open conflicts (replacing any earlier open conflict for the same locator + peer)
            for cf in new_conflicts:
                cid = str(uuid.uuid4())
                conflict_ids.append(cid)
                cursor.execute(
                    "DELETE FROM merge_conflicts WHERE scope = ? AND category = ? AND key = ? "
                    "AND peer_vault_id = ? AND status = 'open'",
                    (cf["scope"], cf["category"], cf["key"], peer_vault_id),
                )
                cursor.execute(
                    """
                    INSERT INTO merge_conflicts
                    (conflict_id, scope, category, key, conflict_kind, peer_vault_id, peer_head_seq, peer_head_hash,
                     local_envelope_json, peer_envelope_json, base_envelope_json, status, detected_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', ?)
                    """,
                    (
                        cid,
                        cf["scope"],
                        cf["category"],
                        cf["key"],
                        cf["conflict_kind"],
                        peer_vault_id,
                        peer_head_seq,
                        peer_head_hash,
                        self._seal_merge_blob(f"conflict:{cid}:local", cf["local"]),
                        self._seal_merge_blob(f"conflict:{cid}:peer", cf["peer"]),
                        self._seal_merge_blob(f"conflict:{cid}:base", cf["base"]) if cf["base"] is not None else None,
                        now,
                    ),
                )

            # 7) Update merge_peers common baseline
            baseline_payload = {"entries": list(converged_for_baseline.values())}
            sealed_baseline = self._seal_merge_blob(f"baseline:{peer_vault_id}", baseline_payload)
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
                (peer_vault_id, now, peer_head_seq, peer_head_hash, baseline_id, sealed_baseline),
            )

            # 8) Append Format 4 vault_merge summary event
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
                    "tombstones_imported": len(imported_tombstones),
                    "entities_purged": len(purged_locators),
                    "applied_count": len(to_apply),
                    "conflict_ids": conflict_ids,
                },
            )

        if needs_scrub:
            self.scrub()

        summary["conflict_ids"] = conflict_ids
        summary["redacted_journal_sequences"] = redacted_seqs
        summary["baseline_id"] = baseline_id
        return summary

    def _upsert_merged_entity_in_tx(
        self: Any,
        cursor: Any,
        ent: Dict[str, Any],
        metadata: Dict[str, Any],
        *,
        author_id: Optional[str],
        now: float,
    ) -> None:
        """Insert or update a merged entity under ``self``'s own encryption key, FTS index, and tenant_sig."""
        sc, cat, ky = ent["scope"], ent["category"], ent["key"]
        content = ent["content"]
        meta_json = _canonical_json(metadata)
        archived_int = 1 if ent["archived"] else 0
        ep_state = ent["epistemic_state"]
        origin = ent.get("origin") or "unknown"
        # Safety: model/tool origin can NEVER be imported as verified without local human review.
        if origin in ("model", "tool") and ep_state == EpistemicState.VERIFIED.value:
            ep_state = EpistemicState.CANDIDATE.value

        existing = cursor.execute(
            "SELECT id, version FROM entities WHERE scope = ? AND category = ? AND key = ?",
            (sc, cat, ky),
        ).fetchone()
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
        peer_state = peer._capture_merge_state(scope=scope)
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
        """List merge conflicts (decrypting local/peer/base snapshots for operator review)."""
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
        """
        if self._requester_class(origin) != "principal":
            raise PermissionError("resolving merge conflicts requires principal authority (origin='user')")
        if decision not in ("keep_local", "take_peer", "edit_merged", "reject_both"):
            raise ValueError(f"unsupported conflict decision: {decision!r}")
        if decision == "edit_merged" and merged_content is None:
            raise ValueError("merged_content is required when decision='edit_merged'")

        row = self._conn.execute(
            "SELECT * FROM merge_conflicts WHERE conflict_id = ?",
            (conflict_id,),
        ).fetchone()
        if row is None:
            raise ValueError(f"merge conflict not found: {conflict_id}")
        if row["status"] != "open":
            raise ValueError(f"merge conflict {conflict_id} is already {row['status']}")

        local_snap = self._open_merge_blob(f"conflict:{conflict_id}:local", row["local_envelope_json"]) or {}
        peer_snap = self._open_merge_blob(f"conflict:{conflict_id}:peer", row["peer_envelope_json"]) or {}
        now = time.time()

        with self._write_tx() as cursor:
            if decision == "take_peer":
                meta = dict(peer_snap.get("metadata") or {})
                meta["merged_from_vault_id"] = row["peer_vault_id"]
                meta["merged_peer_head_hash"] = row["peer_head_hash"]
                self._upsert_merged_entity_in_tx(cursor, peer_snap, meta, author_id=author_id, now=now)
            elif decision == "edit_merged":
                assert merged_content is not None
                combined = dict(local_snap)
                combined["content"] = merged_content
                combined["archived"] = False
                combined["origin"] = "user"
                meta = dict(local_snap.get("metadata") or {})
                meta["author_id"] = author_id
                if note:
                    meta["resolution_note"] = note
                self._upsert_merged_entity_in_tx(cursor, combined, meta, author_id=author_id, now=now)
            elif decision == "reject_both":
                # Archive the local entry and tombstone both values so neither returns unreviewed.
                cursor.execute(
                    "UPDATE entities SET archived = 1, updated_at = ? WHERE scope = ? AND category = ? AND key = ?",
                    (now, row["scope"], row["category"], row["key"]),
                )
                ent_row = cursor.execute(
                    "SELECT * FROM entities WHERE scope = ? AND category = ? AND key = ?",
                    (row["scope"], row["category"], row["key"]),
                ).fetchone()
                if ent_row is not None:
                    if self._search_index or self._term_index:
                        self._unindex_entry(cursor, int(ent_row["id"]))
                    self._resign_entity_row_in_tx(cursor, ent_row)

            cursor.execute(
                """
                UPDATE merge_conflicts
                SET status = 'resolved', resolved_at = ?, resolved_by = ?, resolution_note = ?
                WHERE conflict_id = ?
                """,
                (now, author_id, f"{decision}: {note}" if note else decision, conflict_id),
            )
            self._record_audit_event(
                cursor=cursor,
                action="merge_conflict_resolved",
                category=row["category"],
                key=row["key"],
                scope=row["scope"],
                value_sha256="",
                author_id=author_id,
                metadata={
                    "conflict_id": conflict_id,
                    "decision": decision,
                    "peer_vault_id": row["peer_vault_id"],
                    "note": note or "",
                },
            )

        return {
            "conflict_id": conflict_id,
            "decision": decision,
            "status": "resolved",
            "scope": row["scope"],
            "category": row["category"],
            "key": row["key"],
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
    """
    if vault_a is vault_b or _same_db_file(vault_a.db_path, vault_b.db_path):
        raise ValueError("cannot self-merge the same vault")
    if vault_a._requester_class(origin) != "principal":
        raise PermissionError("vault merge requires principal authority (origin='user')")
    if not vault_a.verify_audit_chain():
        raise VaultIntegrityError(f"vault_a audit chain failed verification: {vault_a.last_chain_error}")
    if not vault_b.verify_audit_chain():
        raise VaultIntegrityError(f"vault_b audit chain failed verification: {vault_b.last_chain_error}")

    snap_a = vault_a._capture_merge_state(scope=scope)
    snap_b = vault_b._capture_merge_state(scope=scope)

    rep_a = vault_a._merge_from_captured(
        snap_b,
        scope=scope,
        author_id=author_id,
        origin=origin,
        dry_run=dry_run,
        redaction_signing_key=redaction_signing_key,
    )
    rep_b = vault_b._merge_from_captured(
        snap_a,
        scope=scope,
        author_id=author_id,
        origin=origin,
        dry_run=dry_run,
        redaction_signing_key=redaction_signing_key,
    )
    return rep_a, rep_b
