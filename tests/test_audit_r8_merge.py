"""Regression tests for the R8 merge findings of the N2/R8/TUI audit (AUDIT_N2_R8_TUI_20261208).

Each test states the behaviour the merge must have; every one failed on the audited commit
(af4b22e) and passes with the fix. Values are synthetic test strings.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any, Callable, Dict, Optional, Tuple

import pytest

from kibisis import TombstonedValueError
from kibisis._vault_crypto import VaultIntegrityError
from kibisis._vault_merge import merge_vaults
from kibisis.vault import SQLiteMemoryVault

PASS_A = "audit-alpha-passphrase-000000000001"
PASS_B = "audit-bravo-passphrase-000000000002"
Loc = Tuple[str, str, str]


def _open(path: Path, passphrase: str, **kw: Any) -> SQLiteMemoryVault:
    kw.setdefault("auto_gate", False)
    return SQLiteMemoryVault(str(path), passphrase=passphrase, **kw)


def _pair(
    tmp_path: Path, seed: Optional[Callable[[SQLiteMemoryVault], None]] = None, *, baseline: bool = True, **kw: Any
) -> Tuple[SQLiteMemoryVault, SQLiteMemoryVault]:
    """Vault A, and vault B forked from A's snapshot under a different passphrase, merged once."""
    va = _open(tmp_path / "a.sqlite", PASS_A, **kw)
    va.remember("doc", "seed", "seed text", origin="user", author_id="op")
    if seed is not None:
        seed(va)
    va.export_snapshot(tmp_path / "s0.json", scope="*")
    vb = _open(tmp_path / "b.sqlite", PASS_B, **kw)
    vb.import_snapshot(tmp_path / "s0.json")
    if baseline:
        merge_vaults(va, vb, author_id="op", origin="user")
    return va, vb


def _rows(vault: SQLiteMemoryVault) -> Dict[Loc, Dict[str, Any]]:
    out: Dict[Loc, Dict[str, Any]] = {}
    for r in vault._conn.execute("SELECT * FROM entities").fetchall():
        out[(r["scope"], r["category"], r["key"])] = {
            "content": vault._open_entry(r),
            "state": r["epistemic_state"],
            "origin": r["origin"],
            "meta": json.loads(r["metadata_json"] or "{}"),
            "meta_json": r["metadata_json"] or "",
        }
    return out


def _holding(vault: SQLiteMemoryVault, value: str) -> list:
    return [loc for loc, r in _rows(vault).items() if value in r["content"] or value in loc[2] or value in r["meta_json"]]


def _merge_record_text(vault: SQLiteMemoryVault) -> str:
    """Everything a passphrase holder can read back out of the merge tables."""
    parts = [json.dumps(vault.list_merge_conflicts(status=None), default=str)]
    for r in vault._conn.execute("SELECT peer_vault_id, baseline_envelope_json FROM merge_peers").fetchall():
        parts.append(json.dumps(vault._open_merge_blob(f"baseline:{r['peer_vault_id']}", r["baseline_envelope_json"])))
    return "\n".join(parts)


def _actions_since(vault: SQLiteMemoryVault, sequence: int) -> list:
    return [r[0] for r in vault._conn.execute("SELECT action FROM audit_journal WHERE sequence > ? ORDER BY sequence", (sequence,))]


def _head(vault: SQLiteMemoryVault) -> int:
    return int(vault._conn.execute("SELECT COALESCE(MAX(sequence), 0) FROM audit_journal").fetchone()[0])


def _open_conflict(va: SQLiteMemoryVault, vb: SQLiteMemoryVault, peer_value: str = "B-edit") -> str:
    va.remember("doc", "c", "A-edit", origin="user", author_id="op")
    vb.remember("doc", "c", peer_value, origin="user", author_id="op")
    merge_vaults(va, vb, author_id="op", origin="user")
    return va.list_merge_conflicts()[0]["conflict_id"]


def _seed_c(v: SQLiteMemoryVault) -> None:
    v.remember("doc", "c", "base", origin="user", author_id="op")


# --- R8-01: a spilled value filed as a key or in metadata on the peer -----------------------------


def test_r8_01_spilled_value_in_peer_key_or_metadata_is_purged_and_never_imported(tmp_path: Path) -> None:
    secret = "SPILLTOKEN-BBB-222"
    va, vb = _pair(tmp_path)
    va.remember("doc", "exact", secret, origin="user", author_id="op")
    vb.remember("doc", secret, "value under a secret key", origin="user", author_id="op")
    vb.remember("doc", "meta", "body", origin="user", author_id="op", metadata={"agent_metadata": {"note": secret}})
    va.spill_purge(incident_id="INC-R801", author_id="op", values=[secret], origin="user")
    head_b = _head(vb)

    merge_vaults(va, vb, author_id="op", origin="user")

    assert _holding(va, secret) == [], "the vault that ran the purge imported the value back"
    assert _holding(vb, secret) == [], "the peer kept the value in a key or in metadata"
    assert "purge" in _actions_since(vb, head_b), "an entry deleted by a merged tombstone is journaled"
    assert secret not in "\n".join(
        f"{r['category']} {r['key']} {r['metadata_json']}"
        for r in vb._conn.execute("SELECT category, key, metadata_json FROM audit_journal").fetchall()
    ), "the peer's journal still names the spilled value"
    assert va.verify_audit_chain() and vb.verify_audit_chain()
    va.close(), vb.close()


# --- R8-02: merge records are a store a spill purge has to clean -----------------------------------


def test_r8_02_spill_purge_removes_the_value_from_baseline_and_conflict_records(tmp_path: Path) -> None:
    secret = "SPILLTOKEN-CCC-333"

    def seed(v: SQLiteMemoryVault) -> None:
        v.remember("doc", "k", secret, origin="user", author_id="op")
        _seed_c(v)

    va, vb = _pair(tmp_path, seed)
    _open_conflict(va, vb, peer_value=f"B-edit {secret}")
    assert secret in _merge_record_text(va)

    record = va.spill_purge(incident_id="INC-R802", author_id="op", values=[secret], pattern=secret, origin="user")

    assert secret not in _merge_record_text(va)
    assert record["after_check"]["other_tables"] == 0, "the after-check opens the sealed merge records"
    assert va.verify_audit_chain()
    va.close(), vb.close()


def test_r8_02b_merged_spill_tombstone_cleans_the_receiving_vaults_merge_records(tmp_path: Path) -> None:
    secret = "SPILLTOKEN-DDD-334"
    va, vb = _pair(tmp_path, lambda v: v.remember("doc", "k", secret, origin="user", author_id="op"))
    assert secret in _merge_record_text(vb)  # B's baseline holds the value

    va.spill_purge(incident_id="INC-R802B", author_id="op", values=[secret], origin="user")
    merge_vaults(va, vb, author_id="op", origin="user")

    assert secret not in _merge_record_text(vb)
    assert secret not in _merge_record_text(va)
    va.close(), vb.close()


# --- R8-03: resolving a conflict is a write, and goes through the tombstone gate -------------------


def test_r8_03_take_peer_refuses_a_tombstoned_value(tmp_path: Path) -> None:
    rejected = "REJECTED-VALUE-DDD-444"
    va, vb = _pair(tmp_path, _seed_c)
    cid = _open_conflict(va, vb, peer_value=rejected)
    # The rejection reaches A as a row only: the write gate has to refuse without help from a purge.
    va._purge_merge_records = lambda *a, **kw: 0  # type: ignore[attr-defined]
    va.tombstone("x", "y", reason="rejected", author_id="op", content=rejected, origin="user")
    if any(c["conflict_id"] == cid for c in va.list_merge_conflicts()):
        with pytest.raises(TombstonedValueError):
            va.resolve_merge_conflict(cid, decision="take_peer", author_id="op", origin="user")
    assert _rows(va)[("default", "doc", "c")]["content"] == "A-edit"
    va.close(), vb.close()


def test_r8_03b_edit_merged_refuses_a_tombstoned_value(tmp_path: Path) -> None:
    rejected = "REJECTED-VALUE-EEE-555"
    va, vb = _pair(tmp_path, _seed_c)
    cid = _open_conflict(va, vb)
    va.tombstone("x", "y", reason="rejected", author_id="op", content=rejected, origin="user")
    with pytest.raises(TombstonedValueError):
        va.resolve_merge_conflict(cid, decision="edit_merged", merged_content=rejected, author_id="op", origin="user")
    assert _rows(va)[("default", "doc", "c")]["content"] == "A-edit"
    assert va.list_merge_conflicts()[0]["conflict_id"] == cid, "a refused resolution leaves the conflict open"
    va.close(), vb.close()


def test_r8_03c_reject_both_tombstones_both_values_and_the_conflict_does_not_return(tmp_path: Path) -> None:
    va, vb = _pair(tmp_path, _seed_c)
    cid = _open_conflict(va, vb)
    va.resolve_merge_conflict(cid, decision="reject_both", author_id="op", origin="user")
    assert va.is_tombstoned("doc", "c", "A-edit") and va.is_tombstoned("doc", "c", "B-edit")
    assert ("default", "doc", "c") not in _rows(va)
    assert "A-edit" not in _merge_record_text(va) and "B-edit" not in _merge_record_text(va)

    merge_vaults(va, vb, author_id="op", origin="user")

    assert va.list_merge_conflicts() == []
    assert ("default", "doc", "c") not in _rows(va) and ("default", "doc", "c") not in _rows(vb)
    va.close(), vb.close()


# --- R8-04 / R8-05: a merged tombstone has the reach it has in the vault that made it --------------


def test_r8_04_a_scoped_peer_tombstone_does_not_delete_entries_in_other_scopes(tmp_path: Path) -> None:
    va, vb = _pair(tmp_path)
    va.remember("doc", "answer", "yes", origin="user", author_id="op", scope="alpha")
    va.remember("doc", "answer", "yes", origin="user", author_id="op", scope="beta")
    vb.tombstone("doc", "t", reason="rejected in beta only", author_id="op", content="yes", scope="beta", origin="user")

    merge_vaults(va, vb, author_id="op", origin="user")

    rows = _rows(va)
    assert ("alpha", "doc", "answer") in rows, "a tombstone scoped to beta deleted an entry in alpha"
    assert ("beta", "doc", "answer") not in rows
    va.close(), vb.close()


def test_r8_05_an_agent_class_peer_tombstone_does_not_delete_an_entry_a_person_verified(tmp_path: Path) -> None:
    value = "a fact a person verified on A"
    va, vb = _pair(tmp_path, verification_quorum=1)
    va.remember("doc", "fact", value, origin="user", author_id="op")
    va.admit("doc", "fact", reviewer="op", reviewer_origin="user")
    va.remember("doc", "agent-note", "an agent's own note", origin="model", author_id="agent")
    vb.remember("doc", "fact2", value, origin="model", author_id="agent")
    vb.tombstone("doc", "fact2", reason="agent forget", author_id="agent", origin="model")
    vb.tombstone("x", "y", reason="agent forget", author_id="agent", content="an agent's own note", origin="model")
    assert {r["origin_class"] for r in vb.list_tombstones()} == {"agent"}

    merge_vaults(va, vb, author_id="op", origin="user")

    rows = _rows(va)
    assert rows[("default", "doc", "fact")]["state"] == "verified", "an agent's tombstone deleted a verified entry"
    assert ("default", "doc", "agent-note") not in rows, "an agent's tombstone still removes agent-class entries"
    va.close(), vb.close()


# --- R8-06: an older copy of the peer, or a moved cursor ------------------------------------------


def test_r8_06_an_older_copy_of_the_peer_is_refused(tmp_path: Path) -> None:
    va, vb = _pair(tmp_path, lambda v: v.remember("doc", "k", "v1", origin="user", author_id="op"))
    vb.close()
    shutil.copy(tmp_path / "b.sqlite", tmp_path / "b_stale.sqlite")
    vb = _open(tmp_path / "b.sqlite", PASS_B)
    vb.remember("doc", "k", "v2", origin="user", author_id="op")
    merge_vaults(va, vb, author_id="op", origin="user")
    assert _rows(va)[("default", "doc", "k")]["content"] == "v2"
    stale = _open(tmp_path / "b_stale.sqlite", PASS_B)

    with pytest.raises(ValueError, match="older"):
        va.merge_from(stale, author_id="op", origin="user")

    assert _rows(va)[("default", "doc", "k")]["content"] == "v2", "an old copy of the peer regressed the entry"
    stale.close(), va.close(), vb.close()


def test_r8_06b_a_peer_that_diverged_from_the_merged_history_is_refused(tmp_path: Path) -> None:
    va, vb = _pair(tmp_path, lambda v: v.remember("doc", "k", "v1", origin="user", author_id="op"))
    vb.close()
    shutil.copy(tmp_path / "b.sqlite", tmp_path / "b_fork.sqlite")
    vb = _open(tmp_path / "b.sqlite", PASS_B)
    vb.remember("doc", "k", "v2", origin="user", author_id="op")
    merge_vaults(va, vb, author_id="op", origin="user")
    fork = _open(tmp_path / "b_fork.sqlite", PASS_B)  # same vault_id, another history past the old head
    for n in range(4):
        fork.remember("doc", f"fork{n}", "fork text", origin="user", author_id="op")

    with pytest.raises(ValueError, match="history"):
        va.merge_from(fork, author_id="op", origin="user")
    fork.close(), va.close(), vb.close()


def test_r8_06c_a_lowered_merge_cursor_is_detected(tmp_path: Path) -> None:
    va, vb = _pair(tmp_path)
    vb.remember("doc", "n", "new on B", origin="user", author_id="op")
    merge_vaults(va, vb, author_id="op", origin="user")
    va._conn.execute("UPDATE merge_peers SET last_peer_head_seq = 1, last_peer_head_hash = ?", ("0" * 64,))
    va._conn.commit()
    with pytest.raises(VaultIntegrityError):
        va.merge_from(vb, author_id="op", origin="user")
    va.close(), vb.close()


# --- R8-07: a merge record in a keyed vault must open under the vault's key -----------------------


def test_r8_07_a_plaintext_merge_record_is_refused_in_a_keyed_vault(tmp_path: Path) -> None:
    va, vb = _pair(tmp_path, _seed_c)
    cid = _open_conflict(va, vb)
    forged = {
        "scope": "default", "category": "doc", "key": "c", "content": "FORGED-BY-FILE-WRITER", "metadata": {},
        "version": 1, "created_at": 1.0, "updated_at": 1.0, "archived": False, "valid_from": None,
        "valid_until": None, "epistemic_state": "verified", "origin": "user",
    }
    va._conn.execute("UPDATE merge_conflicts SET peer_envelope_json = ? WHERE conflict_id = ?", (json.dumps(forged), cid))
    va._conn.commit()

    with pytest.raises(VaultIntegrityError):
        va.list_merge_conflicts()
    with pytest.raises(VaultIntegrityError):
        va.resolve_merge_conflict(cid, decision="take_peer", author_id="op", origin="user")
    assert _rows(va)[("default", "doc", "c")]["content"] == "A-edit"
    va.close(), vb.close()


# --- R8-08: a merge mints no review state the local vault's rules would not ------------------------


def test_r8_08_a_merge_does_not_verify_below_the_local_quorum(tmp_path: Path) -> None:
    va = _open(tmp_path / "a.sqlite", PASS_A, verification_quorum=2)
    vb = _open(tmp_path / "b.sqlite", PASS_B, verification_quorum=1)
    for v in (va, vb):
        v.remember("doc", "same", "shared text", origin="user", author_id="op")
    vb.admit("doc", "same", reviewer="bob", reviewer_origin="user")
    vb.remember("doc", "newb", "only on B", origin="user", author_id="op")
    vb.admit("doc", "newb", reviewer="bob", reviewer_origin="user")
    assert _rows(vb)[("default", "doc", "newb")]["state"] == "verified"

    va.merge_from(vb, author_id="op", origin="user")

    rows = _rows(va)
    for key in ("same", "newb"):
        row = rows[("default", "doc", key)]
        assert row["state"] == "candidate", f"{key}: one review on the peer became verified under a quorum of 2"
        assert row["meta"]["verification_pending"] == {"have": 1, "need": 2}
        assert "quorum_at_verification" not in row["meta"]
    va.close(), vb.close()


def test_r8_08b_a_review_that_meets_the_local_quorum_travels_with_its_records_and_is_journaled(tmp_path: Path) -> None:
    va = _open(tmp_path / "a.sqlite", PASS_A, verification_quorum=1)
    vb = _open(tmp_path / "b.sqlite", PASS_B, verification_quorum=1)
    for v in (va, vb):
        v.remember("doc", "same", "shared text", origin="user", author_id="op")
    vb.admit("doc", "same", reviewer="bob", reviewer_origin="user")
    head = _head(va)

    va.merge_from(vb, author_id="op", origin="user")

    row = _rows(va)[("default", "doc", "same")]
    assert row["state"] == "verified"
    assert [r["reviewer_id"] for r in row["meta"]["human_reviews"]] == ["bob"], "verified with no review record"
    assert row["meta"]["attestations"] and row["meta"]["quorum_at_verification"] == 1
    assert "state_transition" in _actions_since(va, head), "a state change made by a merge is journaled"
    assert va.verify_audit_chain()
    va.close(), vb.close()


# --- R8-09 / R8-10 / R8-11 / R8-12 ------------------------------------------------------------------


def test_r8_09_the_local_state_a_merge_decides_on_is_read_under_the_write_lock(tmp_path: Path) -> None:
    va, vb = _pair(tmp_path)
    vb.remember("doc", "n", "new on B", origin="user", author_id="op")
    peer_state = vb._capture_merge_state()
    seen = []
    for name in ("_capture_merge_state", "_read_merge_state"):
        orig = getattr(va, name, None)
        if orig is None:
            continue

        def spy(*a: Any, _orig: Any = orig, **kw: Any) -> Any:
            seen.append(bool(va._conn.in_transaction))
            return _orig(*a, **kw)

        setattr(va, name, spy)

    va._merge_from_captured(peer_state, author_id="op", origin="user")

    assert seen and all(seen), "local entries were read before the write lock was taken"
    va.close(), vb.close()


def test_r8_10_scrub_debt_is_recorded_in_the_merge_transaction(tmp_path: Path) -> None:
    secret = "SPILLTOKEN-FFF-666"
    va, vb = _pair(tmp_path, lambda v: v.remember("doc", "k", secret, origin="user", author_id="op"))
    va.spill_purge(incident_id="INC-R810", author_id="op", values=[secret], origin="user")
    peer_state = va._capture_merge_state()

    class Killed(BaseException):
        pass

    def killed() -> None:
        raise Killed()

    vb.scrub = killed  # type: ignore[method-assign]
    with pytest.raises(Killed):
        vb._merge_from_captured(peer_state, author_id="op", origin="user")

    assert ("default", "doc", "k") not in _rows(vb)
    assert vb.scrub_owed(), "the entry was deleted with no record that its pages still have to be scrubbed"
    va.close(), vb.close()


def test_r8_11_a_peer_tombstone_that_cannot_be_carried_refuses_the_merge(tmp_path: Path) -> None:
    value = "value rejected on B"
    va, vb = _pair(tmp_path)
    va.remember("doc", "held", value, origin="user", author_id="op")
    vb.tombstone("doc", "t", reason="rejected", author_id="op", content=value, origin="user")
    vb._conn.execute("UPDATE rejected_value_tombstones SET sealed_digests = NULL")
    vb._conn.commit()

    with pytest.raises(VaultIntegrityError, match="tombstone"):
        va.merge_from(vb, author_id="op", origin="user")
    va.close(), vb.close()


def test_r8_12_a_dry_run_changes_nothing_in_either_vault(tmp_path: Path) -> None:
    va = _open(tmp_path / "a.sqlite", PASS_A)
    vb = _open(tmp_path / "b.sqlite", PASS_B)
    va.remember("doc", "k", "v", origin="user", author_id="op")
    vb.remember("doc", "k2", "v2", origin="user", author_id="op")
    vb.tombstone("x", "y", reason="rejected", author_id="op", content="v", origin="user")

    def dump(v: SQLiteMemoryVault) -> Any:
        tables = ("entities", "audit_journal", "vault_meta", "rejected_value_tombstones", "merge_peers", "merge_conflicts")
        return {t: [tuple(r) for r in v._conn.execute(f"SELECT * FROM {t} ORDER BY 1").fetchall()] for t in tables}

    before = dump(va), dump(vb)
    rep_a, rep_b = merge_vaults(va, vb, author_id="op", origin="user", dry_run=True)

    assert (dump(va), dump(vb)) == before
    assert rep_a["dry_run"] and rep_a["entities_purged_by_tombstone"] == 1 and rep_a["applied_count"] == 1
    assert rep_b["dry_run"] and rep_b["applied_count"] == 0
    va.close(), vb.close()
