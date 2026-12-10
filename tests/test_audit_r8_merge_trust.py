"""Audit of R8 (commit af4b22e): what a merge must hold about confidentiality labels, keys and a failed merge.

These are checks of areas the audit was asked to probe that had no test. The first one failed on the audited
commit (the two tests where a peer copy without the label replaces a confidential entry fail there: the label
was dropped); the others hold
there and here and are kept as controls on the repaired merge. Values are synthetic test strings.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from kibisis._vault_crypto import VaultIntegrityError
from kibisis._vault_merge import merge_vaults
from kibisis.vault import SQLiteMemoryVault

PASS_A = "audit-alpha-passphrase-000000000011"
PASS_B = "audit-bravo-passphrase-000000000012"
TABLES = ("entities", "audit_journal", "vault_meta", "rejected_value_tombstones", "merge_peers", "merge_conflicts")


def _is_confidential(meta: dict) -> bool:
    """The label as the layers above the vault file it: top level, or in the caller's own metadata."""
    holders = [meta, meta.get("agent_metadata") or {}]
    return any(isinstance(h, dict) and str(h.get("sensitivity", "")).casefold() == "confidential" for h in holders)


def _open(path: Path, passphrase: str) -> SQLiteMemoryVault:
    return SQLiteMemoryVault(str(path), passphrase=passphrase, auto_gate=False)


def _pair(tmp_path: Path, seed: Any = None) -> Any:
    va = _open(tmp_path / "a.sqlite", PASS_A)
    va.remember("doc", "seed", "seed text", origin="user", author_id="op")
    if seed is not None:
        seed(va)
    va.export_snapshot(tmp_path / "s0.json", scope="*")
    vb = _open(tmp_path / "b.sqlite", PASS_B)
    vb.import_snapshot(tmp_path / "s0.json")
    merge_vaults(va, vb, author_id="op", origin="user")
    return va, vb


def _meta(v: SQLiteMemoryVault, key: str) -> dict:
    row = v._conn.execute("SELECT metadata_json FROM entities WHERE category = 'doc' AND key = ?", (key,)).fetchone()
    return json.loads(row["metadata_json"] or "{}")


def _content(v: SQLiteMemoryVault, key: str) -> str:
    row = v._conn.execute("SELECT * FROM entities WHERE category = 'doc' AND key = ?", (key,)).fetchone()
    return v._open_entry(row)


def _dump(v: SQLiteMemoryVault) -> Any:
    return {t: [tuple(r) for r in v._conn.execute(f"SELECT * FROM {t} ORDER BY 1").fetchall()] for t in TABLES}


def _label(v: SQLiteMemoryVault, key: str, text: str) -> None:
    v.remember("doc", key, text, origin="user", author_id="op", metadata={"sensitivity": "confidential"})


def test_control_the_label_is_stored_where_the_merge_looks_for_it(tmp_path: Path) -> None:
    va = _open(tmp_path / "a.sqlite", PASS_A)
    _label(va, "c", "labelled text")
    va.remember("doc", "open", "plain text", origin="user", author_id="op")
    assert _is_confidential(_meta(va, "c")) and not _is_confidential(_meta(va, "open"))
    va.close()


def test_a_peer_edit_without_the_label_does_not_remove_a_confidential_label(tmp_path: Path) -> None:
    """The entry is confidential on both sides. The peer rewrites it without the label (one-sided edit, so the
    merge applies it). The new text arrives; the label stays."""
    va, vb = _pair(tmp_path, lambda v: _label(v, "c", "labelled text"))
    assert _is_confidential(_meta(vb, "c"))  # control: the fork carried the label
    vb.remember("doc", "c", "peer rewrite, label left out", origin="user", author_id="op")
    assert not _is_confidential(_meta(vb, "c"))  # control: the peer copy has lost it

    report = va.merge_from(vb, author_id="op", origin="user")

    assert report["applied_count"] == 1
    assert _content(va, "c") == "peer rewrite, label left out"
    assert _is_confidential(_meta(va, "c")), "a merge removed the confidential label of a local entry"
    va.close(), vb.close()


def test_take_peer_on_a_conflict_does_not_remove_a_confidential_label(tmp_path: Path) -> None:
    va, vb = _pair(tmp_path, lambda v: _label(v, "c", "labelled text"))
    _label(va, "c", "local edit, still labelled")
    vb.remember("doc", "c", "peer edit, label left out", origin="user", author_id="op")
    va.merge_from(vb, author_id="op", origin="user")
    cid = va.list_merge_conflicts()[0]["conflict_id"]

    va.resolve_merge_conflict(cid, decision="take_peer", author_id="op", origin="user")

    assert _content(va, "c") == "peer edit, label left out"
    assert _is_confidential(_meta(va, "c"))
    va.close(), vb.close()


def test_a_label_added_on_the_peer_arrives_with_the_entry(tmp_path: Path) -> None:
    va, vb = _pair(tmp_path, lambda v: v.remember("doc", "c", "plain text", origin="user", author_id="op"))
    _label(vb, "c", "now labelled on the peer")
    va.merge_from(vb, author_id="op", origin="user")
    assert _is_confidential(_meta(va, "c"))
    va.close(), vb.close()


def test_a_merge_that_fails_part_way_leaves_the_vault_as_it_was(tmp_path: Path) -> None:
    """An error after the first entry was applied rolls the whole half back: tables are byte for byte what they
    were, no transaction stays open, and the vault takes the next write and the next merge."""
    va, vb = _pair(tmp_path)
    for n in range(3):
        vb.remember("doc", f"n{n}", f"new on B {n}", origin="user", author_id="op")
    va.vault_id, vb.vault_id  # both assigned by the first merge; read here so the dump below is stable
    before = _dump(va)
    orig = va._upsert_merged_entity_in_tx
    calls = []

    def failing(*a: Any, **kw: Any) -> Any:
        calls.append(1)
        if len(calls) == 2:
            raise RuntimeError("injected failure in the middle of a merge")
        return orig(*a, **kw)

    va._upsert_merged_entity_in_tx = failing  # type: ignore[method-assign]
    with pytest.raises(RuntimeError, match="injected"):
        va.merge_from(vb, author_id="op", origin="user")
    va._upsert_merged_entity_in_tx = orig  # type: ignore[method-assign]

    assert len(calls) == 2  # control: the failure came after one entry had been written
    assert _dump(va) == before
    assert not va._conn.in_transaction and not vb._conn.in_transaction
    assert va.verify_audit_chain()
    va.remember("doc", "after", "a write after the failed merge", origin="user", author_id="op")
    assert va.merge_from(vb, author_id="op", origin="user")["applied_count"] == 3
    va.close(), vb.close()


def test_merged_entries_are_sealed_under_the_receiving_vaults_own_key(tmp_path: Path) -> None:
    """After a merge the receiving vault is read with its own passphrase alone, the peer's passphrase does not
    open it, and the peer's file still opens only with the peer's passphrase."""
    va, vb = _pair(tmp_path)
    vb.remember("doc", "from_b", "text written on B", origin="user", author_id="op")
    va.merge_from(vb, author_id="op", origin="user")
    va.close(), vb.close()

    again = _open(tmp_path / "a.sqlite", PASS_A)
    assert _content(again, "from_b") == "text written on B"
    row = again._conn.execute("SELECT content, is_encrypted FROM entities WHERE key = 'from_b'").fetchone()
    assert row["is_encrypted"] and "text written on B" not in (row["content"] or "")
    again.close()
    for path, wrong in ((tmp_path / "a.sqlite", PASS_B), (tmp_path / "b.sqlite", PASS_A)):
        with pytest.raises(Exception) as caught:
            _open(path, wrong)
        assert PASS_A not in str(caught.value) and PASS_B not in str(caught.value)


def test_a_merge_leaves_no_file_beside_the_two_vaults(tmp_path: Path) -> None:
    """The merge works from memory: it writes no export, copy or temporary file next to the vaults."""
    va, vb = _pair(tmp_path)
    vb.remember("doc", "n", "new on B", origin="user", author_id="op")
    names_before = sorted(p.name for p in tmp_path.iterdir())
    merge_vaults(va, vb, author_id="op", origin="user")
    va.close(), vb.close()
    allowed = {"a.sqlite", "b.sqlite", "s0.json"}
    now = sorted(p.name for p in tmp_path.iterdir())
    extra = [n for n in now if n not in allowed and not n.endswith(("-wal", "-shm"))]
    assert extra == [] and {"a.sqlite", "b.sqlite"} <= set(names_before)


def test_a_merge_with_a_vault_whose_journal_does_not_verify_is_refused(tmp_path: Path) -> None:
    va, vb = _pair(tmp_path)
    vb.remember("doc", "n", "new on B", origin="user", author_id="op")
    vb._conn.execute(  # change the first digit to one it is not (a fixed digit would be a no-op one time in 16)
        "UPDATE audit_journal SET value_sha256 = CASE substr(value_sha256, 1, 1) WHEN 'f' THEN '0' ELSE 'f' END "
        "|| substr(value_sha256, 2) WHERE sequence = 1"
    )
    vb._conn.commit()
    before = _dump(va)
    with pytest.raises(VaultIntegrityError):
        merge_vaults(va, vb, author_id="op", origin="user")
    assert _dump(va) == before
    va.close(), vb.close()


def test_merge_records_a_keyless_vault_wrote_are_dropped_when_it_is_given_a_key(tmp_path: Path) -> None:
    """A vault opened without a passphrase stores its merge records (whole entries) as plain JSON. When it is
    adopted under a passphrase nothing vouches for them: they are dropped in the adoption, counted in its
    report, the text leaves the columns, and the next merge holds the difference as a conflict again."""
    pa = tmp_path / "a.sqlite"
    va = SQLiteMemoryVault(str(pa), allow_plaintext=True, auto_gate=False)
    va.remember("doc", "k", "seed text", origin="user", author_id="op")
    va.export_snapshot(tmp_path / "s0.json", scope="*")
    vb = _open(tmp_path / "b.sqlite", PASS_B)
    vb.import_snapshot(tmp_path / "s0.json")
    merge_vaults(va, vb, author_id="op", origin="user")
    va.remember("doc", "k", "edit on A", origin="user", author_id="op")
    vb.remember("doc", "k", "edit on B", origin="user", author_id="op")
    assert va.merge_from(vb, author_id="op", origin="user")["conflicts_opened"] == 1
    stored = va._conn.execute("SELECT peer_envelope_json FROM merge_conflicts").fetchone()[0]
    assert "edit on B" in stored  # control: the keyless vault held the peer's text in the clear
    va.close()

    va = SQLiteMemoryVault(str(pa), passphrase=PASS_A, allow_plaintext=True, adopt_keyless=True, auto_gate=False)

    assert va.integrity_upgrade["merge_records_dropped_from_keyless_vault"] == 4  # three snapshots, one baseline
    assert va.list_merge_conflicts() == []
    rows = va._conn.execute("SELECT local_envelope_json, peer_envelope_json, base_envelope_json FROM merge_conflicts")
    assert not any(col for row in rows.fetchall() for col in row)
    assert va._conn.execute("SELECT COUNT(*) FROM merge_peers").fetchone()[0] == 0
    assert va.merge_from(vb, author_id="op", origin="user")["conflicts_opened"] == 1
    assert len(va.list_merge_conflicts()) == 1 and va.verify_audit_chain()
    assert not va.scrub_owed()
    va.close(), vb.close()
