"""Review SIDE (commit af4b22e): R8 merge bookkeeping (``merge_peers`` cursors and baselines, ``merge_conflicts``),
what of it is authenticated, what a writer to the file can change, scope binding, and rekey.

TEST CONVENTION (applies to every test in this file)
- A finding test ASSERTS THE CORRECT/SECURE BEHAVIOUR and is marked ``xfail(strict=True, reason="<id>")`` while
  the defect exists: the file is green now and goes red the day the defect is fixed.
- Beside each finding test there is a positive control (a plain passing test: the fixture works and the
  neighbouring correct behaviour holds).
- Checks that hold are plain tests named ``test_pass_*``.

The raw edits model a party who can write the vault file but does not hold the passphrase. In the ``plain``
mode (no SQLCipher driver, ``KIBISIS_ALLOW_PLAINTEXT=1``; the ``plain_file`` fixture of the suite) such a writer
needs no key. In the ``cipher`` mode the edit is made with the page key, as the suite's own tests do, to show
the same code path; there the writer would need the passphrase.
"""
from __future__ import annotations

import json
import logging
import shutil
import sqlite3
from pathlib import Path

import pytest

import kibisis.vault as vault_module
from kibisis import SQLiteMemoryVault
from kibisis._vault_crypto import VaultIntegrityError
from kibisis._vault_merge import merge_vaults

PA = "side review passphrase alpha (test only)"
PB = "side review passphrase bravo (test only)"
PN = "side review passphrase new (test only)"
MARKER = "SIDE-SPILL-MARKER-7731"
SUMMARY = ("applied_count", "conflicts_opened")


@pytest.fixture(params=["plain", "cipher"])
def mode(request, monkeypatch):
    """``plain``: a vault without SQLCipher (the suite's ``plain_file`` fixture). ``cipher``: the default."""
    for name in ("KIBISIS_PASSPHRASE", "KIBISIS_PASSPHRASE_FILE", "KIBISIS_VERIFICATION_QUORUM", "KIBISIS_REQUIRE_FIPS"):
        monkeypatch.delenv(name, raising=False)
    if request.param == "plain":
        monkeypatch.setattr(vault_module, "sqlcipher3", sqlite3)
        monkeypatch.setattr(vault_module, "_sqlcipher_available", lambda: False)
        monkeypatch.setenv("KIBISIS_ALLOW_PLAINTEXT", "1")
    else:
        pytest.importorskip("sqlcipher3")
    log = logging.getLogger("kibisis")
    level = log.level
    log.setLevel(logging.ERROR)  # put back below: a level left on the logger empties caplog in later tests
    yield request.param
    log.setLevel(level)


def _raw(path, mode, pw):
    if mode == "plain":
        return sqlite3.connect(str(path))
    import sqlcipher3

    conn = sqlcipher3.connect(str(path))
    conn.execute("PRAGMA key = '%s'" % pw)
    return conn


def _edit(path, mode, pw, sql, params=()):
    conn = _raw(path, mode, pw)
    try:
        conn.execute(sql, params)
        conn.commit()
    finally:
        conn.close()


def _rows(path, mode, pw, sql, params=()):
    conn = _raw(path, mode, pw)
    try:
        return conn.execute(sql, params).fetchall()
    finally:
        conn.close()


def _open(path, pw, **kw):
    return SQLiteMemoryVault(str(path), passphrase=pw, auto_gate=False, **kw)


def _copy(src, dst):
    shutil.copy(str(src), str(dst))
    for suffix in ("-wal", "-shm"):
        if Path(str(src) + suffix).exists():
            shutil.copy(str(src) + suffix, str(dst) + suffix)
    return dst


def _entry(v, key, scope="default", category="doc"):
    """(content, epistemic_state, origin) of an entry, or None."""
    row = v._conn.execute(
        "SELECT * FROM entities WHERE scope = ? AND category = ? AND key = ?", (scope, category, key)
    ).fetchone()
    return None if row is None else (v._open_entry(row), row["epistemic_state"], row["origin"])


def _content(v, key, scope="default", category="doc"):
    got = _entry(v, key, scope, category)
    return None if got is None else got[0]


def _put(v, key, text, scope="default", category="doc"):
    v.remember(category, key, text, origin="user", author_id="op", scope=scope)


def _merge(a, b, **kw):
    report = a.merge_from(b, origin="user", author_id="op", **kw)
    return {k: report[k] for k in SUMMARY}


def _pair(tmp_path: Path, name: str = "p", extra=None):
    """Vaults A and B forked from one snapshot (k1, k2, k4 in scope default, s1 in scope other) and merged once
    in both directions, so each holds a baseline for the other. Returns the two paths (both closed)."""
    sub = tmp_path / name
    sub.mkdir()
    pa, pb, snap = sub / "a.sqlite", sub / "b.sqlite", sub / "s0.json"
    a = _open(pa, PA)
    for key in ("k1", "k2", "k4"):
        _put(a, key, key + "-initial")
    _put(a, "s1", "s1-initial", scope="other")
    if extra:
        extra(a)
    a.export_snapshot(str(snap), scope="*")
    b = _open(pb, PB)
    b.import_snapshot(str(snap))
    merge_vaults(a, b, author_id="op", origin="user")
    a.close()
    b.close()
    return pa, pb


def _diverge_k4(pa, pb):
    a, b = _open(pa, PA), _open(pb, PB)
    _put(a, "k4", "k4-A-edit")
    _put(b, "k4", "k4-B-edit")
    return a, b


# ---------------------------------------------------------------------------------------------------------
# Controls for the fixture
# ---------------------------------------------------------------------------------------------------------

def test_pass_side_control_three_way_merge_applies_one_sided_edits_and_holds_divergent_ones(tmp_path, mode):
    """Control for every test below (convention above): with the stored baseline, an edit made only on the peer is
    applied without a conflict, and edits made on both sides open one conflict and keep the local value."""
    pa, pb = _pair(tmp_path)
    a, b = _diverge_k4(pa, pb)
    try:
        _put(b, "k2", "k2-B-edit")
        assert _merge(a, b) == {"applied_count": 1, "conflicts_opened": 1}
        assert _content(a, "k2") == "k2-B-edit" and _content(a, "k4") == "k4-A-edit"
        assert [c["key"] for c in a.list_merge_conflicts()] == ["k4"]
        assert a.verify_audit_chain()
    finally:
        a.close()
        b.close()


def test_side08_merge_blobs_are_sealed_and_edited_cursor_columns_are_refused(tmp_path, mode):
    """``merge_peers`` holds one row per peer: plain columns ``peer_vault_id``, ``last_merged_at``,
    ``last_peer_head_seq``, ``last_peer_head_hash``, ``baseline_id`` and an AES-GCM envelope
    ``baseline_envelope_json`` (AAD ``baseline:<peer id>``). At the audited commit the cursor columns and
    ``baseline_id`` were written and never read, so editing them changed nothing. They are now repeated inside
    the sealed baseline and in the signed ``vault_merge`` event: an edited row refuses the next merge."""
    pa, pb = _pair(tmp_path)
    cols = [r[1] for r in _rows(pa, mode, PA, "PRAGMA table_info(merge_peers)")]
    assert cols == ["peer_vault_id", "last_merged_at", "last_peer_head_seq", "last_peer_head_hash", "baseline_id",
                    "baseline_envelope_json"]
    env = json.loads(_rows(pa, mode, PA, "SELECT baseline_envelope_json FROM merge_peers")[0][0])
    assert env.get("cipher") == "aes-256-gcm" and "k2-initial" not in json.dumps(env)
    b = _open(pb, PB)
    _put(b, "k2", "k2-B-edit")
    b.close()
    _edit(pa, mode, PA, "UPDATE merge_peers SET last_peer_head_seq = 1000000000, last_peer_head_hash = '', baseline_id = 'x'")
    a, b = _open(pa, PA), _open(pb, PB)
    try:
        with pytest.raises(VaultIntegrityError):
            _merge(a, b)
        assert _content(a, "k2") == "k2-initial"
    finally:
        a.close()
        b.close()


# ---------------------------------------------------------------------------------------------------------
# SIDE-04: a plaintext baseline is accepted in a keyed vault
# ---------------------------------------------------------------------------------------------------------

def test_side04_plaintext_baseline_must_not_be_accepted_by_a_keyed_vault(tmp_path, mode):
    """SIDE-04 (convention above). ``_open_merge_blob`` falls back to ``json.loads(stored)`` when the stored text
    is not an envelope that decrypts. A writer without the key replaces the sealed baseline of a peer with plain
    JSON that states the local entry's current value as the common base. The next merge then sees "only the peer
    changed" and overwrites the local edit: no conflict, no error. Secure behaviour: refuse the baseline, or at
    least still hold the divergent edit as a conflict (as the control above does)."""
    pa, pb = _pair(tmp_path)
    a, b = _diverge_k4(pa, pb)
    peer_id = b.vault_id
    local = a._capture_merge_state()["entities"][("default", "doc", "k4")]
    a.close()
    b.close()
    forged = json.dumps({"entries": [{
        "scope": "default", "category": "doc", "key": "k4", "content": "k4-A-edit", "archived": False,
        "valid_from": local["valid_from"], "valid_until": local["valid_until"],
        "metadata": {"act_class": "inform", "author_id": "op", "origin_class": "principal"},
        "epistemic_state": "candidate",
    }]})
    _edit(pa, mode, PA, "UPDATE merge_peers SET baseline_envelope_json = ? WHERE peer_vault_id = ?", (forged, peer_id))
    a, b = _open(pa, PA), _open(pb, PB)
    try:
        # Decided by the repair: the merge refuses the baseline, for this reason and no other.
        with pytest.raises(VaultIntegrityError, match="baseline record does not open under this vault's key"):
            _merge(a, b)
        assert _content(a, "k4") == "k4-A-edit"  # and the local edit is still there
    finally:
        a.close()
        b.close()


# ---------------------------------------------------------------------------------------------------------
# SIDE-05: a plaintext snapshot planted in merge_conflicts is written into the vault by take_peer
# ---------------------------------------------------------------------------------------------------------

PLANTED = json.dumps({
    "scope": "other", "category": "policy", "key": "admin", "content": "planted by a writer to the file",
    "metadata": {}, "version": 1, "archived": False, "valid_from": None, "valid_until": None,
    "epistemic_state": "verified", "origin": "user",
})


def _open_conflict(tmp_path):
    pa, pb = _pair(tmp_path)
    a, b = _diverge_k4(pa, pb)
    cid = a.merge_from(b, origin="user", author_id="op")["conflict_ids"][0]
    a.close()
    b.close()
    return pa, pb, cid


def test_pass_side_control_take_peer_writes_the_peer_value_at_the_conflict_locator(tmp_path, mode):
    """Control for SIDE-05 (convention above): on an untouched conflict row, ``take_peer`` writes the peer's value
    at the conflict's own locator and nowhere else."""
    pa, _pb, cid = _open_conflict(tmp_path)
    a = _open(pa, PA)
    try:
        assert a.resolve_merge_conflict(cid, decision="take_peer", author_id="op", origin="user")["status"] == "resolved"
        assert _content(a, "k4") == "k4-B-edit"
        assert _entry(a, "admin", scope="other", category="policy") is None
        assert a.verify_audit_chain()
    finally:
        a.close()


def test_side05_planted_conflict_snapshot_must_not_be_written_by_take_peer(tmp_path, mode):
    """SIDE-05 (convention above). A writer without the key replaces ``peer_envelope_json`` of an open conflict on
    default/doc/k4 with plain JSON naming other/policy/admin, ``epistemic_state`` verified. The plaintext fallback
    accepts it; ``take_peer`` upserts the snapshot's own locator and state, sealed and signed by the vault, and
    the journal names default/doc/k4. Secure behaviour: the row is refused (listing or resolving raises), or
    nothing is written outside the conflict's locator."""
    pa, _pb, cid = _open_conflict(tmp_path)
    _edit(pa, mode, PA, "UPDATE merge_conflicts SET peer_envelope_json = ? WHERE conflict_id = ?", (PLANTED, cid))
    a = _open(pa, PA)
    try:
        # Decided by the repair: listing and resolving both refuse the record, for this reason.
        with pytest.raises(VaultIntegrityError, match="record does not open under this vault's key"):
            a.list_merge_conflicts()
        with pytest.raises(VaultIntegrityError, match="record does not open under this vault's key"):
            a.resolve_merge_conflict(cid, decision="take_peer", author_id="op", origin="user")
        assert _entry(a, "admin", scope="other", category="policy") is None
    finally:
        a.close()


def test_side05_fabricated_conflict_row_must_not_be_listed_or_resolved(tmp_path, mode):
    """SIDE-05, second form (convention above). No merge ever opened this conflict: the whole row is inserted by a
    writer without the key (no ``vault_merge`` journal event names its id). Secure behaviour: it is not offered
    for review, or resolving it is refused."""
    pa, _pb = _pair(tmp_path)
    _edit(
        pa, mode, PA,
        "INSERT INTO merge_conflicts (conflict_id, scope, category, key, conflict_kind, peer_vault_id, peer_head_seq,"
        " peer_head_hash, local_envelope_json, peer_envelope_json, status, detected_at)"
        " VALUES ('fab-1', 'default', 'doc', 'k1', 'edit_edit', 'ffffffff-ffff-4fff-8fff-ffffffffffff', 1, '00', ?, ?, 'open', 1.0)",
        (PLANTED, PLANTED),
    )
    a = _open(pa, PA)
    try:
        # Decided by the repair: listing and resolving both refuse the row, for this reason.
        with pytest.raises(VaultIntegrityError, match="not opened by a journaled merge"):
            a.list_merge_conflicts()
        with pytest.raises((VaultIntegrityError, ValueError)) as refused:
            a.resolve_merge_conflict("fab-1", decision="take_peer", author_id="op", origin="user")
        assert "journal" in str(refused.value)
        assert _entry(a, "admin", scope="other", category="policy") is None
    finally:
        a.close()


# ---------------------------------------------------------------------------------------------------------
# SIDE-06: a baseline that does not authenticate is treated as "first merge" (or raises a raw JSON error)
# ---------------------------------------------------------------------------------------------------------

def _other_peers_baseline(tmp_path, mode):
    """A sealed baseline that A holds for a third vault C: a valid envelope under A's key, wrong peer in the AAD."""
    sub = tmp_path / "three"
    sub.mkdir()
    a = _open(sub / "a.sqlite", PA)
    _put(a, "k2", "k2-initial")
    c = _open(sub / "c.sqlite", PB)
    merge_vaults(a, c, author_id="op", origin="user")
    a.close()
    c.close()
    return _rows(sub / "a.sqlite", mode, PA, "SELECT baseline_envelope_json FROM merge_peers")[0][0]


@pytest.mark.parametrize("edit", ["empty_object", "garbage", "row_deleted", "peer_id_changed"])
def test_side06_unauthenticated_baseline_of_a_known_peer_is_refused(tmp_path, mode, edit):
    """SIDE-06 (convention above). The journal of A holds a signed ``vault_merge`` event for this peer with its
    ``baseline_id``, so A knows it has merged with it. A writer without the key sets the baseline to ``{}``, to
    text that is not JSON, deletes the ``merge_peers`` row, or changes the peer id on it. Correct behaviour: the
    next merge with that peer raises ``VaultIntegrityError``. Today the first, third and fourth are read as "no
    baseline" (a one-sided peer edit becomes a conflict, nothing is reported) and the second raises
    ``json.JSONDecodeError``. Control: ``test_pass_side_control_three_way_merge_...`` above."""
    pa, pb = _pair(tmp_path)
    b = _open(pb, PB)
    _put(b, "k2", "k2-B-edit")
    b.close()
    sql = {
        "empty_object": "UPDATE merge_peers SET baseline_envelope_json = '{}'",
        "garbage": "UPDATE merge_peers SET baseline_envelope_json = 'not json'",
        "row_deleted": "DELETE FROM merge_peers",
        "peer_id_changed": "UPDATE merge_peers SET peer_vault_id = 'ffffffff-ffff-4fff-8fff-ffffffffffff'",
    }[edit]
    _edit(pa, mode, PA, sql)
    a, b = _open(pa, PA), _open(pb, PB)
    try:
        with pytest.raises(VaultIntegrityError):
            _merge(a, b)
    finally:
        a.close()
        b.close()


def test_side06_baseline_of_another_peer_is_refused(tmp_path, mode):
    """SIDE-06, swap (convention above). The AAD binds a baseline to its peer id, so peer C's envelope does not
    decrypt under peer B's row; the fallback then parses the envelope JSON itself, finds no ``entries`` and the
    merge runs as a first merge. Correct behaviour: ``VaultIntegrityError``. (The swap is done between two vaults
    made with the same passphrase strings; the envelope carries its own salt, so it is A's own envelope format.)"""
    pa, pb = _pair(tmp_path)
    foreign = _other_peers_baseline(tmp_path, mode)
    b = _open(pb, PB)
    _put(b, "k2", "k2-B-edit")
    b.close()
    _edit(pa, mode, PA, "UPDATE merge_peers SET baseline_envelope_json = ?", (foreign,))
    a, b = _open(pa, PA), _open(pb, PB)
    try:
        with pytest.raises(VaultIntegrityError):
            _merge(a, b)
    finally:
        a.close()
        b.close()


# ---------------------------------------------------------------------------------------------------------
# SIDE-07: the baseline of a one-way merge assumes the peer converged; SIDE-08: the peer cursor is never read
# ---------------------------------------------------------------------------------------------------------

def test_side07_second_one_way_merge_must_not_revert_a_local_edit(tmp_path, mode):
    """SIDE-07 (convention above). No file edit, ordinary API use (the CLI default is one-way). A edits k2 and
    pulls from B twice. The first pull keeps A's edit and stores it as the common baseline although B never
    received it; the second pull then reads B's unchanged old value as "only the peer changed" and overwrites A's
    edit, with no conflict. Correct behaviour: the local edit survives any number of pulls from an unchanged peer.
    Control inside: after the first pull the edit is still there."""
    pa, pb = _pair(tmp_path)
    a, b = _open(pa, PA), _open(pb, PB)
    try:
        _put(a, "k2", "k2-A-newer")
        assert _merge(a, b) == {"applied_count": 0, "conflicts_opened": 0}
        assert _content(a, "k2") == "k2-A-newer"  # control
        second = _merge(a, b)
        assert _content(a, "k2") == "k2-A-newer"
        assert second == {"applied_count": 0, "conflicts_opened": 0}
    finally:
        a.close()
        b.close()


def test_side08_peer_rolled_back_below_the_recorded_cursor_must_be_refused(tmp_path, mode):
    """SIDE-08 (convention above). A and B are in sync at B's head N (both merged in both directions). The file of
    B is then replaced by an older copy of itself (a whole-file replacement needs no key, with or without
    SQLCipher): its journal verifies, its head is below the head A recorded for it. Correct behaviour: A refuses
    the merge (or holds the differences as conflicts). Today A applies the stale values over its own.
    Control inside: the recorded cursor really is above the old copy's head, and both sides held the new value."""
    pa, pb = _pair(tmp_path)
    old = _copy(pb, tmp_path / "b-old.sqlite")
    a, b = _open(pa, PA), _open(pb, PB)
    _put(b, "k2", "k2-B-newer")
    merge_vaults(a, b, author_id="op", origin="user")
    assert _content(a, "k2") == _content(b, "k2") == "k2-B-newer"
    cursor = a._conn.execute("SELECT last_peer_head_seq FROM merge_peers").fetchone()[0]
    a.close()
    b.close()
    stale = _open(old, PB)
    a = _open(pa, PA)
    try:
        assert stale._conn.execute("SELECT sequence FROM audit_head").fetchone()[0] < cursor  # control
        # Decided by the repair: the merge refuses the older copy, for this reason and no other.
        with pytest.raises(ValueError, match="is an older copy than the one merged last"):
            _merge(a, stale)
        assert _content(a, "k2") == "k2-B-newer"
    finally:
        a.close()
        stale.close()


# ---------------------------------------------------------------------------------------------------------
# SIDE-09: merge_conflicts rows are not authenticated
# ---------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("edit", ["status_resolved", "row_deleted"])
def test_side09_removed_open_conflict_is_reported(tmp_path, mode, edit):
    """SIDE-09 (convention above). ``merge_conflicts`` rows carry no MAC; ``status`` is a plain column. The signed
    ``vault_merge`` event lists the conflict ids it opened and no ``merge_conflict_resolved`` event exists for
    this one. A writer without the key deletes the row or sets ``status`` to resolved. Correct behaviour: the
    vault still lists the conflict, or listing raises, or journal verification fails. Today the conflict is gone
    from the review list and ``verify_audit_chain()`` is True. Control inside: before the edit it is listed."""
    pa, _pb, cid = _open_conflict(tmp_path)
    a = _open(pa, PA)
    assert [c["conflict_id"] for c in a.list_merge_conflicts()] == [cid]  # control
    a.close()
    sql = {"status_resolved": "UPDATE merge_conflicts SET status = 'resolved'", "row_deleted": "DELETE FROM merge_conflicts"}[edit]
    _edit(pa, mode, PA, sql)
    a = _open(pa, PA)
    try:
        # Decided by the repair: listing refuses, for this reason and no other.
        with pytest.raises(VaultIntegrityError, match="missing or marked closed"):
            a.list_merge_conflicts()
    finally:
        a.close()


def test_pass_side_removed_open_conflict_is_reopened_by_the_next_merge_with_that_peer(tmp_path, mode):
    """Convention above: this check holds. The entry itself is untouched by the edit of SIDE-09 (the local value
    stays), and the next merge with the same peer opens the conflict again."""
    pa, pb, _cid = _open_conflict(tmp_path)
    _edit(pa, mode, PA, "DELETE FROM merge_conflicts")
    a, b = _open(pa, PA), _open(pb, PB)
    try:
        assert _merge(a, b) == {"applied_count": 0, "conflicts_opened": 1}
        assert _content(a, "k4") == "k4-A-edit" and len(a.list_merge_conflicts()) == 1
    finally:
        a.close()
        b.close()


# ---------------------------------------------------------------------------------------------------------
# SIDE-10: nothing is bound to scope
# ---------------------------------------------------------------------------------------------------------

def test_side10_scoped_merge_must_keep_the_baseline_of_other_scopes(tmp_path, mode):
    """SIDE-10 (convention above). No file edit. There is one baseline per peer, not per (peer, scope);
    ``merge_from(scope='other')`` stores a baseline that holds only scope ``other``. A later full merge has no base
    for scope ``default``, so an edit made only on the peer is held as a conflict instead of applied.
    Control: the same edit without the scoped merge in between is applied
    (``test_pass_side_control_three_way_merge_...``)."""
    pa, pb = _pair(tmp_path)
    a, b = _open(pa, PA), _open(pb, PB)
    try:
        assert _merge(a, b, scope="other") == {"applied_count": 0, "conflicts_opened": 0}
        _put(b, "k2", "k2-B-edit")
        assert _merge(a, b) == {"applied_count": 1, "conflicts_opened": 0}
        assert _content(a, "k2") == "k2-B-edit"
    finally:
        a.close()
        b.close()


# ---------------------------------------------------------------------------------------------------------
# SIDE-11: spill_purge leaves the purged value in the merge baseline
# ---------------------------------------------------------------------------------------------------------

def _baseline_values(v):
    row = v._conn.execute("SELECT peer_vault_id, baseline_envelope_json FROM merge_peers").fetchone()
    base = v._open_merge_blob("baseline:" + row[0], row[1])
    return [e.get("content") for e in base["entries"]]


def test_side11_spill_purge_removes_the_value_from_the_merge_baseline(tmp_path, mode):
    """SIDE-11 (convention above). A value that was part of a merge is kept inside
    ``merge_peers.baseline_envelope_json``. ``spill_purge`` of that value deletes the entry and tombstones the
    value but leaves the baseline: it still decrypts to the purged text under the vault key (and, in a vault with
    no passphrase, it is plain text in the file). Correct behaviour: no copy remains.
    Control inside: the entry is gone and writing the value again is blocked."""
    pa, _pb = _pair(tmp_path, extra=lambda v: _put(v, "k3", MARKER, category="secret"))
    a = _open(pa, PA)
    try:
        assert MARKER in _baseline_values(a)  # control: the fixture put it there
        a.spill_purge(incident_id="INC-SIDE", author_id="op", entries=[("secret", "k3", "default")], origin="user")
        assert _entry(a, "k3", category="secret") is None  # control: the purge ran
        with pytest.raises(Exception, match="tombstone"):
            _put(a, "k3b", MARKER, category="secret")
        assert MARKER not in _baseline_values(a)
    finally:
        a.close()


# ---------------------------------------------------------------------------------------------------------
# Checklist 5: rekey
# ---------------------------------------------------------------------------------------------------------

def test_pass_side_rekey_keeps_merge_state_tombstones_and_journal_and_old_passphrase_fails_closed(tmp_path, mode):
    """Convention above: this check holds. ``rekey`` rotates the page key and wraps the unchanged content, signing,
    digest and term keys under the new passphrase, so no MAC or envelope is re-computed and all still verify:
    after it (same object and after a reopen) the open conflict lists and decrypts, the sealed baseline still
    drives a 3-way merge (a one-sided peer edit is applied, not held), the spill tombstone still blocks its value,
    the journal verifies; the old passphrase no longer opens the file. Without SQLCipher there is no page key and
    ``rekey`` refuses before writing anything. (``audit_redactions`` is empty here: see "Not verified".)"""
    pa, pb = _pair(tmp_path, extra=lambda v: _put(v, "k3", MARKER, category="secret"))
    a, b = _diverge_k4(pa, pb)
    try:
        assert _merge(a, b)["conflicts_opened"] == 1
        a.spill_purge(incident_id="INC-SIDE", author_id="op", entries=[("secret", "k3", "default")], origin="user")
        if mode == "plain":
            with pytest.raises(ValueError, match="SQLCipher"):
                a.rekey(PN, author_id="op", origin="user")
            assert a.verify_audit_chain()
            return
        result = a.rekey(PN, author_id="op", origin="user")
        assert result["old_key_opens"] is False and result["new_key_opens"] is True
        assert [c["peer"]["content"] for c in a.list_merge_conflicts()] == ["k4-B-edit"]
        assert a.verify_audit_chain()
        a.close()
        with pytest.raises(ValueError, match="authenticate or decrypt"):
            _open(pa, PA)
        a = _open(pa, PN)
        assert [c["local"]["content"] for c in a.list_merge_conflicts()] == ["k4-A-edit"]
        _put(b, "k2", "k2-B-edit")
        assert _merge(a, b) == {"applied_count": 1, "conflicts_opened": 1}
        assert _content(a, "k2") == "k2-B-edit" and len(a.list_merge_conflicts()) == 1
        with pytest.raises(Exception, match="tombstone"):
            _put(a, "k3b", MARKER, category="secret")
        assert a.verify_audit_chain()
        a.close()
        _open(pa, PN, read_only=True).close()
    finally:
        a.close()
        b.close()
