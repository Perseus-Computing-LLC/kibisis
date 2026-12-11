"""Audit of R8 (commit af4b22e), finding SIDE-09 and what its repair has to hold: the open rows of
``merge_conflicts`` are checked against the journal.

``merge_conflicts`` rows carry no MAC. Each ``vault_merge`` event lists the conflicts that merge left open and
every way out of the open set writes a ``merge_conflict_closed`` event, so the journal says which conflicts are
open. The raw edits below model a party who can write the vault file (see ``test_review_side_merge_state``,
whose fixtures these tests use: ``plain`` needs no key, ``cipher`` uses the page key to reach the same code).
"""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

from kibisis._vault_crypto import VaultIntegrityError

# The suite's import mode does not put ``tests/`` on the path, so the fixtures are loaded by file.
_spec = importlib.util.spec_from_file_location(
    "_side_merge_state_fixtures", Path(__file__).with_name("test_review_side_merge_state.py")
)
_side = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_side)
PA, PB = _side.PA, _side.PB
_content, _diverge_k4, _edit, _open = _side._content, _side._diverge_k4, _side._edit, _side._open
_open_conflict, _pair, _put, _rows = _side._open_conflict, _side._pair, _side._put, _side._rows
mode = _side.mode  # fixture: ``plain`` and ``cipher``

COLUMNS = (
    "conflict_id, scope, category, key, conflict_kind, peer_vault_id, peer_head_seq, peer_head_hash, "
    "local_envelope_json, peer_envelope_json, base_envelope_json, status, detected_at"
)


def _closed_events(v):
    rows = v._conn.execute(
        "SELECT key, metadata_json FROM audit_journal WHERE action = 'merge_conflict_closed' ORDER BY sequence"
    ).fetchall()
    return [(r["key"], json.loads(r["metadata_json"])["status"]) for r in rows]


def test_an_untouched_conflict_is_listed_resolved_and_journaled_as_closed(tmp_path, mode):
    """With no edit to the file, the conflict is listed, resolves, and leaves one closed event in the journal."""
    pa, _pb, cid = _open_conflict(tmp_path)
    a = _open(pa, PA)
    try:
        assert [c["conflict_id"] for c in a.list_merge_conflicts()] == [cid]
        a.resolve_merge_conflict(cid, decision="keep_local", author_id="op", origin="user")
        assert a.list_merge_conflicts() == []
        assert _closed_events(a) == [(cid, "resolved")]
        assert a.verify_audit_chain()
    finally:
        a.close()


def test_a_resolved_conflict_put_back_into_the_table_cannot_be_decided_again(tmp_path, mode):
    """The open row (with its sealed snapshots, which still open under the key) is saved, the conflict is
    resolved ``keep_local``, and a writer to the file puts the saved row back. ``take_peer`` on it would bring
    back the value the operator turned down. Both the listing and the resolution refuse; the entry stays."""
    pa, _pb, cid = _open_conflict(tmp_path)
    saved = _rows(pa, mode, PA, f"SELECT {COLUMNS} FROM merge_conflicts WHERE conflict_id = ?", (cid,))[0]
    a = _open(pa, PA)
    a.resolve_merge_conflict(cid, decision="keep_local", author_id="op", origin="user")
    a.close()
    _edit(pa, mode, PA, "DELETE FROM merge_conflicts")
    _edit(pa, mode, PA, f"INSERT INTO merge_conflicts ({COLUMNS}) VALUES ({', '.join('?' * 13)})", tuple(saved))
    a = _open(pa, PA)
    try:
        with pytest.raises(VaultIntegrityError):
            a.list_merge_conflicts()
        with pytest.raises(VaultIntegrityError):
            a.resolve_merge_conflict(cid, decision="take_peer", author_id="op", origin="user")
        assert _content(a, "k4") == "k4-A-edit"
    finally:
        a.close()


def test_the_next_merge_records_a_lost_conflict_record_and_opens_the_conflict_again(tmp_path, mode):
    """After the row is deleted the listing refuses. A new merge with the peer journals the loss, reports it,
    opens the conflict again under a new id, and the listing works again."""
    pa, pb, cid = _open_conflict(tmp_path)
    _edit(pa, mode, PA, "DELETE FROM merge_conflicts")
    a, b = _open(pa, PA), _open(pb, PB)
    try:
        with pytest.raises(VaultIntegrityError):
            a.list_merge_conflicts()
        report = a.merge_from(b, origin="user", author_id="op")
        assert report["conflict_records_lost"] == 1 and report["conflicts_opened"] == 1
        assert (cid, "lost") in _closed_events(a)
        listed = [c["conflict_id"] for c in a.list_merge_conflicts()]
        assert len(listed) == 1 and listed != [cid]
        assert a.verify_audit_chain()
    finally:
        a.close()
        b.close()


def test_a_merge_closes_an_open_row_that_no_journaled_merge_opened(tmp_path, mode):
    """A resolved conflict put back as an open row is not kept by the next merge as "the same conflict as last
    time": the merge closes it (snapshots cleared), counts it, and holds the difference under a new id."""
    pa, pb, cid = _open_conflict(tmp_path)
    saved = _rows(pa, mode, PA, f"SELECT {COLUMNS} FROM merge_conflicts WHERE conflict_id = ?", (cid,))[0]
    a = _open(pa, PA)
    a.resolve_merge_conflict(cid, decision="keep_local", author_id="op", origin="user")
    a.close()
    _edit(pa, mode, PA, "DELETE FROM merge_conflicts")
    _edit(pa, mode, PA, f"INSERT INTO merge_conflicts ({COLUMNS}) VALUES ({', '.join('?' * 13)})", tuple(saved))
    a, b = _open(pa, PA), _open(pb, PB)
    try:
        report = a.merge_from(b, origin="user", author_id="op")
        assert report["conflict_records_unjournaled"] == 1
        assert cid not in report["conflict_ids"]
        row = a._conn.execute("SELECT status, local_envelope_json FROM merge_conflicts WHERE conflict_id = ?", (cid,)).fetchone()
        assert row["status"] == "purged" and row["local_envelope_json"] == ""
        assert cid not in [c["conflict_id"] for c in a.list_merge_conflicts()]
        assert _content(a, "k4") == "k4-A-edit"
    finally:
        a.close()
        b.close()


def test_a_conflict_that_a_later_merge_no_longer_finds_is_journaled_as_closed(tmp_path, mode):
    """Both sides end at the same value: the later merge closes the conflict as superseded and journals it, so
    the listing stays consistent with the journal."""
    pa, pb, cid = _open_conflict(tmp_path)
    a, b = _open(pa, PA), _open(pb, PB)
    try:
        _put(a, "k4", "k4-agreed")
        _put(b, "k4", "k4-agreed")
        a.merge_from(b, origin="user", author_id="op")
        assert a.list_merge_conflicts() == []
        assert (cid, "superseded") in _closed_events(a)
        assert a.verify_audit_chain()
    finally:
        a.close()
        b.close()


def test_a_merge_event_marked_redacted_before_the_open_refuses_the_open(tmp_path, mode):
    """The ``redacted`` column is plain and merge events are never redacted. A file whose merge event carries
    the mark is refused when it is opened (the journal check of protected actions), before any merge."""
    pa, pb = _pair(tmp_path)
    _edit(pa, mode, PA, "UPDATE audit_journal SET redacted = 1 WHERE action = 'vault_merge'")
    with pytest.raises(VaultIntegrityError, match="protected action is marked redacted"):
        _open(pa, PA)
    with pytest.raises(VaultIntegrityError, match="protected action is marked redacted"):
        _open(pa, PA, read_only=True)


def test_a_merge_event_marked_redacted_after_the_open_is_not_skipped(tmp_path, mode):
    """The same mark set while the vault is open (another writer to the file): the cursor check and the conflict
    listing refuse instead of going on without the event."""
    pa, pb = _pair(tmp_path)
    a, b = _diverge_k4(pa, pb)
    try:
        a._conn.execute("UPDATE audit_journal SET redacted = 1 WHERE action = 'vault_merge'")
        a._conn.commit()
        with pytest.raises(VaultIntegrityError):
            a.merge_from(b, origin="user", author_id="op")
        with pytest.raises(VaultIntegrityError):
            a.list_merge_conflicts()
        assert _content(a, "k4") == "k4-A-edit"
    finally:
        a.close()
        b.close()


def test_health_does_not_report_zero_open_conflicts_when_the_records_cannot_be_trusted(tmp_path, mode):
    """The health tool counted open conflicts and turned any error into 0. With the row deleted it now reports
    no count and names the error class; with the table intact it reports 1 and no error."""
    from kibisis.mcp_server import KibisisMCPServer

    pa, _pb, _cid = _open_conflict(tmp_path)
    server = KibisisMCPServer(vault=_open(pa, PA), scope="default")
    try:
        health = server._health()
        assert health["open_merge_conflicts"] == 1 and health["open_merge_conflicts_error"] is None
    finally:
        server.vault.close()
    _edit(pa, mode, PA, "DELETE FROM merge_conflicts")
    server = KibisisMCPServer(vault=_open(pa, PA), scope="default")
    try:
        health = server._health()
        assert health["open_merge_conflicts"] is None
        assert health["open_merge_conflicts_error"] == "VaultIntegrityError"
    finally:
        server.vault.close()


def test_a_merge_closes_an_open_row_planted_for_a_vault_that_was_never_merged(tmp_path, mode):
    """An open row naming a peer this vault never merged with makes the listing refuse. Any merge closes it, so
    the operator is not left with a listing that refuses for good."""
    pa, pb, cid = _open_conflict(tmp_path)
    saved = list(_rows(pa, mode, PA, f"SELECT {COLUMNS} FROM merge_conflicts WHERE conflict_id = ?", (cid,))[0])
    saved[0], saved[5] = "planted-conflict", "no-such-vault"
    _edit(pa, mode, PA, f"INSERT INTO merge_conflicts ({COLUMNS}) VALUES ({', '.join('?' * 13)})", tuple(saved))
    a, b = _open(pa, PA), _open(pb, PB)
    try:
        with pytest.raises(VaultIntegrityError):
            a.list_merge_conflicts()
        assert a.merge_from(b, origin="user", author_id="op")["conflict_records_unjournaled"] == 1
        assert [c["conflict_id"] for c in a.list_merge_conflicts()] == [cid]
    finally:
        a.close()
        b.close()
