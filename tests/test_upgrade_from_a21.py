"""A vault written by the released kibisis 0.1.0a21 is read and upgraded by this version.

0.1.0a21 is the last release before journal format 4: its file has no ``audit_journal.redacted``
column, no ``vault_id`` record and no merge tables, and every journal row is format 3. The fixture
is made by ``tests/fixtures/make_a21_vault.py`` with that release installed.

Found by the audit of the redactable journal: at commit af4b22e a read-only open of such a file
failed with ``OperationalError: no such column: redacted`` (the column is added by the writable
migration, which a read-only open does not run).
"""
from __future__ import annotations

import hashlib
import shutil
import sqlite3
from pathlib import Path

import pytest

import kibisis.vault as vault_module
from kibisis import SQLiteMemoryVault, TombstonedValueError

# Kept in its own folder: tests/test_review7_final.py runs a lifecycle test over every vault file directly
# under tests/fixtures/, and those are files from before the integrity upgrade under another passphrase.
FIXTURE = Path(__file__).parent / "fixtures" / "releases" / "vault-0.1.0a21-fallback.sqlite"
FIXTURE_PASS = "a21 fixture passphrase (test only)"  # see tests/fixtures/make_a21_vault.py
TOMBSTONED = "9031-fixture"


@pytest.fixture(autouse=True)
def _no_passphrase_from_environment(monkeypatch):
    monkeypatch.delenv("KIBISIS_PASSPHRASE", raising=False)
    monkeypatch.delenv("KIBISIS_PASSPHRASE_FILE", raising=False)


@pytest.fixture(params=["fallback", "sqlcipher"])
def mode(request, monkeypatch):
    if request.param == "fallback":
        monkeypatch.setattr(vault_module, "sqlcipher3", sqlite3)
        monkeypatch.setenv("KIBISIS_ALLOW_PLAINTEXT", "1")  # fallback mode is opt-in: the file is plain on disk
    elif not vault_module._sqlcipher_available():
        pytest.skip("sqlcipher3 is not installed")
    return request.param


def _copy(tmp_path: Path) -> Path:
    db = tmp_path / "a21.sqlite"
    shutil.copyfile(FIXTURE, db)
    return db


def _files(db: Path) -> dict:
    return {
        p.name: hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(db.parent.iterdir()) if p.name.startswith(db.name)
    }


def test_premise_the_fixture_is_what_0_1_0a21_wrote() -> None:
    con = sqlite3.connect(f"file:{FIXTURE}?mode=ro", uri=True)
    try:
        columns = [r[1] for r in con.execute("PRAGMA table_info(audit_journal)")]
        formats = {r[0] for r in con.execute("SELECT format FROM audit_journal")}
        meta = {r[0] for r in con.execute("SELECT key FROM vault_meta")}
        tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
    finally:
        con.close()
    assert "redacted" not in columns and "value_commitment" not in columns
    assert formats == {3}
    assert "vault_id" not in meta and "journal_high_water" in meta
    assert not {t for t in tables if t.startswith("merge_")} and "audit_redactions" not in tables


def test_a_read_only_open_reads_the_vault_and_writes_nothing(tmp_path: Path, mode) -> None:
    db = _copy(tmp_path)
    before = _files(db)
    vault = SQLiteMemoryVault(str(db), passphrase=FIXTURE_PASS, auto_gate=False, read_only=True)
    try:
        assert vault.get("ops", "public_note").content == "The lobby opens at 0700"
        assert vault.get("contacts", "alice", scope="team").content == "Alice prefers email"
        assert vault.get("notes", "old").archived is True  # archived by 0.1.0a21
        assert vault.verify_audit_chain()
        assert vault.vault_id == "unassigned"  # none stored, and a read-only open does not make one up
        events = vault.list_audit_events(limit=50)
        assert len(events) == 8 and not any(e.redacted for e in events)
        assert vault.list_merge_conflicts() == []
        from kibisis.tui import TuiController

        screen = TuiController(vault, author_id="op")
        assert any("Vault ID" in line and "unassigned" in line for line in screen.health_lines())
        assert len(screen.recent_audit_rows()) == 8
    finally:
        vault.close()
    assert _files(db) == before


def test_the_verify_command_reads_the_vault_as_0_1_0a21_left_it(tmp_path: Path, mode, monkeypatch, capsys) -> None:
    import json

    from kibisis.__main__ import main

    db = _copy(tmp_path)
    before = _files(db)
    monkeypatch.setenv("KIBISIS_PASSPHRASE", FIXTURE_PASS)
    assert main(["verify", "--db", str(db)]) == 0
    assert json.loads(capsys.readouterr().out) == {"journal_valid": True, "error": None}
    assert _files(db) == before


def test_a_read_only_open_still_fails_when_a_journal_row_was_edited(tmp_path: Path, mode) -> None:
    """Control for the columns read as NULL: the row hashes are still checked."""
    db = _copy(tmp_path)
    con = sqlite3.connect(db)
    con.execute("UPDATE audit_journal SET key = 'bob' WHERE sequence = 2")
    con.commit()
    con.close()
    vault = SQLiteMemoryVault(str(db), passphrase=FIXTURE_PASS, auto_gate=False, read_only=True)
    try:
        assert vault.verify_audit_chain() is False
    finally:
        vault.close()


def test_a_read_only_open_does_not_hide_a_format_4_row_when_its_columns_are_gone(tmp_path: Path, mode) -> None:
    """A file with a format 4 row and no commitment columns is not a file an older release wrote:
    the row has nothing to verify against and the journal does not verify."""
    db = _copy(tmp_path)
    con = sqlite3.connect(db)
    con.execute("UPDATE audit_journal SET format = 4 WHERE sequence = 8")
    con.commit()
    con.close()
    try:
        vault = SQLiteMemoryVault(str(db), passphrase=FIXTURE_PASS, auto_gate=False, read_only=True)
    except Exception:
        return  # refused at the open
    try:
        assert vault.verify_audit_chain() is False
    finally:
        vault.close()


def test_a_writable_open_upgrades_the_vault_and_keeps_its_journal(tmp_path: Path, mode) -> None:
    db = _copy(tmp_path)
    vault = SQLiteMemoryVault(str(db), passphrase=FIXTURE_PASS, auto_gate=False)
    try:
        assert vault.get("ops", "public_note").content == "The lobby opens at 0700"
        assert vault.verify_audit_chain()
        with pytest.raises(TombstonedValueError):  # the tombstone 0.1.0a21 wrote still blocks the value
            vault.remember("secrets", "pin_once_more", TOMBSTONED, origin="user", author_id="op")
        vault.remember("ops", "new_note", "Written after the upgrade", origin="user", author_id="op")
        rows = vault._conn.execute("SELECT sequence, format, redacted FROM audit_journal ORDER BY sequence").fetchall()
        assert [int(r[1]) for r in rows[:8]] == [3] * 8  # the rows 0.1.0a21 wrote are kept as written
        assert {int(r[1]) for r in rows[8:]} == {4} and len(rows) > 8  # new rows use the redactable layout
        assert all(int(r[2]) == 0 for r in rows)
        assert vault.verify_audit_chain()
        vault_id = vault.vault_id
        assert vault_id != "unassigned"
    finally:
        vault.close()
    again = SQLiteMemoryVault(str(db), passphrase=FIXTURE_PASS, auto_gate=False)
    try:
        assert again.vault_id == vault_id
        assert again.get("ops", "new_note").content == "Written after the upgrade"
        assert again.verify_audit_chain()
    finally:
        again.close()


def test_a_row_0_1_0a21_wrote_can_be_redacted_after_the_upgrade(tmp_path: Path, mode) -> None:
    """A format 3 row has no commitments, so its redaction is kept as a side record; the chain still
    verifies and the row's locator and metadata are gone from the journal."""
    db = _copy(tmp_path)
    vault = SQLiteMemoryVault(str(db), passphrase=FIXTURE_PASS, auto_gate=False)
    try:
        result = vault.redact_journal_rows(incident_id="INC-A21", author_id="op", sequences=[2], origin="user")
        assert result["redacted_sequences"] == [2]
        row = vault._conn.execute("SELECT category, key, redacted FROM audit_journal WHERE sequence = 2").fetchone()
        assert int(row[2]) == 1 and "alice" not in (row[0] or "") + (row[1] or "")
        assert vault.verify_audit_chain()
        with pytest.raises(ValueError, match="never redacted"):  # the tombstone event stays
            vault.redact_journal_rows(incident_id="INC-A21", author_id="op", sequences=[7], origin="user")
    finally:
        vault.close()
    again = SQLiteMemoryVault(str(db), passphrase=FIXTURE_PASS, auto_gate=False)
    try:
        assert again.verify_audit_chain()
    finally:
        again.close()
