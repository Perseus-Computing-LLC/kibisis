"""Review N2 (commit af4b22e): what a reader WITHOUT the key sees in a really encrypted vault file
(checklist item 1, keyed half), and whether a redaction is refused on a journal that already fails
(checklist items 4/5, hardening).

TEST CONVENTION: a finding test ASSERTS THE CORRECT/SECURE BEHAVIOUR and is marked
``@pytest.mark.xfail(strict=True, reason="<finding id>")`` while the defect exists, so this file is green
now and turns red the day the defect is fixed. Beside each finding test is a positive control (a plain
passing test showing the fixture works and the neighbouring correct behaviour holds). Checks that hold
are plain tests named ``test_pass_*``. Review only: nothing under src/ or bindings/ is changed.

Unlike the other review files, the first test here leaves SQLCipher ON (it is skipped where the
``sqlcipher3`` module is not installed), so the page encryption itself is what is looked at.
"""

import sqlite3
from pathlib import Path

import pytest

import kibisis.vault as vault_module
from kibisis import SQLiteMemoryVault

PASS = "review-n2 keyed-file passphrase (test only)"
NAMES = (b"zebra_category", b"zebra_key_name", b"zebra content text", b"zebra_meta_text")


def _raw(path):
    return b"".join(Path(str(path) + s).read_bytes() for s in ("", "-wal", "-shm", "-journal")
                    if Path(str(path) + s).exists())


def _fill(v):
    v.remember("zebra_category", "zebra_key_name", "zebra content text", metadata={"ref": "zebra_meta_text"},
               origin="user", author_id="op-1")
    v.remember("other", "k2", "second value", origin="user", author_id="op-1")


@pytest.mark.skipif(not vault_module._sqlcipher_available(), reason="sqlcipher3 is not installed here")
def test_pass_encrypted_vault_file_shows_no_names_salts_or_hashes_before_or_after_redaction(tmp_path, monkeypatch):
    """PASS (item 1, keyed vault): with SQLCipher active, the raw db/-wal/-shm bytes hold none of the row's
    category, key, content, metadata text, commitment salt, commitments or event hash, neither BEFORE the
    redaction (WAL still holding the row) nor after it, and plain ``sqlite3`` cannot read the file. A reader
    without the key sees ciphertext pages, the file size and the WAL frame count only. Convention: module
    docstring."""
    monkeypatch.delenv("KIBISIS_PASSPHRASE", raising=False)
    monkeypatch.delenv("KIBISIS_PASSPHRASE_FILE", raising=False)
    monkeypatch.delenv("KIBISIS_ALLOW_PLAINTEXT", raising=False)
    p = tmp_path / "enc.sqlite"
    v = SQLiteMemoryVault(str(p), passphrase=PASS, auto_gate=False)
    assert v._sqlcipher_active  # control inside the test: the pages really are encrypted
    _fill(v)
    row = v._conn.execute("SELECT commitment_salt, locator_commitment, value_commitment, meta_commitment, "
                          "event_hash FROM audit_journal WHERE sequence = 1").fetchone()
    secrets = NAMES + tuple(str(c).encode() for c in row)
    assert all(row) and not [s for s in secrets if s in _raw(p)]
    v.redact_journal_rows(incident_id="INC-K", author_id="op-1", sequences=[1])
    assert v.verify_audit_chain(), v.last_chain_error
    assert not [s for s in secrets if s in _raw(p)]
    v.close()
    assert not [s for s in secrets if s in _raw(p)]
    with pytest.raises(sqlite3.DatabaseError):
        sqlite3.connect(str(p)).execute("SELECT count(*) FROM audit_journal").fetchone()


@pytest.fixture
def plain_pages(monkeypatch):
    """Keyed vault, SQLCipher off: the file is writable from outside, only the MACs protect it."""
    monkeypatch.delenv("KIBISIS_PASSPHRASE", raising=False)
    monkeypatch.delenv("KIBISIS_PASSPHRASE_FILE", raising=False)
    monkeypatch.setattr(vault_module, "sqlcipher3", sqlite3)
    monkeypatch.setattr(vault_module, "_sqlcipher_available", lambda: False)
    monkeypatch.setenv("KIBISIS_ALLOW_PLAINTEXT", "1")


def _file_writer(path, statement):
    conn = sqlite3.connect(str(path))
    try:
        conn.execute(statement)
        conn.commit()
    finally:
        conn.close()


EDIT = "UPDATE audit_journal SET key = 'planted_name', metadata_json = '{\"planted\":true}' WHERE sequence = 1"


def test_pass_control_n2_19_the_edit_is_caught_while_the_row_is_clear(tmp_path, plain_pages):
    """Positive control for N2-19: a writer to the file rewrites the key and metadata of journal row 1; the
    journal no longer verifies (the commitments do not match)."""
    p = tmp_path / "v.sqlite"
    v = SQLiteMemoryVault(str(p), passphrase=PASS, auto_gate=False)
    _fill(v)
    v.close()
    _file_writer(p, EDIT)
    v = SQLiteMemoryVault(str(p), passphrase=PASS, auto_gate=False)
    try:
        assert v.verify_audit_chain() is False
        assert "row 1" in (v.last_chain_error or "")
    finally:
        v.close()


@pytest.mark.xfail(strict=True, reason="N2-19")
def test_finding_n2_19_redacting_an_edited_row_makes_the_journal_verify_again(tmp_path, plain_pages):
    """N2-19 (Low): ``redact_journal_rows`` does not check the journal (or the rows it is about to blank)
    first. After the edit of the control, a person redacts row 1 (a routine clean-up, or a spill purge that
    selects it): the mismatching clear text is erased, the journal verifies again and no trace of the edit
    is left. Correct: redacting a row that does not match its commitments is refused (or the redaction event
    records that the row did not verify). xfail(strict) while the defect exists (convention: module
    docstring)."""
    p = tmp_path / "v.sqlite"
    v = SQLiteMemoryVault(str(p), passphrase=PASS, auto_gate=False)
    _fill(v)
    v.close()
    _file_writer(p, EDIT)
    v = SQLiteMemoryVault(str(p), passphrase=PASS, auto_gate=False)
    try:
        assert v.verify_audit_chain() is False  # control inside the test: the edit is visible before
        try:
            v.redact_journal_rows(incident_id="INC-K", author_id="op-1", sequences=[1])
        except Exception:  # noqa: BLE001 - a refusal is the correct outcome
            pass
        assert v.verify_audit_chain() is False
    finally:
        v.close()
