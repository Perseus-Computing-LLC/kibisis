"""SIDE-13: an open that starts while another process is creating the same vault.

The first-round repair put the checks an open makes before it writes anything inside one read
transaction (``_read_snapshot``). The race test in ``test_fix_side_races.py`` never showed the defect
at the base, so nothing failed with the defect present. This file makes the interleaving happen on
purpose: the second opener is stopped between two of its checks, the "other process" commits the new
vault's first records there, and the second opener carries on.

Vaults live under ``tmp_path``; the passphrase is made up.
"""
from __future__ import annotations

import contextlib
import sqlite3

import pytest

import kibisis.vault as vault_module
from kibisis import SQLiteMemoryVault
from kibisis.vault import VaultIntegrityError

PASS = "side-13 made-up passphrase"


@pytest.fixture(autouse=True)
def _plain_files(monkeypatch):
    for name in ("KIBISIS_PASSPHRASE", "KIBISIS_PASSPHRASE_FILE", "KIBISIS_REQUIRE_FIPS"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(vault_module, "sqlcipher3", sqlite3)
    monkeypatch.setattr(vault_module, "_sqlcipher_available", lambda: False)
    monkeypatch.setenv("KIBISIS_ALLOW_PLAINTEXT", "1")


def _schema_only_copy(finished, target):
    """``target`` gets the tables of ``finished`` and no rows: the state of a new vault file after its
    creator made the schema and before it committed its first records."""
    src = sqlite3.connect(str(finished))
    ddl = [r[0] for r in src.execute(
        "SELECT sql FROM sqlite_master WHERE sql IS NOT NULL AND name NOT LIKE 'sqlite_%' ORDER BY rowid")]
    src.close()
    con = sqlite3.connect(str(target))
    con.execute("PRAGMA journal_mode = WAL")
    for statement in ddl:
        try:
            con.execute(statement)
        except sqlite3.OperationalError:
            pass  # the shadow tables of a search index come with their virtual table
    con.commit()
    con.close()


def _commit_first_records(finished, target):
    """What the creating process commits next: the vault's meta rows and its journal."""
    con = sqlite3.connect(str(target), timeout=5)
    con.execute("ATTACH DATABASE ? AS done", (str(finished),))
    for table in ("vault_meta", "audit_journal", "audit_head"):
        con.execute(f"INSERT INTO {table} SELECT * FROM done.{table}")
    con.commit()
    con.execute("DETACH DATABASE done")
    con.close()


def _open_with_the_creator_committing_between_two_checks(tmp_path, monkeypatch):
    finished = tmp_path / "finished.sqlite"
    SQLiteMemoryVault(str(finished), passphrase=PASS, auto_gate=False).close()
    target = tmp_path / "new.sqlite"
    _schema_only_copy(finished, target)

    # The check that refuses a file with keyed records and no salt asks for the salt first and for
    # the records second. The creator's commit lands between those two questions.
    refuse = SQLiteMemoryVault._refuse_keyed_records_without_salt
    table_exists = SQLiteMemoryVault._table_exists
    state = {"inside": False}
    fired = []

    def refuse_hooked(self, *args, **kwargs):
        state["inside"] = True
        try:
            return refuse(self, *args, **kwargs)
        finally:
            state["inside"] = False

    def table_exists_hooked(self, name, *args, **kwargs):
        if state["inside"] and not fired:
            fired.append(True)
            _commit_first_records(finished, target)
        return table_exists(self, name, *args, **kwargs)

    monkeypatch.setattr(SQLiteMemoryVault, "_refuse_keyed_records_without_salt", refuse_hooked)
    monkeypatch.setattr(SQLiteMemoryVault, "_table_exists", table_exists_hooked)
    vault = SQLiteMemoryVault(str(target), passphrase=PASS, auto_gate=False)
    assert fired
    return vault


def test_side13_an_open_during_the_creation_of_the_vault_is_not_refused_as_edited(tmp_path, monkeypatch):
    vault = _open_with_the_creator_committing_between_two_checks(tmp_path, monkeypatch)
    try:
        assert vault.verify_audit_chain(), vault.last_chain_error
    finally:
        vault.close()


def test_control_side13_without_the_read_transaction_the_same_open_is_refused(tmp_path, monkeypatch):
    """The defect, put back: with the checks reading the file one statement at a time, the same
    interleaving ends in an integrity error on a file nobody edited. Shows the test above can fail."""

    @contextlib.contextmanager
    def no_snapshot(self):
        yield

    monkeypatch.setattr(SQLiteMemoryVault, "_read_snapshot", no_snapshot)
    with pytest.raises(VaultIntegrityError, match="salt was removed"):
        _open_with_the_creator_committing_between_two_checks(tmp_path, monkeypatch)
