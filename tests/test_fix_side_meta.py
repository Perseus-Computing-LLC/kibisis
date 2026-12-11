"""Repairs of the vault_meta / vault identity findings: SIDE-01, SIDE-02, SIDE-03, SIDE-14, SIDE-16 and the
``vault_meta`` half of issue #56, plus the two helpers of issue #57 that can be tested without a race
(the races are in tests/test_fix_side_first_open_race.py).

Every test passes with the repair. Each docstring says what the same steps did at the base commit a1e928e.
The files are edited the way the finding tests in tests/test_review_side_meta_keys.py edit them (their
helpers are used here): a second connection with write access to the file and without the vault's keys.
"""
from __future__ import annotations

import logging
import os
import shutil
import sqlite3
import sys
import uuid

import pytest

import kibisis._vault_crypto as vault_crypto_module
import kibisis.crypto as crypto_module
import kibisis.vault as vault_module
from kibisis import SQLiteMemoryVault
from kibisis._vault_crypto import VaultIntegrityError
from kibisis.crypto import VAULT_META_BOUND_KEYS_V1, vault_meta_mac

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # the sibling test modules (importlib mode)

from test_fallback_integrity import FIXTURE, FIXTURE_PASS, LEGACY  # noqa: E402
from test_review_side_meta_keys import (  # noqa: E402
    OTHER_ID,
    _copy,
    _drop_meta_primary_key,
    _edit,
    _keyed,
    _legacy_mac_of,
    _open,
    _raw,
    _rows,
    _strip_vault_id,
)

#: VAULT_META_BOUND_OPTIONAL as release 0.1.0a21 has it (tag v0.1.0-alpha.21, src/kibisis/crypto.py).
A21_OPTIONAL = ("quorum_dropped_from", "journal_high_water", "subkey_kdf")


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
    return request.param


def _meta_count(path, mode, key) -> int:
    return _rows(path, mode, "SELECT count(*) FROM vault_meta WHERE key = ?", (key,))[0][0]


def _stored_mac(path, mode):
    return _rows(path, mode, "SELECT value FROM vault_meta WHERE key = 'meta_mac'")[0][0]


def _refused(path, match, **kw):
    with pytest.raises(VaultIntegrityError, match=match):
        _open(path, **kw)


# ---------------------------------------------------------------------------------------------------------
# Issue #56: rows that the open-time checks did not see
# ---------------------------------------------------------------------------------------------------------

def test_fix_56_keyed_vault_with_a_row_under_a_null_key_is_refused(tmp_path, mode):
    """A NULL key is not text and no PRIMARY KEY rule applies to it (SQLite lets any number of them into a
    ``TEXT PRIMARY KEY`` column). Base: the vault opened and nothing named the row. Now: refused, writable
    and read-only, and the refused file is not written to."""
    path, _vid = _keyed(tmp_path)
    _edit(path, mode, "INSERT INTO vault_meta (key, value) VALUES (NULL, ?)", ("999",))
    before = _rows(path, mode, "SELECT typeof(key), key, value FROM vault_meta ORDER BY rowid")
    _refused(path, "key that is not text")
    _refused(path, "key that is not text", read_only=True)
    assert _rows(path, mode, "SELECT typeof(key), key, value FROM vault_meta ORDER BY rowid") == before


def _allow_null_values(path, mode):
    """Recreate ``vault_meta`` with its PRIMARY KEY and the same rows, but without NOT NULL on ``value``."""
    conn = _raw(path, mode)
    conn.execute("ALTER TABLE vault_meta RENAME TO vault_meta_old")
    conn.execute("CREATE TABLE vault_meta (key TEXT PRIMARY KEY, value BLOB)")
    conn.execute("INSERT INTO vault_meta (key, value) SELECT key, value FROM vault_meta_old ORDER BY rowid")
    conn.execute("DROP TABLE vault_meta_old")
    conn.commit()
    conn.close()


@pytest.mark.parametrize("key", ["subkey_kdf", "quorum_dropped_from", "key_wrap_pending"])
def test_fix_56_keyed_vault_with_a_null_value_is_refused(tmp_path, mode, key):
    """A NULL value reads as "no such record" everywhere (``_meta`` returns None), so a NULL row under an
    optional key left the meta MAC valid. Base: the vault opened. Now: refused, writable and read-only.
    Control inside: the recreated table without the NULL row opens, so the refusal is for the row."""
    path, vid = _keyed(tmp_path)
    _allow_null_values(path, mode)
    v = _open(path)  # control
    try:
        assert v.vault_id == vid and v.vault_meta_stray_keys == []
    finally:
        v.close()
    _edit(path, mode, "INSERT INTO vault_meta (key, value) VALUES (?, NULL)", (key,))
    _refused(path, "NULL value")
    _refused(path, "NULL value", read_only=True)


def test_fix_56_vault_opened_without_a_passphrase_is_not_judged(tmp_path, monkeypatch):
    """What the strict check does for a vault with no passphrase: nothing. Such a vault has no MAC, nothing
    in its ``vault_meta`` is signed, and a file with no salt is the business of the keyless door (which names
    its rows when a passphrase open adopts it). It opens as it did at base."""
    monkeypatch.setattr(vault_module, "sqlcipher3", sqlite3)
    monkeypatch.setattr(vault_module, "_sqlcipher_available", lambda: False)
    path = tmp_path / "unkeyed.sqlite"
    SQLiteMemoryVault(str(path), auto_gate=False, allow_plaintext=True).close()
    conn = sqlite3.connect(str(path))
    conn.execute("CREATE TABLE IF NOT EXISTS vault_meta (key TEXT PRIMARY KEY, value BLOB NOT NULL)")
    conn.execute("INSERT INTO vault_meta (key, value) VALUES (?, ?)", (b"vault_id", OTHER_ID))
    conn.commit()
    conn.close()
    v = SQLiteMemoryVault(str(path), auto_gate=False, allow_plaintext=True)
    try:
        assert v.vault_meta_stray_keys == []
        assert v.vault_id != OTHER_ID  # the row under the BLOB key is not the vault's id
    finally:
        v.close()


# ---------------------------------------------------------------------------------------------------------
# SIDE-16: stray rows are reported
# ---------------------------------------------------------------------------------------------------------

def test_fix_side16_rows_under_keys_the_library_never_writes_are_reported(tmp_path, mode, caplog):
    """Rows under an upper-case key and under a key with a trailing space are read by nothing. Base: no
    refusal, no warning, no report. Now: the vault opens on its own values, lists the rows in
    ``vault_meta_stray_keys`` and logs them at WARNING, at a writable and at a read-only open. A vault
    without such rows reports an empty list."""
    path, vid = _keyed(tmp_path)
    v = _open(path)
    try:
        assert v.vault_meta_stray_keys == []
    finally:
        v.close()
    _edit(path, mode, "INSERT INTO vault_meta (key, value) VALUES (?, ?)", ("KDF_SALT", "999"))
    _edit(path, mode, "INSERT INTO vault_meta (key, value) VALUES (?, ?)", ("vault_id ", OTHER_ID))
    expected = sorted([repr("KDF_SALT"), repr("vault_id ")])
    for kw in ({}, {"read_only": True}):
        caplog.clear()
        with caplog.at_level(logging.WARNING, logger="kibisis"):
            v = _open(path, **kw)
        try:
            assert v.vault_meta_stray_keys == expected
            assert v.vault_id == vid
            assert v.get("doc", "k1").content == "value one"
        finally:
            v.close()
        reports = [r.getMessage() for r in caplog.records if "never writes" in r.getMessage()]
        assert len(reports) == 1 and all(name in reports[0] for name in expected), reports


# ---------------------------------------------------------------------------------------------------------
# SIDE-14: vault_meta without its PRIMARY KEY
# ---------------------------------------------------------------------------------------------------------

def test_fix_side14_vault_meta_without_its_primary_key_is_refused_at_open(tmp_path, mode):
    """Base: the vault opened; every later ``INSERT OR REPLACE`` added a row and every read took the oldest.
    Now: refused at open, writable and read-only, before anything is written."""
    path, _vid = _keyed(tmp_path)
    _drop_meta_primary_key(path, mode)
    before = _rows(path, mode, "SELECT key, value FROM vault_meta ORDER BY rowid")
    _refused(path, "PRIMARY KEY")
    _refused(path, "PRIMARY KEY", read_only=True)
    assert _rows(path, mode, "SELECT key, value FROM vault_meta ORDER BY rowid") == before


def test_fix_side14_a_write_refuses_a_table_that_lost_its_primary_key_while_the_vault_is_open(tmp_path, mode):
    """The open-time check cannot see a table recreated after the open. Base: the next journal append added
    a second ``journal_high_water`` row and went on. Now: the write that would add the second row raises,
    and its transaction is rolled back (one row per key, no new entry)."""
    path, _vid = _keyed(tmp_path)
    v = _open(path)
    try:
        _drop_meta_primary_key(path, mode)
        with pytest.raises(VaultIntegrityError, match="lost its PRIMARY KEY"):
            v.remember("doc", "k2", "value two", origin="user", author_id="op")
        assert not v._conn.in_transaction
    finally:
        v.close()
    assert _meta_count(path, mode, "journal_high_water") == 1
    assert _rows(path, mode, "SELECT count(*) FROM entities WHERE key = 'k2'")[0][0] == 0


# ---------------------------------------------------------------------------------------------------------
# SIDE-01: the storage class of a bound value
# ---------------------------------------------------------------------------------------------------------

def test_fix_side01_meta_mac_binds_a_blob_apart_from_the_text_with_the_same_bytes(tmp_path, mode):
    """Base: an optional value stored as a BLOB was bound as the text it decodes to, so re-storing
    ``vault_id`` (or ``journal_high_water``) as a BLOB kept the MAC valid. Now those differ. ``subkey_kdf``
    is the one optional value the library itself stores as a BLOB: its encoding is unchanged, so a MAC
    written by a release over it still verifies."""
    path, _vid = _keyed(tmp_path)
    v = _open(path)
    try:
        key, fields = v._signing_key, v._meta_mac_fields()
    finally:
        v.close()
    current = vault_meta_mac(key, fields)
    for name in ("vault_id", "journal_high_water"):
        as_blob = dict(fields, **{name: str(fields[name]).encode()})
        assert vault_meta_mac(key, as_blob) != current, name
    with_text = dict(fields, subkey_kdf="hkdf-sha256")
    with_blob = dict(fields, subkey_kdf=b"hkdf-sha256")
    assert vault_meta_mac(key, with_text) == vault_meta_mac(key, with_blob) != current


def test_fix_side01_journal_high_water_stored_as_a_blob_is_refused(tmp_path, mode):
    """The same re-storing as SIDE-01, on the journal high-water mark. Base: opened. Now: the meta MAC does
    not cover the BLOB."""
    path, _vid = _keyed(tmp_path)
    _edit(path, mode, "UPDATE vault_meta SET value = CAST(CAST(value AS TEXT) AS BLOB) WHERE key = 'journal_high_water'")
    assert _rows(path, mode, "SELECT typeof(value) FROM vault_meta WHERE key = 'journal_high_water'")[0][0] == "blob"
    _refused(path, "meta MAC")


@pytest.mark.parametrize("stored", ["blob", "upper", "braces", "integer"])
def test_fix_side01_vault_id_that_is_not_the_text_of_a_uuid_is_refused(tmp_path, mode, stored):
    """The identity is read only from the canonical text of a UUID, whatever the MAC says. A BLOB, another
    spelling of the same UUID, or a number is refused at open (writable and read-only), never turned into an
    id with ``str()``."""
    path, vid = _keyed(tmp_path)
    value = {"blob": vid.encode(), "upper": vid.upper(), "braces": "{%s}" % vid, "integer": 7}[stored]
    _edit(path, mode, "UPDATE vault_meta SET value = ? WHERE key = 'vault_id'", (value,))
    _refused(path, "vault_id is not the text of a UUID")
    _refused(path, "vault_id is not the text of a UUID", read_only=True)


# ---------------------------------------------------------------------------------------------------------
# SIDE-02: the id is assigned at the first writable open
# ---------------------------------------------------------------------------------------------------------

def test_fix_side02_a_new_vault_has_its_id_and_the_mac_over_it_after_the_first_open(tmp_path, mode):
    """Base: a new vault had no ``vault_id`` row until ``vault.vault_id`` was first read (the first merge).
    Now: the first open writes it, the meta MAC covers it, and later opens report the same id."""
    path = tmp_path / "new.sqlite"
    _open(path).close()  # nothing is read or written by the caller
    assert _meta_count(path, mode, "vault_id") == 1
    stored = _rows(path, mode, "SELECT typeof(value), value FROM vault_meta WHERE key = 'vault_id'")[0]
    assert stored[0] == "text" and uuid.UUID(stored[1]).version == 4
    for kw in ({}, {"read_only": True}):
        v = _open(path, **kw)
        try:
            assert v.vault_id == stored[1]
            assert v._meta("meta_mac") == vault_meta_mac(v._signing_key, v._meta_mac_fields())
        finally:
            v.close()
    assert _meta_count(path, mode, "vault_id") == 1


def test_fix_side02_read_only_open_of_a_vault_without_an_id_reports_no_id_and_writes_nothing(tmp_path, mode):
    """A vault written before R8 has no ``vault_id``. A read-only open cannot store one: it reports the same
    "no id" value on every read (not a UUID made up for the call) and leaves the file as it was. The next
    writable open assigns the id."""
    path, _ = _keyed(tmp_path, with_id=False)
    _strip_vault_id(path, mode)
    mac = _stored_mac(path, mode)
    r = _open(path, read_only=True)
    try:
        first, second = r.vault_id, r.vault_id
        assert first == second
        with pytest.raises(ValueError):
            uuid.UUID(first)
    finally:
        r.close()
    assert _meta_count(path, mode, "vault_id") == 0 and _stored_mac(path, mode) == mac
    v = _open(path)
    try:
        assigned = v.vault_id
    finally:
        v.close()
    assert uuid.UUID(assigned).version == 4
    assert _rows(path, mode, "SELECT value FROM vault_meta WHERE key = 'vault_id'")[0][0] == assigned
    assert _stored_mac(path, mode) != mac


def test_fix_side02_a_vault_opened_without_a_passphrase_gets_its_id_when_it_is_first_read(tmp_path, monkeypatch):
    """A vault with no passphrase has no MAC to bind an id, and a ``vault_meta`` row in a file with no salt
    makes the first open with a passphrase ask for ``adopt_keyless``. So its open writes no id (as at base);
    the first read of ``vault.vault_id`` does."""
    monkeypatch.setattr(vault_module, "sqlcipher3", sqlite3)
    monkeypatch.setattr(vault_module, "_sqlcipher_available", lambda: False)
    path = tmp_path / "unkeyed.sqlite"
    v = SQLiteMemoryVault(str(path), auto_gate=False, allow_plaintext=True)
    try:
        assert v._meta("vault_id") is None
        first = v.vault_id
        assert v.vault_id == first == v._meta("vault_id")
    finally:
        v.close()


def test_fix_side02_the_meta_mac_check_of_release_0_1_0a21_refuses_a_vault_that_has_an_id(tmp_path, mode, monkeypatch):
    """What a vault with a ``vault_id`` looks like to a meta MAC check that does not know the name: the check
    of release 0.1.0a21, modelled here by giving ``VAULT_META_BOUND_OPTIONAL`` the value that release has.
    (The same steps were run with the released 0.1.0a21 code itself; see the report of this repair.)

    Control: a vault with no ``vault_id`` (what 0.1.0a21 writes) passes that check. After ONE writable open by
    this code the same vault fails it ("meta MAC does not cover"): the stored MAC covers ``vault_id``, the
    0.1.0a21 check computes a MAC without it. Opening a vault with this code is a one-way step for 0.1.0a21.
    At base the step was taken at the first read of ``vault.vault_id`` (the first merge) instead."""
    path, _ = _keyed(tmp_path, with_id=False)
    _strip_vault_id(path, mode)

    def a21_check_accepts() -> bool:
        with monkeypatch.context() as patch:
            patch.setattr(crypto_module, "VAULT_META_BOUND_OPTIONAL", A21_OPTIONAL)
            patch.setattr(vault_crypto_module, "VAULT_META_BOUND_OPTIONAL", A21_OPTIONAL)
            try:
                _open(path, read_only=True).close()
                return True
            except VaultIntegrityError as error:
                assert "meta MAC does not cover" in str(error)
                return False

    assert a21_check_accepts()  # control
    _open(path).close()  # one writable open with this code
    assert _meta_count(path, mode, "vault_id") == 1
    assert not a21_check_accepts()


# ---------------------------------------------------------------------------------------------------------
# SIDE-03: the legacy-MAC door, and vaults written by a release
# ---------------------------------------------------------------------------------------------------------

def test_fix_side03_a_legacy_mac_on_a_vault_without_later_records_is_still_accepted_and_re_signed(tmp_path, mode):
    """What a vault that really carries a legacy MAC is: no ``vault_id``, no ``journal_high_water`` (both
    were first written together with a full-set MAC). It opens as before, is re-signed over the full set, gets
    its id under that MAC, and its journal verifies and takes the next append."""
    path, _vid = _keyed(tmp_path)
    legacy = _legacy_mac_of(path)
    _edit(path, mode, "DELETE FROM vault_meta WHERE key IN ('vault_id', 'journal_high_water')")
    _edit(path, mode, "UPDATE vault_meta SET value = ? WHERE key = 'meta_mac'", (legacy,))
    v = _open(path)
    try:
        assert v._meta("meta_mac") == vault_meta_mac(v._signing_key, v._meta_mac_fields()) != legacy
        assert uuid.UUID(v.vault_id).version == 4
        assert v.get("doc", "k1").content == "value one"
        v.remember("doc", "k2", "value two", origin="user", author_id="op")
        assert v.verify_audit_chain()
    finally:
        v.close()
    v = _open(path)
    try:
        assert v.get("doc", "k2").content == "value two" and v.verify_audit_chain()
    finally:
        v.close()


def test_fix_side03_a_legacy_mac_put_back_never_keeps_the_stored_vault_id(tmp_path, mode, caplog):
    """Base: with the vault's old legacy MAC put back, the open re-signed whatever ``vault_id`` the file
    held. Now: the stored id is dropped before the re-sign, whether it was replaced or not (the legacy MAC
    covers neither), the drop is logged, and the vault gets a new id under the full-set MAC."""
    base, vid = _keyed(tmp_path)
    legacy = _legacy_mac_of(base)
    for name, planted in (("kept", None), ("replaced", OTHER_ID)):
        path = _copy(base, tmp_path / f"legacy-{name}.sqlite")
        _edit(path, mode, "UPDATE vault_meta SET value = ? WHERE key = 'meta_mac'", (legacy,))
        if planted:
            _edit(path, mode, "UPDATE vault_meta SET value = ? WHERE key = 'vault_id'", (planted,))
        caplog.clear()
        with caplog.at_level(logging.WARNING, logger="kibisis"):
            v = _open(path)
        try:
            assert v.vault_id not in (vid, OTHER_ID)
            assert v._meta("meta_mac") == vault_meta_mac(v._signing_key, v._meta_mac_fields())
            assert vault_meta_mac(v._signing_key, v._meta_mac_fields(), VAULT_META_BOUND_KEYS_V1) == legacy
        finally:
            v.close()
        assert any("predates the vault_id" in r.getMessage() for r in caplog.records)


def test_fix_released_0_1_0a5_vault_opens_migrates_and_gets_its_id(tmp_path, mode):
    """A vault written by a release (the project's 0.1.0a5 fixture, tests/fixtures/make_legacy_vault.py) goes
    through every repaired check: it opens, migrates as tests/test_fallback_integrity.py expects, its journal
    verifies, and this first writable open gives it a ``vault_id`` under the meta MAC. The next open finds the
    same id and the same contents."""
    path = tmp_path / "legacy.db"
    shutil.copyfile(FIXTURE, path)
    v = SQLiteMemoryVault(str(path), passphrase=FIXTURE_PASS)
    try:
        report = v.integrity_upgrade
        assert report["entries_resealed"] == len(LEGACY)
        assert report["entries_failed_signature"] == report["entries_undecryptable"] == 0
        for (scope, category, key), content in LEGACY.items():
            assert v.get(category, key, scope=scope).content == content
        assert v.verify_audit_chain()
        assert v.vault_meta_stray_keys == []
        assigned = v._meta("vault_id")
        assert uuid.UUID(assigned).version == 4 and v.vault_id == assigned
        assert v._meta("meta_mac") == vault_meta_mac(v._signing_key, v._meta_mac_fields())
    finally:
        v.close()
    v = SQLiteMemoryVault(str(path), passphrase=FIXTURE_PASS)
    try:
        assert v.vault_id == assigned and v.verify_audit_chain()
        for (scope, category, key), content in LEGACY.items():
            assert v.get(category, key, scope=scope).content == content
    finally:
        v.close()


# ---------------------------------------------------------------------------------------------------------
# Issue #57: the two helpers, without a race
# ---------------------------------------------------------------------------------------------------------

class _Scripted:
    """Stands in for the vault's connection: answers the statements a test scripts, and counts them."""

    def __init__(self, real, script):
        self._real, self._script, self.seen = real, script, []

    def execute(self, sql, *args):
        self.seen.append(sql)
        for prefix, action in self._script:
            if sql.startswith(prefix):
                return action(sql)
        return self._real.execute(sql, *args)

    def __getattr__(self, name):
        return getattr(self._real, name)


class _Row:
    def __init__(self, value):
        self._value = value

    def fetchone(self):
        return (self._value,)


def test_fix_57_add_column_counts_a_duplicate_as_done_only_when_the_schema_has_the_column(tmp_path, mode):
    """``duplicate column name`` from a racing ALTER is "already done" only after the schema, read again, has
    the column. Any other error, and a duplicate the schema does not confirm, is raised."""
    locked = vault_module.sqlcipher3.OperationalError
    v = _open(tmp_path / "v.sqlite")
    real = v._conn
    try:
        v._add_column("entities", "superseded_by TEXT DEFAULT NULL")  # the column exists: counted as done
        with pytest.raises(locked, match="no such table"):
            v._add_column("no_such_table", "extra TEXT")

        def refuse(_sql):
            raise locked("duplicate column name: not_there")

        v._conn = _Scripted(real, [("ALTER TABLE", refuse)])
        with pytest.raises(locked, match="duplicate column name"):
            v._add_column("entities", "not_there TEXT")
        assert any(sql.startswith("PRAGMA table_info(entities)") for sql in v._conn.seen)
    finally:
        v._conn = real
        v.close()


def test_fix_57_the_switch_to_wal_waits_while_the_file_is_locked(tmp_path, mode, monkeypatch):
    """SQLite does not run the busy timeout for the switch to WAL, so the opener waits itself: it tries again
    while the answer is ``database is locked``, stops as soon as the file is in WAL mode (whoever put it
    there), gives up when the timeout has passed, and raises any other error at once. Base: one attempt."""
    error = vault_module.sqlcipher3.OperationalError
    v = _open(tmp_path / "v.sqlite")
    real = v._conn
    try:
        attempts = []

        def busy_twice(_sql):
            attempts.append(1)
            if len(attempts) < 3:
                raise error("database is locked")
            return _Row("wal")

        v._conn = _Scripted(real, [("PRAGMA journal_mode = WAL", busy_twice), ("PRAGMA journal_mode", lambda _s: _Row("delete"))])
        v._switch_to_wal()
        assert len(attempts) == 3

        # another opener made the switch while this one waited: nothing more is asked for
        modes = iter(["delete", "wal"])
        asked = []

        def busy_once(_sql):
            asked.append(1)
            raise error("database is locked")

        v._conn = _Scripted(real, [("PRAGMA journal_mode = WAL", busy_once), ("PRAGMA journal_mode", lambda _s: _Row(next(modes)))])
        v._switch_to_wal()
        assert len(asked) == 1

        # a file already in WAL mode: the switch is not asked for at all
        v._conn = _Scripted(real, [("PRAGMA journal_mode", lambda _s: _Row("wal"))])
        v._switch_to_wal()
        assert v._conn.seen == ["PRAGMA journal_mode"]

        def always_busy(_sql):
            raise error("database is locked")

        monkeypatch.setattr(type(v), "_WAL_SWITCH_TIMEOUT", 0.05)
        v._conn = _Scripted(real, [("PRAGMA journal_mode = WAL", always_busy), ("PRAGMA journal_mode", lambda _s: _Row("delete"))])
        with pytest.raises(error, match="database is locked"):
            v._switch_to_wal()

        def broken(_sql):
            raise error("disk I/O error")

        v._conn = _Scripted(real, [("PRAGMA journal_mode = WAL", broken), ("PRAGMA journal_mode", lambda _s: _Row("delete"))])
        with pytest.raises(error, match="disk I/O error"):
            v._switch_to_wal()
        assert v._conn.seen.count("PRAGMA journal_mode = WAL") == 1
    finally:
        v._conn = real
        v.close()
