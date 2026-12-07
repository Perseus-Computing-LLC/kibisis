"""Regression tests for issues #51, #56 and #57.

#51: a keyed vault written as plain SQLite (no sqlcipher3) and converted to SQLCipher by a later open
must keep opening after the conversion: the conversion drops the term index and its
``term_index_format`` record, a value the meta MAC covers, so the MAC has to be signed again.

#56: a file with no ``kdf_salt`` that carries a ``key_check``, ``meta_mac`` or ``integrity_format``
ROW is a keyed vault whose salt was removed, whatever the row's value: a row whose value is NULL
(only a file writer that recreated ``vault_meta`` without its NOT NULL constraint makes one) is
refused like one with a value, not opened as a new vault.

#57: openers racing to create the same new plain-file vault each add the schema's later columns
(``ALTER TABLE ... ADD COLUMN``) once between them, not once each.
"""

import sqlite3

import pytest

import kibisis.vault as vault_module
from kibisis import SQLiteMemoryVault
from kibisis._vault_crypto import VaultIntegrityError

PASS = "issues 51 56 57 passphrase (test only)"


@pytest.fixture
def plain_file(monkeypatch):
    """A vault without SQLCipher (as in tests/test_fips_profile.py): a plain SQLite file."""
    for name in ("KIBISIS_PASSPHRASE", "KIBISIS_PASSPHRASE_FILE", "KIBISIS_VERIFICATION_QUORUM"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(vault_module, "sqlcipher3", sqlite3)
    monkeypatch.setattr(vault_module, "_sqlcipher_available", lambda: False)
    monkeypatch.setenv("KIBISIS_ALLOW_PLAINTEXT", "1")


def _meta_keys(path):
    conn = sqlite3.connect(str(path))
    try:
        return {r[0] for r in conn.execute("SELECT key FROM vault_meta").fetchall()}
    finally:
        conn.close()


# --- #51 ---------------------------------------------------------------------------------------


def test_issue51_converted_keyed_vault_opens_on_every_later_open(tmp_path, monkeypatch):
    """Create without SQLCipher (term index on, the default), convert on an open with SQLCipher, open
    again: the third open is the one that used to be refused (meta MAC mismatch)."""
    pytest.importorskip("sqlcipher3")
    for name in ("KIBISIS_PASSPHRASE", "KIBISIS_PASSPHRASE_FILE", "KIBISIS_VERIFICATION_QUORUM"):
        monkeypatch.delenv(name, raising=False)
    p = tmp_path / "v.sqlite"

    # 1. Created where sqlcipher3 does not import: a plain SQLite file with a keyed term index.
    with monkeypatch.context() as m:
        m.setattr(vault_module, "sqlcipher3", sqlite3)
        m.setattr(vault_module, "_sqlcipher_available", lambda: False)
        m.setenv("KIBISIS_ALLOW_PLAINTEXT", "1")
        v = SQLiteMemoryVault(str(p), passphrase=PASS, auto_gate=False)
        v.remember("decision", "k1", "alpha fact about widgets", origin="user", author_id="alice")
        assert v._term_index is True
        v.close()
    assert p.read_bytes().startswith(b"SQLite format 3")
    assert "term_index_format" in _meta_keys(p)

    # 2. Opened where sqlcipher3 is installed: converted, reads normally.
    assert vault_module._sqlcipher_available() is True
    v = SQLiteMemoryVault(str(p), passphrase=PASS, auto_gate=False)
    assert v.encrypted_at_rest is True
    assert v.get("decision", "k1").content == "alpha fact about widgets"
    v.close()
    assert not p.read_bytes().startswith(b"SQLite format 3")

    # 3. and 4. Every later open still opens, reads and searches.
    for _ in range(2):
        v = SQLiteMemoryVault(str(p), passphrase=PASS, auto_gate=False)
        assert v.get("decision", "k1").content == "alpha fact about widgets"
        assert [r.entity.key for r in v.search("widgets")] == ["k1"]
        assert v.verify_audit_chain() is True
        v.close()


# --- #56 ---------------------------------------------------------------------------------------


def _saltless_file_with_rows(path, rows):
    """An empty keyless file (no salt, no entries, no journal) whose ``vault_meta`` was recreated
    without its NOT NULL constraint and holds ``rows`` ((key, value) pairs; value may be None)."""
    SQLiteMemoryVault(str(path), auto_gate=False, allow_plaintext=True).close()
    conn = sqlite3.connect(str(path))
    conn.execute("DELETE FROM audit_journal")
    conn.execute("DROP TABLE vault_meta")
    conn.execute("CREATE TABLE vault_meta (key TEXT PRIMARY KEY, value BLOB)")
    conn.executemany("INSERT INTO vault_meta (key, value) VALUES (?, ?)", rows)
    conn.commit()
    conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    conn.close()


@pytest.mark.parametrize("keys", [
    ("key_check",),
    ("meta_mac",),
    ("integrity_format",),
    ("key_check", "meta_mac", "integrity_format"),
], ids=lambda keys: "+".join(keys))
def test_issue56_keyed_record_with_a_null_value_and_no_salt_is_refused(tmp_path, plain_file, keys):
    p = tmp_path / "v.sqlite"
    _saltless_file_with_rows(p, [(k, None) for k in keys])
    before = p.read_bytes()
    for read_only in (False, True):
        for adopt in (False, True):
            with pytest.raises(VaultIntegrityError, match="salt was removed") as info:
                SQLiteMemoryVault(
                    str(p), passphrase=PASS, auto_gate=False, read_only=read_only, adopt_keyless=adopt
                )
            assert "but vault_meta holds no kdf_salt" in str(info.value)
            for k in keys:
                assert k in str(info.value), (k, str(info.value))
            assert p.read_bytes() == before, (keys, read_only, adopt)


@pytest.mark.parametrize("key,value", [
    ("key_check", b"\x01" * 32),
    ("meta_mac", "0" * 64),
    ("integrity_format", b"3"),
])
def test_issue56_control_keyed_record_with_a_value_and_no_salt_is_refused(tmp_path, plain_file, key, value):
    p = tmp_path / "v.sqlite"
    _saltless_file_with_rows(p, [(key, value)])
    before = p.read_bytes()
    with pytest.raises(VaultIntegrityError, match="but vault_meta holds no kdf_salt"):
        SQLiteMemoryVault(str(p), passphrase=PASS, auto_gate=False)
    assert p.read_bytes() == before


def test_issue56_control_empty_saltless_file_still_opens_as_a_new_vault(tmp_path, plain_file):
    """The row-based check must not refuse a genuinely fresh file: no keyed row, no salt."""
    p = tmp_path / "v.sqlite"
    _saltless_file_with_rows(p, [])
    v = SQLiteMemoryVault(str(p), passphrase=PASS, auto_gate=False)
    try:
        assert v.integrity_upgrade is None
        v.remember("decision", "a", "value of A", origin="user")
        assert v.verify_audit_chain() is True
    finally:
        v.close()


# --- #57 ---------------------------------------------------------------------------------------

RACE_THREADS = 6
RACE_ROUNDS = 40  # ~25% of rounds failed on the unfixed tree; 40 rounds take ~10 s


def test_issue57_racing_first_opens_of_a_new_plain_file_vault_add_each_column_once(tmp_path, plain_file):
    """Six openers, one connection each, create the same new file at once, 40 times over. Each used
    to read the table's columns, see one missing and add it; the second ALTER failed with
    ``duplicate column name``. ``database is locked`` raised by the journal-mode switch in
    ``_configure_db`` (before the schema is touched) is a separate, pre-existing race and is only
    counted here, not asserted on."""
    import threading

    failures = []
    locked = 0
    for r in range(RACE_ROUNDS):
        path = str(tmp_path / f"race{r}.sqlite")
        barrier = threading.Barrier(RACE_THREADS)
        errors = []

        def opener(path=path, barrier=barrier, errors=errors):
            try:
                barrier.wait(timeout=30)
                SQLiteMemoryVault(path, passphrase=PASS, auto_gate=False).close()
            except Exception as exc:  # noqa: BLE001 - collected and asserted on below
                errors.append(exc)

        threads = [threading.Thread(target=opener, daemon=True) for _ in range(RACE_THREADS)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=60)
        assert not any(t.is_alive() for t in threads), f"round {r}: an opener did not finish"
        for exc in errors:
            if isinstance(exc, sqlite3.OperationalError) and str(exc) == "database is locked":
                locked += 1
            else:
                failures.append(f"round {r}: {type(exc).__name__}: {exc}")
        # Whatever the race did, the file is one complete vault that opens.
        v = SQLiteMemoryVault(path, passphrase=PASS, auto_gate=False)
        try:
            cols = {row[1] for row in v._conn.execute("PRAGMA table_info(rejected_value_tombstones)")}
            assert {"sealed_digests", "origin_class", "tombstone_mac"} <= cols
            assert "format" in {row[1] for row in v._conn.execute("PRAGMA table_info(audit_journal)")}
        finally:
            v.close()
    assert failures == [], f"{len(failures)} failed opens (and {locked} 'database is locked'): {failures[:5]}"
