"""Regression tests for issues #51, #56 and #57.

#51: a keyed vault written as plain SQLite (no sqlcipher3) and converted to SQLCipher by a later open
must keep opening after the conversion: the conversion drops the term index and its
``term_index_format`` record, a value the meta MAC covers, so the MAC has to be signed again.
"""

import sqlite3

import pytest

import kibisis.vault as vault_module
from kibisis import SQLiteMemoryVault

PASS = "issues 51 56 57 passphrase (test only)"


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
