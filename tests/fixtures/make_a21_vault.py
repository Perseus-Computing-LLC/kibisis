"""Write a vault with the released kibisis 0.1.0a21, for the upgrade tests of the redactable journal.

Run with an interpreter that has kibisis==0.1.0a21 and kibisis-native==0.1.0a21 installed:

    python tests/fixtures/make_a21_vault.py tests/fixtures/releases/vault-0.1.0a21-fallback.sqlite

0.1.0a21 is the last release before journal format 4, the ``audit_journal.redacted`` column, the
``vault_id`` record and the merge tables. sqlite3 stands in for sqlcipher3, as when that driver fails
to load, so the file is plain SQLite with sealed entry content and can be read on any build. The
passphrase below is for this test fixture only.
"""

import os
import sqlite3
import sys

sys.modules["sqlcipher3"] = None  # the fallback: sqlcipher3 does not import
os.environ["KIBISIS_ALLOW_PLAINTEXT"] = "1"

import kibisis  # noqa: E402
from kibisis import SQLiteMemoryVault, TombstonedValueError  # noqa: E402

PASSPHRASE = "a21 fixture passphrase (test only)"


def main(out: str) -> None:
    assert kibisis.__version__ == "0.1.0a21", kibisis.__version__
    for suffix in ("", "-wal", "-shm"):
        if os.path.exists(out + suffix):
            os.unlink(out + suffix)
    vault = SQLiteMemoryVault(out, passphrase=PASSPHRASE, auto_gate=False)
    vault.remember("ops", "public_note", "The lobby opens at 0700", origin="user", author_id="op")
    vault.remember("contacts", "alice", "Alice prefers email", scope="team", origin="user", author_id="op")
    vault.remember("notes", "draft", "Maybe move the standup to Tuesday", origin="model")
    vault.remember("notes", "old", "Retired note", origin="user", author_id="op")
    vault.archive("notes", "old", author_id="op", origin="user")
    vault.remember("secrets", "pin", "9031-fixture", origin="user", author_id="op")
    vault.tombstone("secrets", "pin", reason="user asked", author_id="op", origin="user")
    try:
        vault.remember("secrets", "pin_again", "9031-fixture", origin="user", author_id="op")
    except TombstonedValueError:
        pass  # refused and journaled
    assert vault.verify_audit_chain()
    vault.close()

    con = sqlite3.connect(out)
    con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    con.execute("PRAGMA journal_mode = DELETE")  # one self-contained file
    con.execute("VACUUM")
    con.close()


if __name__ == "__main__":
    main(sys.argv[1])
