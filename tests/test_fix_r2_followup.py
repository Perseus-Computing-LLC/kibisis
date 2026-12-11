"""Repairs made after the second-pass review, beyond what its own finding tests show.

Run against commit 8322e8e (before the repairs), 13 of the 17 cases fail. The four that pass there are
the two controls, the replaced-pin case (the signature check already refused it) and the key file that
holds plain text (already a ``ValueError``); they stay as guards. Vaults live under ``tmp_path``;
passphrases, values and signing keys are made up or generated here.
"""
from __future__ import annotations

import json
import shutil
import sqlite3
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

import kibisis.vault as vault_module
from kibisis import SQLiteMemoryVault
from kibisis import _vault_audit as A
from kibisis.vault import _event_hash, _head_mac

FIXTURE = Path(__file__).parent / "fixtures" / "releases" / "vault-0.1.0a21-fallback.sqlite"
FIXTURE_PASS = "a21 fixture passphrase (test only)"  # see tests/fixtures/make_a21_vault.py
NEW_PASS = "follow-up made-up passphrase one"
KEY_A = ec.generate_private_key(ec.SECP384R1())
KEY_B = ec.generate_private_key(ec.SECP384R1())


@pytest.fixture(autouse=True)
def _plain_files(monkeypatch):
    """The keyed plaintext fallback, so a test can edit the file with sqlite3."""
    for name in ("KIBISIS_PASSPHRASE", "KIBISIS_PASSPHRASE_FILE", "KIBISIS_REQUIRE_FIPS"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(vault_module, "sqlcipher3", sqlite3)
    monkeypatch.setattr(vault_module, "_sqlcipher_available", lambda: False)
    monkeypatch.setenv("KIBISIS_ALLOW_PLAINTEXT", "1")


def _private_pem(key, password=None):
    enc = serialization.BestAvailableEncryption(password) if password else serialization.NoEncryption()
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, enc)


def _public_pem(key):
    return key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)


def _old_vault(tmp_path):
    """A writable copy of the 0.1.0a21 fixture: every journal row it holds is format 3."""
    db = tmp_path / "a21.sqlite"
    shutil.copyfile(FIXTURE, db)
    return db, SQLiteMemoryVault(str(db), passphrase=FIXTURE_PASS, auto_gate=False)


def _redactions(vault):
    return {
        int(r[0]): (r[1], r[2])
        for r in vault._conn.execute("SELECT sequence, sig_scheme, signature FROM audit_redactions")
    }


def _last_redaction_event(vault):
    row = vault._conn.execute(
        "SELECT metadata_json FROM audit_journal WHERE action = 'journal_redaction' ORDER BY sequence DESC LIMIT 1"
    ).fetchone()
    return json.loads(row[0])


# ------------------------------------------------------------------ E2-10: the first co-signed redaction


def test_the_first_keyed_redaction_cosigns_the_records_made_without_a_key(tmp_path):
    """Row 2 is redacted without a key, then row 3 with one. The earlier record gets the key's signature
    in the same transaction and the journal verifies, with and without the public key passed in."""
    _db, vault = _old_vault(tmp_path)
    vault.redact_journal_rows(incident_id="INC-1", author_id="op", sequences=[2])
    assert _redactions(vault)[2] == (None, None)
    result = vault.redact_journal_rows(
        incident_id="INC-2", author_id="op", sequences=[3], redaction_signing_key=_private_pem(KEY_A)
    )
    assert result["cosigned_earlier"] == [2]
    records = _redactions(vault)
    assert all(scheme and signature for scheme, signature in records.values()) and set(records) == {2, 3}
    assert vault.verify_audit_chain(), vault.last_chain_error
    assert vault.verify_audit_chain(redaction_pubkey=_public_pem(KEY_A)), vault.last_chain_error
    event = _last_redaction_event(vault)
    assert event["cosigned_earlier"] == [2]
    assert event["signer"] == ":".join(vault._redaction_pin().split(":")[:2])
    vault.close()


def test_an_edited_earlier_record_is_not_cosigned_and_nothing_is_redacted(tmp_path):
    db, vault = _old_vault(tmp_path)
    vault.redact_journal_rows(incident_id="INC-1", author_id="op", sequences=[2])
    vault.close()
    con = sqlite3.connect(str(db))
    con.execute("UPDATE audit_redactions SET incident_id = 'INC-9' WHERE sequence = 2")
    con.commit()
    con.close()
    vault = SQLiteMemoryVault(str(db), passphrase=FIXTURE_PASS, auto_gate=False)
    with pytest.raises(ValueError, match="does not verify"):
        vault.redact_journal_rows(
            incident_id="INC-2", author_id="op", sequences=[3], redaction_signing_key=_private_pem(KEY_A)
        )
    assert vault._redaction_pin() is None
    assert int(vault._conn.execute("SELECT redacted FROM audit_journal WHERE sequence = 3").fetchone()[0]) == 0
    assert _redactions(vault)[2] == (None, None)
    vault.close()


# ---------------------------------------------------- S2-01: the signer is named in a row the chain covers


def _cosigned(tmp_path):
    db, vault = _old_vault(tmp_path)
    vault.redact_journal_rows(
        incident_id="INC-1", author_id="op", sequences=[2], redaction_signing_key=_private_pem(KEY_A)
    )
    assert vault.verify_audit_chain(), vault.last_chain_error
    return db, vault


def test_control_a_cosigned_redaction_verifies_after_a_reopen(tmp_path):
    db, vault = _cosigned(tmp_path)
    vault.close()
    again = SQLiteMemoryVault(str(db), passphrase=FIXTURE_PASS, auto_gate=False)
    assert again.verify_audit_chain(), again.last_chain_error
    again.close()


def test_a_pin_removed_under_a_valid_meta_mac_fails_verification(tmp_path):
    """The pin row and the signature are removed and the meta MAC is signed again (the position a file
    writer reaches by putting back an older MAC). The journal row of the redaction still names the
    signer, so verification fails instead of accepting the record on the vault key alone."""
    _db, vault = _cosigned(tmp_path)
    with vault._write_tx() as cursor:
        cursor.execute("DELETE FROM vault_meta WHERE key = ?", (A.REDACTION_PUBKEY_META,))
        cursor.execute("UPDATE audit_redactions SET sig_scheme = NULL, signature = NULL")
        vault._write_meta_mac(cursor)
    assert vault._redaction_pin() is None
    assert not vault.verify_audit_chain()
    assert "not the key pinned" in vault.last_chain_error
    vault.close()


def test_a_pin_replaced_by_another_key_fails_verification(tmp_path):
    _db, vault = _cosigned(tmp_path)
    other = A._redaction_pubkey_pin(_public_pem(KEY_B))
    with vault._write_tx() as cursor:
        vault._set_meta(cursor, A.REDACTION_PUBKEY_META, other)
        vault._write_meta_mac(cursor)
    assert not vault.verify_audit_chain()
    vault.close()


# --------------------------------------------------------------------------- the cause is a short name


@pytest.mark.parametrize("cause", ["two words", "a" * 65, "", "-leading", "tab\tinside", 7, None])
def test_a_cause_that_is_not_a_short_name_is_refused_and_not_repeated(tmp_path, cause):
    _db, vault = _old_vault(tmp_path)
    before = vault._conn.execute("SELECT count(*) FROM audit_journal").fetchone()[0]
    with pytest.raises(ValueError) as refused:
        vault.redact_journal_rows(incident_id="INC-1", author_id="op", sequences=[2], cause=cause)
    if isinstance(cause, str) and cause:
        assert cause not in str(refused.value)
    assert vault._conn.execute("SELECT count(*) FROM audit_journal").fetchone()[0] == before
    assert int(vault._conn.execute("SELECT redacted FROM audit_journal WHERE sequence = 2").fetchone()[0]) == 0
    vault.close()


def test_control_a_short_name_is_accepted_as_cause(tmp_path):
    _db, vault = _old_vault(tmp_path)
    vault.redact_journal_rows(incident_id="INC-1", author_id="op", sequences=[2], cause="ticket-4471.b")
    assert _last_redaction_event(vault)["cause"] == "ticket-4471.b"
    vault.close()


# ------------------------------------------------------------- E2-08: a key file this version cannot use


@pytest.mark.parametrize("pem", ["protected", "text"])
def test_an_unusable_signing_key_is_a_valueerror_and_changes_nothing(tmp_path, pem):
    key = _private_pem(KEY_A, password=b"made-up key passphrase") if pem == "protected" else b"not a key\n"
    _db, vault = _old_vault(tmp_path)
    with pytest.raises(ValueError):
        vault.redact_journal_rows(incident_id="INC-1", author_id="op", sequences=[2], redaction_signing_key=key)
    assert vault._redaction_pin() is None
    assert int(vault._conn.execute("SELECT redacted FROM audit_journal WHERE sequence = 2").fetchone()[0]) == 0
    vault.close()


# --------------------------------------------------- S2-02 / S2-08: a file with no passphrase is adopted


def _keyless_vault_with_older_rows(path):
    """A vault with no passphrase whose three journal rows are format 3, as a vault from before the
    redactable journal holds them (the same construction tests/test_r2pass_seams.py uses)."""
    vault = SQLiteMemoryVault(str(path), allow_plaintext=True, auto_gate=False)
    for i in range(1, 4):
        vault.remember("cat", f"key_{i}", f"value {i}", origin="user", author_id="op")
    rows = [dict(r) for r in vault._conn.execute("SELECT * FROM audit_journal ORDER BY sequence")]
    prev = "0" * 64
    with vault._write_tx() as cursor:
        for r in rows:
            digest = _event_hash(
                r["sequence"], r["timestamp"], r["action"], r["category"], r["key"], r["scope"], r["value_sha256"],
                prev, r["author_id"], json.loads(r["metadata_json"]), fmt=3,
            )
            cursor.execute(
                "UPDATE audit_journal SET format = 3, prev_hash = ?, event_hash = ?, commitment_salt = NULL, "
                "locator_commitment = NULL, value_commitment = NULL, meta_commitment = NULL WHERE sequence = ?",
                (prev, digest, r["sequence"]),
            )
            prev = digest
        cursor.execute(
            "UPDATE audit_head SET sequence = ?, event_hash = ?, mac = ? WHERE id = 1",
            (len(rows), prev, _head_mac(vault._signing_key, len(rows), prev)),
        )
    assert vault.verify_audit_chain(), vault.last_chain_error
    return vault


def test_adoption_keeps_a_pin_that_a_stored_record_was_signed_with(tmp_path):
    """A vault used without a passphrase redacted an older-format row with a signing key. Given a
    passphrase, the row stays redacted, the pin stays (a stored record signed with its key vouches for
    it), and the journal verifies, also on a later open."""
    path = tmp_path / "k.sqlite"
    vault = _keyless_vault_with_older_rows(path)
    vault.redact_journal_rows(
        incident_id="INC-K", author_id="op", sequences=[2], redaction_signing_key=_private_pem(KEY_A)
    )
    pin = vault._redaction_pin()
    assert pin and vault.verify_audit_chain(), vault.last_chain_error
    vault.close()

    adopted = SQLiteMemoryVault(str(path), passphrase=NEW_PASS, auto_gate=False, adopt_keyless=True)
    assert adopted._redaction_pin() == pin
    assert "redaction_pin_dropped_from_keyless_vault" not in adopted.integrity_upgrade
    assert adopted.integrity_upgrade["journal_events_redacted_kept"] == 1
    assert adopted.verify_audit_chain(redaction_pubkey=_public_pem(KEY_A)), adopted.last_chain_error
    assert [int(r[0]) for r in adopted._conn.execute("SELECT sequence FROM audit_journal WHERE redacted = 1")] == [2]
    row = adopted._conn.execute("SELECT category, key, metadata_json FROM audit_journal WHERE sequence = 2").fetchone()
    assert "key_2" not in json.dumps([row[0], row[1], row[2]])  # still not readable after the adoption
    adopted.close()
    again = SQLiteMemoryVault(str(path), passphrase=NEW_PASS, auto_gate=False)
    assert again.verify_audit_chain(), again.last_chain_error
    again.close()


def test_adoption_names_a_dropped_pin_in_its_journal_event(tmp_path):
    path = tmp_path / "k.sqlite"
    vault = SQLiteMemoryVault(str(path), allow_plaintext=True, auto_gate=False)
    vault.remember("cat", "key_1", "value 1", origin="user", author_id="op")
    vault.close()
    con = sqlite3.connect(str(path))
    con.execute(
        "INSERT OR REPLACE INTO vault_meta(key, value) VALUES(?, ?)",
        (A.REDACTION_PUBKEY_META, A._redaction_pubkey_pin(_public_pem(KEY_B))),
    )
    con.commit()
    con.close()
    adopted = SQLiteMemoryVault(str(path), passphrase=NEW_PASS, auto_gate=False, adopt_keyless=True)
    assert adopted._redaction_pin() is None
    assert adopted.integrity_upgrade["redaction_pin_dropped_from_keyless_vault"] == 1
    assert adopted.verify_audit_chain(), adopted.last_chain_error
    adopted.close()
