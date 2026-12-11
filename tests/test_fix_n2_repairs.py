"""Tests for the N2 repairs that the review's finding tests do not reach.

Covered here: the whole-call refusal of a protected journal row, the redaction public key pinned in
``vault_meta`` (written, bound by the meta MAC, enforced with and without a caller key, read by the
``verify`` subcommand), the protected-row count of a spill purge, and the open-time refusal of a
protected row that a file writer marked redacted.

Passphrases and keys here are throwaway test values.
"""
import json
import sqlite3

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

import kibisis.vault as vault_module
from kibisis import SQLiteMemoryVault
from kibisis import __main__ as cli
from kibisis import _vault_audit as A
from kibisis._vault_crypto import VaultIntegrityError
from kibisis.crypto import VAULT_META_BOUND_OPTIONAL
from kibisis.vault import _event_hash, _head_mac

PASS = "fix-n2 passphrase (test only)"


@pytest.fixture(autouse=True)
def _no_sqlcipher(monkeypatch):
    """Keyed vaults on the fallback path: the MACs are then the only protection against a file writer."""
    monkeypatch.delenv("KIBISIS_PASSPHRASE", raising=False)
    monkeypatch.delenv("KIBISIS_PASSPHRASE_FILE", raising=False)
    monkeypatch.setattr(vault_module, "sqlcipher3", sqlite3)
    monkeypatch.setattr(vault_module, "_sqlcipher_available", lambda: False)
    monkeypatch.setenv("KIBISIS_ALLOW_PLAINTEXT", "1")


def _open(path, passphrase=PASS):
    if passphrase is None:
        return SQLiteMemoryVault(str(path), allow_plaintext=True, auto_gate=False)
    return SQLiteMemoryVault(str(path), passphrase=passphrase, auto_gate=False)


def _legacy_vault(path, passphrase=PASS, fmt=3, n=3):
    """A vault whose first ``n`` journal rows are in layout ``fmt``, head re-signed, floor recorded."""
    v = _open(path, passphrase)
    for i in range(1, n + 1):
        v.remember("legacy_cat", f"legacy_key_{i}", f"legacy value {i}", origin="user", author_id="op-1")
    rows = [dict(r) for r in v._conn.execute("SELECT * FROM audit_journal ORDER BY sequence")]
    prev = "0" * 64
    with v._write_tx() as cur:
        for r in rows:
            h = _event_hash(r["sequence"], r["timestamp"], r["action"], r["category"], r["key"], r["scope"],
                            r["value_sha256"], prev, r["author_id"], json.loads(r["metadata_json"]), fmt=fmt)
            cur.execute(
                "UPDATE audit_journal SET format = ?, prev_hash = ?, event_hash = ?, commitment_salt = NULL, "
                "locator_commitment = NULL, value_commitment = NULL, meta_commitment = NULL WHERE sequence = ?",
                (fmt, prev, h, r["sequence"]))
            prev = h
        cur.execute("UPDATE audit_head SET sequence = ?, event_hash = ?, mac = ? WHERE id = 1",
                    (len(rows), prev, _head_mac(v._signing_key, len(rows), prev)))
        if passphrase is not None:
            v._set_meta(cur, "journal_format_floor", fmt)
            v._write_meta_mac(cur)
    assert v.verify_audit_chain(), v.last_chain_error
    return v


def _file_writer(path, *statements):
    conn = sqlite3.connect(str(path))
    try:
        for statement in statements:
            conn.execute(statement)
        conn.commit()
    finally:
        conn.close()


def _pem_priv(key):
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())


def _pem_pub(key):
    return key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)


@pytest.fixture(scope="module")
def keys():
    return {"a": ec.generate_private_key(ec.SECP384R1()), "b": ec.generate_private_key(ec.SECP384R1())}


def _verify(path, passphrase=PASS, **kw):
    v = _open(path, passphrase)
    try:
        return v.verify_audit_chain(**kw), v.last_chain_error
    finally:
        v.close()


# --- protected rows -------------------------------------------------------------------------------------------


def test_protected_actions_cover_the_events_other_checks_read_back():
    assert {"tombstone", "tombstone_lifted", "journal_redaction", "migrate", "vault_merge", "merge_peer_reset",
            "vault_id_rotated"} <= A.JOURNAL_PROTECTED_ACTIONS


def test_a_protected_sequence_refuses_the_whole_call_and_names_the_row(tmp_path):
    v = _open(tmp_path / "v.sqlite")
    v.remember("c", "k1", "value one", origin="user", author_id="op-1")
    v.remember("c", "k2", "value two", origin="user", author_id="op-1")
    first = v.redact_journal_rows(incident_id="INC-1", author_id="op-1", sequences=[1])
    event_seq = int(first["event_sequence"])
    with pytest.raises(ValueError) as refused:
        v.redact_journal_rows(incident_id="INC-2", author_id="op-1", sequences=[2, event_seq])
    assert f"journal row {event_seq} " in str(refused.value) and "journal_redaction" in str(refused.value)
    # Row 2 was named in the same call and is still clear: nothing was redacted.
    flags = dict(v._conn.execute("SELECT sequence, redacted FROM audit_journal").fetchall())
    assert flags[2] == 0 and flags[event_seq] == 0
    assert v.verify_audit_chain(), v.last_chain_error
    v.close()


def test_a_protected_row_marked_redacted_by_a_file_writer_is_refused_at_open(tmp_path):
    p = tmp_path / "v.sqlite"
    v = _open(p)
    v.remember("c", "k1", "value one", origin="user", author_id="op-1")
    seq = int(v.redact_journal_rows(incident_id="INC-1", author_id="op-1", sequences=[1])["event_sequence"])
    v.close()
    _file_writer(p, f"UPDATE audit_journal SET redacted = 1 WHERE sequence = {seq}")
    with pytest.raises(VaultIntegrityError, match=f"journal row {seq} of a protected action is marked redacted"):
        _open(p)


def test_spill_purge_counts_the_protected_rows_it_leaves_and_does_not_pass(tmp_path):
    """An earlier redaction's incident id holds the pattern. That ``journal_redaction`` row is read back
    by the coverage rule, so the purge leaves it, counts it, and the after-check does not pass."""
    v = _open(tmp_path / "v.sqlite")
    v.remember("c", "k1", "value one", origin="user", author_id="op-1")
    v.redact_journal_rows(incident_id="INC-QUOKKA", author_id="op-1", sequences=[1])
    v.remember("c", "k2", "a note about the Quokka plan", origin="user", author_id="op-1")
    record = v.spill_purge(incident_id="INC-S", author_id="op-1", pattern="quokka", origin="user")
    event = v._conn.execute(
        "SELECT metadata_json FROM audit_journal WHERE action = 'spill_purge' ORDER BY sequence DESC LIMIT 1"
    ).fetchone()
    assert json.loads(event[0])["journal_protected_rows"] == 1
    assert record["after_check"]["journal"] >= 1 and record["after_check"]["passed"] is False
    assert record["counts"]["entries_deleted"] == 1
    assert v.verify_audit_chain(), v.last_chain_error
    v.close()


def test_spill_purge_with_nothing_protected_reports_zero(tmp_path):
    v = _open(tmp_path / "v.sqlite")
    v.remember("c", "k2", "a note about the Quokka plan", origin="user", author_id="op-1")
    record = v.spill_purge(incident_id="INC-S", author_id="op-1", pattern="QUOKKA", origin="user")
    event = v._conn.execute(
        "SELECT metadata_json FROM audit_journal WHERE action = 'spill_purge' ORDER BY sequence DESC LIMIT 1"
    ).fetchone()
    assert json.loads(event[0])["journal_protected_rows"] == 0
    assert record["after_check"]["journal"] == 0
    v.close()


def test_spill_purge_removes_an_entry_filed_under_the_value_as_its_category(tmp_path):
    v = _open(tmp_path / "v.sqlite")
    value = "orchid-7731 access phrase"
    v.remember("notes", "n1", value, origin="user", author_id="op-1")
    v.remember(value, "n2", "unrelated content", origin="user", author_id="op-1")
    record = v.spill_purge(incident_id="INC-S", author_id="op-1", values=[value], origin="user")
    left = v._conn.execute("SELECT category, key FROM entities").fetchall()
    assert [tuple(r) for r in left] == []
    assert record["after_check"]["entries"] == 0 and record["after_check"]["journal"] == 0
    v.close()


def test_a_forget_request_row_is_not_protected_and_the_review_queue_copes_with_it_redacted(tmp_path):
    """``forget_request`` rows feed the review queue, not an integrity check, and their free-text
    reason can hold a spilled value: they stay redactable. A redacted one drops out of the queue."""
    assert "forget_request" not in A.JOURNAL_PROTECTED_ACTIONS
    v = _open(tmp_path / "v.sqlite")
    v.remember("c", "k1", "value one", origin="user", author_id="op-1")
    v.record_refusal(path="mcp", reason="reviewed_entry", scope="default", category="c", key="k1",
                     author_id="agent-1", detail={"tool": "kibisis_forget", "requested_reason": "stale"})
    assert [r["key"] for r in v.forget_requests("default")] == ["k1"]
    seq = v._conn.execute("SELECT sequence FROM audit_journal WHERE action = 'forget_request'").fetchone()[0]
    v.redact_journal_rows(incident_id="INC-F", author_id="op-1", sequences=[seq])
    assert v.forget_requests("default") == []
    assert v.verify_audit_chain(), v.last_chain_error
    v.close()


# --- the pinned redaction public key --------------------------------------------------------------------------


def _cosigned(path, keys, passphrase=PASS):
    v = _legacy_vault(path, passphrase)
    v.redact_journal_rows(incident_id="INC-L", author_id="op-1", sequences=[2],
                          redaction_signing_key=_pem_priv(keys["a"]))
    assert v.verify_audit_chain(), v.last_chain_error
    v.close()


def test_the_pin_name_is_one_of_the_values_the_meta_mac_binds():
    assert A.REDACTION_PUBKEY_META in VAULT_META_BOUND_OPTIONAL


def test_no_pin_is_written_without_a_cosigned_record(tmp_path):
    p = tmp_path / "v.sqlite"
    v = _legacy_vault(p)
    v.redact_journal_rows(incident_id="INC-L", author_id="op-1", sequences=[2])
    assert v._meta(A.REDACTION_PUBKEY_META) is None and v.verify_audit_chain()
    v.close()


def test_the_first_cosigned_redaction_pins_the_key_and_a_file_writer_cannot_drop_the_pin(tmp_path, keys):
    p = tmp_path / "v.sqlite"
    _cosigned(p, keys)
    v = _open(p)
    pin = str(v._meta(A.REDACTION_PUBKEY_META))
    v.close()
    assert pin == A._redaction_pubkey_pin(_pem_pub(keys["a"])) and pin.startswith("ecdsa-p384-sha384:")
    assert _verify(p) == (True, None)
    assert _verify(p, redaction_pubkey=_pem_pub(keys["a"])) == (True, None)
    _file_writer(p, f"DELETE FROM vault_meta WHERE key = '{A.REDACTION_PUBKEY_META}'")
    with pytest.raises(VaultIntegrityError):
        _open(p)


def test_a_caller_key_that_is_not_the_pinned_key_fails(tmp_path, keys):
    p = tmp_path / "v.sqlite"
    _cosigned(p, keys)
    ok, error = _verify(p, redaction_pubkey=_pem_pub(keys["b"]))
    assert ok is False and "pinned" in error


def test_with_a_pin_a_stripped_or_replaced_signature_fails_without_a_caller_key(tmp_path, keys):
    for name, edit in (
        ("stripped", "UPDATE audit_redactions SET sig_scheme = NULL, signature = NULL"),
        ("junk", "UPDATE audit_redactions SET signature = x'00010203'"),
    ):
        p = tmp_path / f"{name}.sqlite"
        _cosigned(p, keys)
        _file_writer(p, edit)
        assert _verify(p)[0] is False, name


def test_with_a_pin_a_later_redaction_needs_the_same_key(tmp_path, keys):
    p = tmp_path / "v.sqlite"
    _cosigned(p, keys)
    v = _open(p)
    with pytest.raises(ValueError):
        v.redact_journal_rows(incident_id="INC-M", author_id="op-1", sequences=[3])
    with pytest.raises(ValueError):
        v.redact_journal_rows(incident_id="INC-M", author_id="op-1", sequences=[3],
                              redaction_signing_key=_pem_priv(keys["b"]))
    assert v._conn.execute("SELECT redacted FROM audit_journal WHERE sequence = 3").fetchone()[0] == 0
    v.redact_journal_rows(incident_id="INC-M", author_id="op-1", sequences=[3],
                          redaction_signing_key=_pem_priv(keys["a"]))
    assert v.verify_audit_chain(), v.last_chain_error
    v.close()


def test_a_fingerprint_only_pin_fails_without_the_key_and_passes_with_it(tmp_path, keys):
    """The pin written by this version holds the whole key. A pin that holds only the scheme and the
    digest still decides the outcome: no key from the caller is a failure with a clear reason."""
    p = tmp_path / "v.sqlite"
    _cosigned(p, keys)
    v = _open(p)
    scheme, digest = str(v._meta(A.REDACTION_PUBKEY_META)).split(":")[:2]
    with v._write_tx() as cur:
        v._set_meta(cur, A.REDACTION_PUBKEY_META, f"{scheme}:{digest}")
        v._write_meta_mac(cur)
    assert v.verify_audit_chain() is False
    assert "public key" in v.last_chain_error
    assert v.verify_audit_chain(redaction_pubkey=_pem_pub(keys["a"])), v.last_chain_error
    assert v.verify_audit_chain(redaction_pubkey=_pem_pub(keys["b"])) is False
    v.close()


# --- the ``verify`` subcommand --------------------------------------------------------------------------------


def test_cli_verify_takes_the_redaction_public_key(tmp_path, keys, capsys):
    p = tmp_path / "v.sqlite"
    _cosigned(p, keys, passphrase=None)  # the CLI opens it under KIBISIS_ALLOW_PLAINTEXT, no passphrase
    right, wrong = tmp_path / "a.pem", tmp_path / "b.pem"
    right.write_bytes(_pem_pub(keys["a"]))
    wrong.write_bytes(_pem_pub(keys["b"]))

    assert cli.main(["verify", "--db", str(p)]) == 0
    assert json.loads(capsys.readouterr().out) == {"journal_valid": True, "error": None}
    assert cli.main(["verify", "--db", str(p), "--redaction-pubkey", str(right)]) == 0
    capsys.readouterr()
    assert cli.main(["verify", "--db", str(p), "--redaction-pubkey", str(wrong)]) == 1
    out = json.loads(capsys.readouterr().out)
    assert out["journal_valid"] is False and "pinned" in out["error"]
    assert cli.main(["verify", "--db", str(p), "--redaction-pubkey", str(tmp_path / "missing.pem")]) == 2
    assert cli.main(["verify", "--db", str(tmp_path / "no-such-vault.sqlite")]) == 2
