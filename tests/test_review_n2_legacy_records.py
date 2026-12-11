"""Review N2 (commit af4b22e): signed ``audit_redactions`` records for legacy (format 1-3) rows, and
whether legacy journals keep working (checklist items 5 and 7).

TEST CONVENTION: a finding test ASSERTS THE CORRECT/SECURE BEHAVIOUR and is marked
``@pytest.mark.xfail(strict=True, reason="<finding id>")`` while the defect exists, so this file is green
now and turns red the day the defect is fixed. Beside each finding test is a positive control (a plain
passing test showing the fixture works and the neighbouring correct behaviour holds). Checks that hold
are plain tests named ``test_pass_*``. Review only: nothing under src/ or bindings/ is changed.

Party model: "a writer to the file" edits the SQLite file with plain ``sqlite3`` and never has the
passphrase. The vault is keyed (passphrase given) while SQLCipher is switched off, so the file is
readable and writable from outside and only the MACs protect it. Legacy journals are made by re-hashing
a fresh journal under the old layout with the vault's own helpers (as an old release would have written
it); one test uses the project's real 0.1.0a5 fixture file.
"""

import hashlib
import hmac
import json
import shutil
import sqlite3
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

import kibisis
import kibisis.vault as vault_module
import kibisis_native as N
from kibisis import SQLiteMemoryVault
from kibisis import _vault_audit as A
from kibisis._vault_crypto import VaultIntegrityError
from kibisis.models import AuditEvent
from kibisis.vault import _event_hash, _head_mac

PASS = "review-n2 legacy passphrase (test only)"
FIXTURE = Path(__file__).parent / "fixtures" / "vault-0.1.0a5-fallback.sqlite"
FIXTURE_PASS = "legacy fixture passphrase (test only)"  # see tests/fixtures/make_legacy_vault.py
BLANK = "category = '', key = '', value_sha256 = '', metadata_json = '{}', redacted = 1"


@pytest.fixture(autouse=True)
def _no_sqlcipher(monkeypatch):
    monkeypatch.delenv("KIBISIS_PASSPHRASE", raising=False)
    monkeypatch.delenv("KIBISIS_PASSPHRASE_FILE", raising=False)
    monkeypatch.setattr(vault_module, "sqlcipher3", sqlite3)
    monkeypatch.setattr(vault_module, "_sqlcipher_available", lambda: False)
    monkeypatch.setenv("KIBISIS_ALLOW_PLAINTEXT", "1")


def _open(path, passphrase=PASS):
    if passphrase is None:
        return SQLiteMemoryVault(str(path), allow_plaintext=True, auto_gate=False)
    return SQLiteMemoryVault(str(path), passphrase=passphrase, auto_gate=False)


def _legacy_vault(path, fmt=3, n=3, passphrase=PASS):
    """A vault whose first ``n`` journal rows are in layout ``fmt`` (1-3), head re-signed, floor pinned."""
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
    """Edits made behind the vault's back, with no key. A statement is SQL or (SQL, parameters)."""
    conn = sqlite3.connect(str(path))
    try:
        for statement in statements:
            if isinstance(statement, tuple):
                conn.execute(*statement)
            else:
                conn.execute(statement)
        conn.commit()
    finally:
        conn.close()


def _verify(path, passphrase=PASS, **kw):
    """(result, error text); the exception itself when the call raises."""
    v = _open(path, passphrase)
    try:
        return v.verify_audit_chain(**kw), v.last_chain_error
    finally:
        v.close()


def _pem_priv(key):
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())


def _pem_pub(key):
    return key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)


@pytest.fixture(scope="module")
def keys():
    return {"p384": ec.generate_private_key(ec.SECP384R1()), "p384b": ec.generate_private_key(ec.SECP384R1()),
            "p256": ec.generate_private_key(ec.SECP256R1()), "ed": ed25519.Ed25519PrivateKey.generate(),
            "rsa": rsa.generate_private_key(public_exponent=65537, key_size=2048)}


def _redacted_legacy(path, keys=None, fmt=3, passphrase=PASS):
    """Legacy vault with row 2 redacted (co-signed with P-384 when ``keys`` is given); closed."""
    v = _legacy_vault(path, fmt=fmt, passphrase=passphrase)
    result = v.redact_journal_rows(incident_id="INC-L", author_id="op-1", sequences=[2],
                                   redaction_signing_key=_pem_priv(keys["p384"]) if keys else None)
    assert result["legacy_sequences"] == [2] and v.verify_audit_chain(), v.last_chain_error
    v.close()
    return result


# --- item 7: existing formats keep working --------------------------------------------------------------------


@pytest.mark.parametrize("fmt", [1, 2, 3])
def test_pass_legacy_journals_open_verify_append_and_redact(tmp_path, fmt):
    """PASS (item 7): a keyed vault whose journal is in format 1, 2 or 3 reopens, verifies, appends (the new
    row is format 4, the old rows keep their format and the recorded floor), takes a redaction of a legacy
    row (HMAC record written) and reopens and verifies again. Convention: module docstring."""
    p = tmp_path / "v.sqlite"
    _legacy_vault(p, fmt=fmt).close()
    v = _open(p)
    assert v.verify_audit_chain(), v.last_chain_error
    v.remember("new", "k", "new value", origin="user", author_id="op-1")
    assert [r[0] for r in v._conn.execute("SELECT format FROM audit_journal ORDER BY sequence")] == [fmt] * 3 + [4]
    assert int(v._meta("journal_format_floor")) == fmt and v.verify_audit_chain()
    result = v.redact_journal_rows(incident_id="INC-L", author_id="op-1", sequences=[1, 4])
    assert result["redacted_sequences"] == [1, 4] and result["legacy_sequences"] == [1]
    assert v.verify_audit_chain(), v.last_chain_error
    v.close()
    assert _verify(p) == (True, None)


def test_pass_released_0_1_0a5_vault_opens_appends_and_redacts(tmp_path):
    """PASS (item 7): the project's fixture written by the released 0.1.0a5 opens (integrity upgrade),
    verifies, appends a format 4 row, takes a redaction of its first legacy row and reopens. Convention:
    module docstring."""
    p = tmp_path / "a5.sqlite"
    shutil.copy(FIXTURE, p)
    v = _open(p, FIXTURE_PASS)
    assert v.verify_audit_chain(), v.last_chain_error
    old = [r[0] for r in v._conn.execute("SELECT format FROM audit_journal ORDER BY sequence")]
    assert old[0] < 4  # legacy rows are kept as written (the upgrade at open may already have appended format 4)
    v.remember("new", "k", "new value", origin="user", author_id="op-1")
    assert v._conn.execute("SELECT format FROM audit_journal ORDER BY sequence DESC LIMIT 1").fetchone()[0] == 4
    result = v.redact_journal_rows(incident_id="INC-L", author_id="op-1", sequences=[1])
    assert result["legacy_sequences"] == [1] and v.verify_audit_chain(), v.last_chain_error
    v.close()
    assert _verify(p, FIXTURE_PASS) == (True, None)


# --- item 5: what the record binds -----------------------------------------------------------------------------

FORGERIES = {
    "record deleted": ["DELETE FROM audit_redactions WHERE sequence = 2"],
    "incident changed": ["UPDATE audit_redactions SET incident_id = 'INC-OTHER' WHERE sequence = 2"],
    "author changed": ["UPDATE audit_redactions SET author_id = 'mallory' WHERE sequence = 2"],
    "author emptied": ["UPDATE audit_redactions SET author_id = '' WHERE sequence = 2"],
    "junk mac": ["UPDATE audit_redactions SET hmac_mac = 'junk' WHERE sequence = 2"],
    "row unflagged": ["UPDATE audit_journal SET redacted = 0 WHERE sequence = 2"],
    "row relabelled format 2": ["UPDATE audit_journal SET format = 2 WHERE sequence = 2"],
    "row and record relabelled format 2": ["UPDATE audit_journal SET format = 2 WHERE sequence = 2",
                                           "UPDATE audit_redactions SET original_format = 2 WHERE sequence = 2"],
    "event hash changed": ["UPDATE audit_journal SET event_hash = '%s' WHERE sequence = 2" % ("ab" * 32)],
    "clear text put back": ["UPDATE audit_journal SET category = 'x' WHERE sequence = 2"],
    "record of row 2 copied onto row 3": [
        f"UPDATE audit_journal SET {BLANK} WHERE sequence = 3",
        "INSERT INTO audit_redactions SELECT 3, original_format, original_event_hash, incident_id, author_id, "
        "redacted_at, hmac_mac, sig_scheme, signature FROM audit_redactions WHERE sequence = 2"],
    "record of row 2 re-pointed at row 3's hash": [
        f"UPDATE audit_journal SET {BLANK} WHERE sequence = 3",
        "INSERT INTO audit_redactions SELECT 3, original_format, (SELECT event_hash FROM audit_journal WHERE "
        "sequence = 3), incident_id, author_id, redacted_at, hmac_mac, sig_scheme, signature FROM audit_redactions "
        "WHERE sequence = 2"],
    "row 3 blanked with no record": [f"UPDATE audit_journal SET {BLANK} WHERE sequence = 3"],
}


@pytest.mark.parametrize("name", sorted(FORGERIES))
def test_pass_keyed_vault_refuses_forged_or_replayed_legacy_records(tmp_path, name):
    """PASS (item 5): in a keyed vault a writer to the file cannot delete, alter, re-point or replay a legacy
    redaction record, mark another legacy row redacted, or un-flag the row: ``verify_audit_chain()`` is False.
    The HMAC binds (sequence, original format, original event hash, incident, redaction author) under the
    passphrase-derived signing key. Convention: module docstring."""
    p = tmp_path / "v.sqlite"
    _redacted_legacy(p)
    _file_writer(p, *FORGERIES[name])
    ok, error = _verify(p)
    assert ok is False and error


def test_pass_a_record_from_another_vault_does_not_verify(tmp_path):
    """PASS (item 5): a record made in vault A (same passphrase, same rows, its own salt) does not verify when
    moved onto the same row of vault B: the signing keys differ. Convention: module docstring."""
    pa, pb = tmp_path / "a.sqlite", tmp_path / "b.sqlite"
    _redacted_legacy(pa)
    _legacy_vault(pb).close()
    rec = sqlite3.connect(str(pa)).execute("SELECT * FROM audit_redactions WHERE sequence = 2").fetchone()
    hash_b = sqlite3.connect(str(pb)).execute("SELECT event_hash FROM audit_journal WHERE sequence = 2").fetchone()[0]
    rec = list(rec)
    rec[2] = hash_b
    _file_writer(pb, f"UPDATE audit_journal SET {BLANK} WHERE sequence = 2",
                 ("INSERT INTO audit_redactions VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", tuple(rec)))
    assert _verify(pb)[0] is False


def test_pass_signing_keys_of_the_wrong_kind_are_refused_and_change_nothing(tmp_path, keys):
    """PASS (item 5): a P-256, RSA or unreadable signing key is refused before anything is written; P-384 and
    Ed25519 are taken. Convention: module docstring."""
    v = _legacy_vault(tmp_path / "v.sqlite")
    for bad in (_pem_priv(keys["p256"]), _pem_priv(keys["rsa"]), b"not a key"):
        with pytest.raises(ValueError):
            v.redact_journal_rows(incident_id="INC-L", author_id="op-1", sequences=[1], redaction_signing_key=bad)
    assert [r[0] for r in v._conn.execute("SELECT redacted FROM audit_journal")] == [0, 0, 0]
    assert v._conn.execute("SELECT count(*) FROM audit_redactions").fetchone()[0] == 0 and v.verify_audit_chain()
    v.redact_journal_rows(incident_id="INC-L", author_id="op-1", sequences=[1],
                          redaction_signing_key=_pem_priv(keys["p384"]))
    # The first co-signed record pins its key: another key, or no key, is refused from then on.
    for other in (_pem_priv(keys["ed"]), None):
        with pytest.raises(ValueError):
            v.redact_journal_rows(incident_id="INC-L", author_id="op-1", sequences=[2], redaction_signing_key=other)
    assert [r[0] for r in v._conn.execute("SELECT redacted FROM audit_journal WHERE sequence <= 3")] == [1, 0, 0]
    w = _legacy_vault(tmp_path / "w.sqlite")
    w.redact_journal_rows(incident_id="INC-L", author_id="op-1", sequences=[2],
                          redaction_signing_key=_pem_priv(keys["ed"]))
    schemes = [r[0] for r in v._conn.execute("SELECT sig_scheme FROM audit_redactions ORDER BY sequence")]
    schemes += [r[0] for r in w._conn.execute("SELECT sig_scheme FROM audit_redactions ORDER BY sequence")]
    assert v.verify_audit_chain() and w.verify_audit_chain()
    v.close()
    w.close()
    assert schemes == ["ecdsa-p384-sha384", "ed25519"]


def test_pass_a_verifier_handed_the_public_key_requires_a_valid_signature(tmp_path, keys):
    """PASS (item 5): with ``redaction_pubkey`` given, the right key verifies; another P-384 key, a P-256, RSA or
    Ed25519 key, junk and empty bytes do not; a stripped signature, an empty signature and a swapped scheme
    string are refused; an HMAC-only record is refused. Convention: module docstring."""
    p = tmp_path / "v.sqlite"
    _redacted_legacy(p, keys)
    assert _verify(p, redaction_pubkey=_pem_pub(keys["p384"])) == (True, None)
    for wrong in ("p384b", "p256", "rsa", "ed"):
        assert _verify(p, redaction_pubkey=_pem_pub(keys[wrong]))[0] is False
    for junk in (b"junk", b""):
        assert _verify(p, redaction_pubkey=junk)[0] is False
    for edit in ("UPDATE audit_redactions SET sig_scheme = NULL, signature = NULL",
                 "UPDATE audit_redactions SET signature = x''",
                 "UPDATE audit_redactions SET sig_scheme = 'ed25519'",
                 "UPDATE audit_redactions SET sig_scheme = 'ECDSA-P384-SHA384'"):
        q = tmp_path / "edit.sqlite"
        shutil.copy(p, q)
        _file_writer(q, edit)
        assert _verify(q, redaction_pubkey=_pem_pub(keys["p384"]))[0] is False, edit


def test_pass_a_second_redaction_does_not_replace_a_signed_record(tmp_path, keys):
    """PASS (item 5, ``INSERT OR REPLACE``): rows already flagged are skipped (``_vault_audit.py:795-796``), so
    redacting row 2 again without a signing key writes nothing: the co-signed record, its incident and its
    signature stay and still verify. (Replacing the record from OUTSIDE the API is N2-07.) Convention: module
    docstring."""
    p = tmp_path / "v.sqlite"
    _redacted_legacy(p, keys)
    v = _open(p)
    before = tuple(v._conn.execute("SELECT * FROM audit_redactions WHERE sequence = 2").fetchone())
    again = v.redact_journal_rows(incident_id="INC-OTHER", author_id="someone-else", sequences=[2])
    after = tuple(v._conn.execute("SELECT * FROM audit_redactions WHERE sequence = 2").fetchone())
    events = v._conn.execute("SELECT count(*) FROM audit_journal WHERE action = 'journal_redaction'").fetchone()[0]
    v.close()
    assert again["redacted_sequences"] == [] and again["event_sequence"] is None
    assert before == after and after[7] == "ecdsa-p384-sha384" and events == 1
    assert _verify(p, redaction_pubkey=_pem_pub(keys["p384"])) == (True, None)


# --- N2-06: fields of a redacted legacy row that nothing binds -------------------------------------------------

RESIDUAL_EDITS = {
    "action": "UPDATE audit_journal SET action = 'tombstone_lifted' WHERE sequence = 2",
    # An action that is not protected: the open check lets it through, so only what binds the row refuses it.
    "action_unprotected": "UPDATE audit_journal SET action = 'forget' WHERE sequence = 2",
    "scope": "UPDATE audit_journal SET scope = 'elsewhere' WHERE sequence = 2",
    "timestamp": "UPDATE audit_journal SET timestamp = 1.0 WHERE sequence = 2",
    "author_id": "UPDATE audit_journal SET author_id = 'mallory' WHERE sequence = 2",
}


@pytest.mark.parametrize("field", sorted(RESIDUAL_EDITS))
def test_pass_control_n2_06_the_same_edit_is_caught_on_clear_legacy_rows_and_on_redacted_format4_rows(tmp_path, field):
    """Positive control for N2-06: the edit is refused on an unredacted legacy row (the event hash covers the
    field) and on a properly redacted FORMAT 4 row (its event hash still covers action, scope, timestamp and
    author)."""
    p = tmp_path / "legacy.sqlite"
    _legacy_vault(p).close()
    _file_writer(p, RESIDUAL_EDITS[field])
    assert _verify(p)[0] is False
    q = tmp_path / "v4.sqlite"
    v = _open(q)
    for i in range(1, 4):
        v.remember("c", f"k{i}", f"value {i}", origin="user", author_id="op-1")
    v.redact_journal_rows(incident_id="INC", author_id="op-1", sequences=[2])
    assert v.verify_audit_chain()
    v.close()
    _file_writer(q, RESIDUAL_EDITS[field])
    if field == "action":
        # The row now claims a protected action while marked redacted: refused before verify, at open.
        with pytest.raises(VaultIntegrityError, match="protected action is marked redacted"):
            _open(q)
        return
    assert _verify(q)[0] is False


@pytest.mark.parametrize("field", sorted(RESIDUAL_EDITS))
def test_finding_n2_06_file_writer_rewrites_what_is_left_of_a_redacted_legacy_row(tmp_path, keys, field):
    """N2-06 (Medium): once a legacy row is redacted its event hash can no longer be recomputed, and the
    record's MAC/signature payload names only (sequence, format, event hash, incident, redaction author). The
    row's ``action``, ``scope``, ``timestamp`` and ``author_id`` are then bound by nothing: a writer to the
    file (no key) rewrites them and ``verify_audit_chain()`` is True, with or without the public key.
    Correct: the edit is refused. xfail(strict) while the defect exists (convention: module docstring)."""
    p = tmp_path / "v.sqlite"
    _redacted_legacy(p, keys)
    _file_writer(p, RESIDUAL_EDITS[field])
    if field == "action":
        # The row now claims a protected action while marked redacted: refused before verify, at open.
        with pytest.raises(VaultIntegrityError, match="protected action is marked redacted"):
            _open(p)
        return
    assert _verify(p)[0] is False
    assert _verify(p, redaction_pubkey=_pem_pub(keys["p384"]))[0] is False


def test_finding_n2_06_the_time_of_a_legacy_redaction_is_not_bound(tmp_path, keys):
    """N2-06 (Medium): ``audit_redactions.redacted_at`` is not in the MAC or signature payload either; a writer
    to the file changes when the redaction is said to have happened. Correct: refused. xfail(strict)
    (convention: module docstring)."""
    p = tmp_path / "v.sqlite"
    _redacted_legacy(p, keys)
    _file_writer(p, "UPDATE audit_redactions SET redacted_at = 1.0")
    assert _verify(p, redaction_pubkey=_pem_pub(keys["p384"]))[0] is False


# --- N2-07: the co-signature is only checked when the caller brings the key ------------------------------------


def test_pass_control_n2_07_with_the_public_key_a_stripped_signature_is_refused(tmp_path, keys):
    """Positive control for N2-07: the stripped record is refused by a verifier that is handed the key."""
    p = tmp_path / "v.sqlite"
    _redacted_legacy(p, keys)
    _file_writer(p, "UPDATE audit_redactions SET sig_scheme = NULL, signature = NULL")
    assert _verify(p, redaction_pubkey=_pem_pub(keys["p384"]))[0] is False


def test_finding_n2_07_a_cosigned_record_with_its_signature_stripped_verifies_by_default(tmp_path, keys):
    """N2-07 (Medium): nothing in the vault records that its legacy redactions are co-signed, or by which key
    (no pinned public key or key id in ``vault_meta``; the design's ``sig_key_id`` column does not exist).
    ``verify_audit_chain()`` without ``redaction_pubkey`` therefore accepts a record whose signature was
    removed, or replaced with junk under any scheme name. Correct: a vault that has co-signed records refuses
    one without a valid signature. xfail(strict) while the defect exists (convention: module docstring)."""
    p = tmp_path / "v.sqlite"
    _redacted_legacy(p, keys)
    _file_writer(p, "UPDATE audit_redactions SET sig_scheme = 'no-such-scheme', signature = x'00'")
    assert _verify(p)[0] is False


def test_finding_n2_07_no_shipped_caller_hands_the_public_key_to_the_verifier(tmp_path, keys, monkeypatch):
    """N2-07 (Medium): the CLI can WRITE the co-signature (``--redaction-key``) but no module of the package
    other than ``_vault_audit.py`` mentions ``redaction_pubkey``: ``verify``, ``health``, the TUI and the MCP
    server never check it. Correct: some shipped verification path takes the public key. xfail(strict)
    (convention: module docstring)."""
    # Asked of the shipped command, not of the package's text: a constant named redaction_pubkey_pin
    # elsewhere would satisfy a search for the word (second-pass review, T2-10).
    from kibisis import __main__ as cli

    p = tmp_path / "v.sqlite"
    _redacted_legacy(p, keys, passphrase=None)  # the command opens it under KIBISIS_ALLOW_PLAINTEXT
    right, wrong = tmp_path / "right.pem", tmp_path / "wrong.pem"
    right.write_bytes(_pem_pub(keys["p384"]))
    wrong.write_bytes(_pem_pub(keys["p384b"]))
    monkeypatch.setenv("KIBISIS_ALLOW_PLAINTEXT", "1")
    assert cli.main(["verify", "--db", str(p), "--redaction-pubkey", str(right)]) == 0
    assert cli.main(["verify", "--db", str(p), "--redaction-pubkey", str(wrong)]) == 1


def _path_key(db_path):
    """The signing key of an unkeyed vault: derived from its path, known to anyone (vault.py:479-481)."""
    return hashlib.sha256(f"kibisis-tenant-sig:{db_path}".encode("utf-8")).digest()


def _forge_unkeyed_redaction(path, sequence):
    conn = sqlite3.connect(str(path))
    fmt, event_hash = conn.execute("SELECT format, event_hash FROM audit_journal WHERE sequence = ?",
                                   (sequence,)).fetchone()
    conn.close()
    body = json.dumps([sequence, fmt, event_hash, "INC-FORGED", "mallory"], separators=(",", ":"), ensure_ascii=False)
    mac = hmac.new(_path_key(str(path)), b"kibisis journal redaction v1:" + body.encode(), hashlib.sha256).hexdigest()
    _file_writer(path, f"UPDATE audit_journal SET {BLANK} WHERE sequence = {sequence}",
                 ("INSERT INTO audit_redactions (sequence, original_format, original_event_hash, incident_id, "
                  "author_id, redacted_at, hmac_mac) VALUES (?, ?, ?, 'INC-FORGED', 'mallory', 1.0, ?)",
                  (sequence, fmt, event_hash, mac)))


def test_pass_unkeyed_vault_forged_legacy_redaction_is_refused_only_with_the_public_key(tmp_path, keys):
    """Item 5, as designed (design 3.4: "keyless vaults need an external asymmetric redaction public key"):
    in an unkeyed vault the signing key is derived from the path, so a writer to the file can compute the
    HMAC of a record. Since the N2-06/N2-07/N2-13 repairs this forgery (the old payload, no signature, no
    ``journal_redaction`` event) is refused with or without the public key: the vault pinned its redaction
    key at the first co-signed record. The limit itself stays: an unkeyed vault has no secret, so a writer
    who also rewrites the pin, the new payload and the journal is not stopped. Convention: module docstring."""
    p = tmp_path / "v.sqlite"
    v = _legacy_vault(p, passphrase=None)
    assert v._signing_key == _path_key(v.db_path)  # control: the key really is public
    v.redact_journal_rows(incident_id="INC-L", author_id="op-1", sequences=[2],
                          redaction_signing_key=_pem_priv(keys["p384"]))
    v.close()
    assert _verify(p, None, redaction_pubkey=_pem_pub(keys["p384"])) == (True, None)
    assert _verify(p, None) == (True, None)
    _forge_unkeyed_redaction(p, 3)
    assert _verify(p, None)[0] is False
    assert _verify(p, None, redaction_pubkey=_pem_pub(keys["p384"]))[0] is False


# --- N2-13: a legacy redaction needs no journal_redaction event ------------------------------------------------


def _clone_then_redact(tmp_path, fmt):
    """Vault A and its file copy B (taken before the redaction); row 2 is then redacted in A only."""
    pa, pb = tmp_path / "a.sqlite", tmp_path / "b.sqlite"
    if fmt == 4:
        v = _open(pa)
        for i in range(1, 4):
            v.remember("c", f"k{i}", f"value {i}", origin="user", author_id="op-1")
    else:
        v = _legacy_vault(pa, fmt=fmt)
    v.close()
    shutil.copy(pa, pb)
    v = _open(pa)
    v.redact_journal_rows(incident_id="INC-A", author_id="op-1", sequences=[2])
    assert v.verify_audit_chain()
    v.close()
    return pa, pb


def test_pass_control_n2_13_a_format4_row_blanked_without_its_event_is_refused(tmp_path):
    """Positive control for N2-13: in a format 4 journal a row blanked and flagged by a writer to the file is
    refused because no later ``journal_redaction`` event names it."""
    _, pb = _clone_then_redact(tmp_path, 4)
    _file_writer(pb, f"UPDATE audit_journal SET {BLANK}, commitment_salt = NULL WHERE sequence = 2")
    ok, error = _verify(pb)
    assert ok is False and "not covered by a later journal_redaction event" in error


def test_finding_n2_13_a_legacy_record_replays_onto_a_copy_of_the_vault_with_no_journal_event(tmp_path):
    """N2-13 (Low): design 3.5 rule 5 requires a redacted legacy row to be named in a later
    ``journal_redaction`` event's ``legacy_sequences``; ``ChainVerifier`` checks only the side record. A writer
    to the file takes the record made in vault A and applies it to B, a copy of the same vault (a backup, a
    replica): B's row is blank, B's journal holds no ``journal_redaction`` event at all, and B verifies.
    Correct: B is refused. xfail(strict) while the defect exists (convention: module docstring)."""
    pa, pb = _clone_then_redact(tmp_path, 3)
    rec = sqlite3.connect(str(pa)).execute("SELECT * FROM audit_redactions WHERE sequence = 2").fetchone()
    _file_writer(pb, f"UPDATE audit_journal SET {BLANK} WHERE sequence = 2",
                 ("INSERT INTO audit_redactions VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", tuple(rec)))
    events = sqlite3.connect(str(pb)).execute(
        "SELECT count(*) FROM audit_journal WHERE action = 'journal_redaction'").fetchone()[0]
    assert events == 0  # control inside the test: B has no redaction event
    assert _verify(pb)[0] is False


def test_pass_a_record_for_a_row_that_is_not_flagged_is_ignored_and_the_row_still_checked(tmp_path):
    """Item 5 observation: a record (even a junk one) for a row that is NOT flagged redacted is ignored; the
    row is still verified against its own hash, so the stray record gives a writer nothing. Hardening only
    (reported under N2-13). Convention: module docstring."""
    p = tmp_path / "v.sqlite"
    _legacy_vault(p).close()
    _file_writer(p, "INSERT INTO audit_redactions (sequence, original_format, original_event_hash, incident_id, "
                    "author_id, redacted_at, hmac_mac) VALUES (1, 3, 'junk', 'x', 'y', 1.0, 'junk')")
    assert _verify(p) == (True, None)
    _file_writer(p, "UPDATE audit_journal SET category = 'edited' WHERE sequence = 1")
    assert _verify(p)[0] is False


# --- N2-08 (vault half): malformed records make the verifier raise ---------------------------------------------


@pytest.mark.parametrize("edit,with_key", [
    ("UPDATE audit_redactions SET original_format = 'abc'", False),
    ("UPDATE audit_redactions SET signature = 'text, not a blob'", True),
])
def test_finding_n2_08_a_malformed_record_makes_verify_audit_chain_raise(tmp_path, keys, edit, with_key):
    """N2-08 (Low): a record whose ``original_format`` is not a number, or whose ``signature`` is text, makes
    ``verify_audit_chain()`` raise ValueError/TypeError instead of returning False with ``last_chain_error``
    set, so a caller that only tests the result (``health``, the TUI) crashes on a file a writer has touched.
    Correct: False. xfail(strict) while the defect exists (convention: module docstring)."""
    p = tmp_path / "v.sqlite"
    _redacted_legacy(p, keys)
    _file_writer(p, edit)
    kw = {"redaction_pubkey": _pem_pub(keys["p384"])} if with_key else {}
    assert _verify(p, **kw)[0] is False


# --- parity: the crate and redacted legacy rows ----------------------------------------------------------------

KEY = bytes(range(32))  # throwaway test key


def _v3_journal():
    rows, prev = [], "0" * 64
    for seq in (1, 2):
        value = hashlib.sha256(b"v%d" % seq).hexdigest()
        ts = float(1765000000 + seq)
        event_hash = N.event_hash_v3(seq, ts, "put", "cat", "k", "default", value, prev, "op", '{"version":1}')
        rows.append(dict(sequence=seq, timestamp=ts, action="put", category="cat", key="k", scope="default",
                         value_sha256=value, prev_hash=prev, event_hash=event_hash, author_id="op",
                         metadata_json='{"version":1}', format=3, commitment_salt=None, locator_commitment=None,
                         value_commitment=None, meta_commitment=None, redacted=0))
        prev = event_hash
    return rows


def _both(rows, redactions=None):
    head = dict(sequence=rows[-1]["sequence"], event_hash=rows[-1]["event_hash"],
                mac=N.head_mac_v1(KEY, rows[-1]["sequence"], rows[-1]["event_hash"]))
    try:
        native = N.verify_chain(rows, head, KEY, True) is None
    except Exception:  # noqa: BLE001 - a refusal by the crate
        native = False
    verifier = A.ChainVerifier(KEY, format_floor=3, head_required=True, redactions=redactions)
    python = all(verifier.feed(AuditEvent(
        sequence=r["sequence"], timestamp=r["timestamp"], action=r["action"], category=r["category"], key=r["key"],
        scope=r["scope"], value_sha256=r["value_sha256"], prev_hash=r["prev_hash"], event_hash=r["event_hash"],
        author_id=r["author_id"], metadata=json.loads(r["metadata_json"]), format=r["format"],
        redacted=bool(r["redacted"]), commitment_salt=r["commitment_salt"],
        locator_commitment=r["locator_commitment"], value_commitment=r["value_commitment"],
        meta_commitment=r["meta_commitment"])) for r in rows) and verifier.finish(head)
    return native, bool(python)


def test_pass_control_n2_11_both_verifiers_take_a_clear_format3_journal():
    """Positive control for the N2-11 legacy case: both verifiers accept the unredacted format 3 journal."""
    assert _both(_v3_journal()) == (True, True)


def _v3_journal_with_a_redacted_row():
    """Two format 3 rows as the vault now leaves them after redacting row 1: the row blanked, a format 4
    ``journal_redaction`` event that lists it (the vault writes that event in format 4, and only a format 4
    event counts as cover), and a version 2 redaction record."""
    rows = _v3_journal()
    original = rows[0]["event_hash"]
    rows[0].update(category="", key="", value_sha256="", metadata_json="{}", redacted=1)
    meta = A._canonical_metadata_json(
        {"incident_id": "INC", "cause": "manual_redaction", "redacted_sequences": [1], "legacy_sequences": [1]})
    ts, prev = float(1765000003), rows[-1]["event_hash"]
    salt = "5a" * 32  # fixed test salt
    loc_c = A._locator_commitment_v4(salt, "_audit", "_redaction", "INC")
    val_c = A._value_commitment_v4(salt, "")
    meta_c = A._meta_commitment_v4(salt, meta)
    event_hash = A._event_hash_v4(3, ts, "journal_redaction", "_audit", loc_c, val_c, prev, "op", meta_c)
    rows.append(dict(sequence=3, timestamp=ts, action="journal_redaction", category="_redaction", key="INC",
                     scope="_audit", value_sha256="", prev_hash=prev, event_hash=event_hash, author_id="op",
                     metadata_json=meta, format=4, commitment_salt=salt, locator_commitment=loc_c,
                     value_commitment=val_c, meta_commitment=meta_c, redacted=0))
    payload = A._redaction_payload_v2(
        1, 3, original, "INC", "op", row_action=rows[0]["action"], row_scope=rows[0]["scope"],
        row_timestamp=rows[0]["timestamp"], row_author_id=rows[0]["author_id"], redacted_at=1.0)
    record = {"sequence": 1, "original_format": 3, "original_event_hash": original, "incident_id": "INC",
              "author_id": "op", "redacted_at": 1.0, "hmac_mac": A._redaction_mac_v2(KEY, payload),
              "sig_scheme": None, "signature": None}
    return rows, {1: record}


def test_pass_control_n2_11_python_takes_the_journal_with_a_redacted_legacy_row():
    """Control for the test below: the Python verifier accepts this journal, so the test below fails on the
    crate's verdict and on nothing else."""
    rows, records = _v3_journal_with_a_redacted_row()
    assert _both(rows, records)[1] is True


@pytest.mark.xfail(strict=True, reason="N2-11")
def test_finding_n2_11_the_crate_cannot_verify_a_journal_with_a_redacted_legacy_row():
    """N2-11 (Informational, parity, open): ``verify_chain`` in the crate has no notion of
    ``audit_redactions``; a redacted format 3 row is ``UnsupportedFormat``, while ``ChainVerifier`` accepts it
    with a valid record. A vault that used the legacy path can only be verified by the Python verifier.
    Correct: both agree. xfail(strict) (convention: module docstring)."""
    rows, records = _v3_journal_with_a_redacted_row()
    native, python = _both(rows, records)
    assert native == python
