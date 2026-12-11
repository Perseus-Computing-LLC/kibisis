"""Second-pass review, cut "seams": where the separately written repairs (journal redaction = N2,
vault_meta / identity / first open = SIDE, the integrating commits) meet. Notes: review_notes2/SEAMS.md.

Convention (brief): a ``test_finding_...`` test ASSERTS THE CORRECT BEHAVIOUR and is marked
``xfail(strict=True, reason="<ID>")`` while the defect exists; each has a passing ``test_control_...``
beside it; a check that held is a plain passing ``test_pass_...``. Every vault lives under ``tmp_path``;
passphrases and values are made up. Nothing here changes product code.

After the review: S2-01 to S2-05, S2-07 and S2-08 are repaired and their marks removed, so their
docstrings describe the defect as it was at commit 6ca2f51. The S2-08 control no longer expects the
refusal. S2-06 (verifier parity, informational) is open and keeps its mark.
"""
from __future__ import annotations

import hashlib
import json
import logging
import shutil
import sqlite3
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

import kibisis_native as N
import kibisis.vault as vault_module
from kibisis import SQLiteMemoryVault
from kibisis import _vault_audit as A
from kibisis._vault_crypto import VaultIntegrityError
from kibisis._vault_merge import merge_vaults
from kibisis.crypto import VAULT_META_BOUND_KEYS_V1, vault_meta_mac
from kibisis.models import AuditEvent
from kibisis.vault import _event_hash, _head_mac

PASS = "seams made-up passphrase one"
PASS2 = "seams made-up passphrase two"
PA = "seams made-up passphrase A"
PB = "seams made-up passphrase B"
VALUE = "SEAMVALUE-QQ-7731"
SIGNERS = {"a": ec.generate_private_key(ec.SECP384R1()), "b": ec.generate_private_key(ec.SECP384R1())}
F4_COLUMNS = ("redacted", "commitment_salt", "meta_commitment", "locator_commitment", "value_commitment")


@pytest.fixture(autouse=True)
def _backend(request, monkeypatch):
    """Plain sqlite3 files (the keyed plaintext fallback) so a test can edit them; a test with
    ``cipher`` in its name uses real SQLCipher and is skipped where that module is absent."""
    for name in ("KIBISIS_PASSPHRASE", "KIBISIS_PASSPHRASE_FILE", "KIBISIS_VERIFICATION_QUORUM", "KIBISIS_REQUIRE_FIPS"):
        monkeypatch.delenv(name, raising=False)
    if "cipher" in request.node.name:
        pytest.importorskip("sqlcipher3")
    else:
        monkeypatch.setattr(vault_module, "sqlcipher3", sqlite3)
        monkeypatch.setattr(vault_module, "_sqlcipher_available", lambda: False)
        monkeypatch.setenv("KIBISIS_ALLOW_PLAINTEXT", "1")
    logger = logging.getLogger("kibisis")
    level = logger.level
    logger.setLevel(logging.ERROR)
    yield
    logger.setLevel(level)


# --------------------------------------------------------------------------------------------- helpers


def _open(path, passphrase=PASS, **kw):
    if passphrase is None:
        return SQLiteMemoryVault(str(path), allow_plaintext=True, auto_gate=False, **kw)
    return SQLiteMemoryVault(str(path), passphrase=passphrase, auto_gate=False, **kw)


def _edit(path, *statements):
    conn = sqlite3.connect(str(path))
    try:
        for st in statements:
            if isinstance(st, tuple):
                conn.execute(st[0], st[1])
            else:
                conn.execute(st)
        conn.commit()
    finally:
        conn.close()


def _copy(src, dst):
    shutil.copy(src, dst)
    for suffix in ("-wal", "-shm"):
        if Path(str(src) + suffix).exists():
            shutil.copy(str(src) + suffix, str(dst) + suffix)
    return dst


def _file_bytes(path):
    return {s: Path(str(path) + s).read_bytes() for s in ("", "-wal") if Path(str(path) + s).exists()}


def _journal(v, where="1=1"):
    """(sequence, action, category, key, redacted, metadata dict) per journal row."""
    return [
        (r[0], r[1], r[2], r[3], r[4], json.loads(r[5] or "{}"))
        for r in v._conn.execute(
            f"SELECT sequence, action, category, key, redacted, metadata_json FROM audit_journal WHERE {where} "
            "ORDER BY sequence")
    ]


def _clear_cells_holding(v, text):
    """Every text cell of every table of the open vault that holds ``text`` (case-folded)."""
    hits = []
    for table in [r[0] for r in v._conn.execute("SELECT name FROM sqlite_master WHERE type='table'")]:
        try:
            rows = v._conn.execute(f'SELECT * FROM "{table}"').fetchall()
        except sqlite3.Error:
            continue
        for row in rows:
            for cell in tuple(row):
                if isinstance(cell, str) and text.casefold() in cell.casefold():
                    hits.append((table, cell[:60]))
    return hits


def _pem_private(key):
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())


def _pem_public(key):
    return key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)


def _legacy_vault(path, passphrase=PASS, fmt=3, n=3):
    """A vault whose n journal rows are in the pre-format-4 layout, as an upgraded vault holds them."""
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


def _cosigned_vault(path):
    """A keyed vault with one legacy row redacted and co-signed by signer ``a`` (so the pin is stored).
    Returns (the meta MAC over the legacy key set only, the payload the redaction record signs)."""
    v = _legacy_vault(path)
    v.redact_journal_rows(incident_id="INC-L", author_id="op-1", sequences=[2],
                          redaction_signing_key=_pem_private(SIGNERS["a"]))
    assert v._redaction_pin() == A._redaction_pubkey_pin(_pem_public(SIGNERS["a"]))
    # What a release from before the full key set stored as meta_mac: it stays valid for as long as the
    # six legacy values (salt, key check, formats, floor, anchored flag) do, which is for good.
    legacy_mac = vault_meta_mac(v._signing_key, v._meta_mac_fields(), VAULT_META_BOUND_KEYS_V1)
    rec = dict(v._conn.execute("SELECT * FROM audit_redactions").fetchone())
    row = dict(v._conn.execute("SELECT * FROM audit_journal WHERE sequence = 2").fetchone())
    v.close()
    payload = A._redaction_payload_v2(
        2, int(rec["original_format"]), str(rec["original_event_hash"]), str(rec["incident_id"]), rec.get("author_id"),
        row_action=row["action"], row_scope=row["scope"], row_timestamp=row["timestamp"],
        row_author_id=row["author_id"], redacted_at=rec["redacted_at"])
    return legacy_mac, payload


def _pair(tmp_path, pa=PA, pb=PB):
    """Two vaults that have merged once: each holds a baseline of the other."""
    va = _open(tmp_path / "a.sqlite", pa)
    va.remember("doc", "seed", "seed text", origin="user", author_id="op")
    va.remember("doc", "k", "base text", origin="user", author_id="op")
    va.export_snapshot(tmp_path / "s0.json", scope="*")
    vb = _open(tmp_path / "b.sqlite", pb)
    vb.import_snapshot(tmp_path / "s0.json")
    merge_vaults(va, vb, author_id="op", origin="user")
    return va, vb


def _conflicted(tmp_path, key="k", a_text="local text on a", b_text="peer text on b", **kw):
    """``_pair`` plus one open edit/edit conflict on ('doc', key) in both vaults."""
    va, vb = _pair(tmp_path, **kw)
    if key != "k":
        va.remember("doc", key, "base for " + key, origin="user", author_id="op")
        merge_vaults(va, vb, author_id="op", origin="user")
    va.remember("doc", key, a_text, origin="user", author_id="op")
    vb.remember("doc", key, b_text, origin="user", author_id="op")
    merge_vaults(va, vb, author_id="op", origin="user")
    assert len(va.list_merge_conflicts()) == 1 and len(vb.list_merge_conflicts()) == 1
    return va, vb


# ======================================================================================================
# Item 1: vault_meta.redaction_pubkey_pin against the vault_meta rules
# ======================================================================================================

PIN_EDITS = {
    "deleted": "DELETE FROM vault_meta WHERE key='redaction_pubkey_pin'",
    "stored as a BLOB": "UPDATE vault_meta SET value = CAST(value AS BLOB) WHERE key='redaction_pubkey_pin'",
    "emptied": "UPDATE vault_meta SET value = '' WHERE key='redaction_pubkey_pin'",
    "an integer": "UPDATE vault_meta SET value = 0 WHERE key='redaction_pubkey_pin'",
    "trailing space": "UPDATE vault_meta SET value = value || ' ' WHERE key='redaction_pubkey_pin'",
    "key part cut": "UPDATE vault_meta SET value = substr(value, 1, instr(value, ':') + 70) WHERE key='redaction_pubkey_pin'",
}


@pytest.mark.parametrize("read_only", [True, False])
@pytest.mark.parametrize("edit", sorted(PIN_EDITS))
def test_pass_item1_full_mac_binds_the_pin_value_and_type(tmp_path, edit, read_only):
    """PASS (item 1), and the control for S2-01: under the full-set meta MAC the pin row cannot be deleted,
    emptied, re-typed (BLOB, integer) or changed by one character: the open is refused, read-only or not."""
    p = tmp_path / "v.sqlite"
    _cosigned_vault(p)
    _edit(p, PIN_EDITS[edit])
    with pytest.raises(VaultIntegrityError):
        _open(p, read_only=read_only)


@pytest.mark.parametrize("stray", ["REDACTION_PUBKEY_PIN", "redaction_pubkey_pin "])
def test_pass_item1_a_stray_variant_of_the_pin_key_is_reported_and_not_read(tmp_path, stray):
    """PASS (item 1): a second row under a look-alike key (other case, trailing space) holding another
    signer's pin is listed in ``vault_meta_stray_keys``, is never read as the pin, and the co-signing rule
    stays in force."""
    p = tmp_path / "v.sqlite"
    _cosigned_vault(p)
    pin_a = A._redaction_pubkey_pin(_pem_public(SIGNERS["a"]))
    pin_b = A._redaction_pubkey_pin(_pem_public(SIGNERS["b"]))
    _edit(p, ("INSERT INTO vault_meta(key, value) VALUES(?, ?)", (stray, pin_b)))
    v = _open(p)
    assert v.vault_meta_stray_keys, "the look-alike row is not reported"
    assert v._redaction_pin() == pin_a
    assert v.verify_audit_chain(), v.last_chain_error
    with pytest.raises(ValueError, match="co-signs"):
        v.redact_journal_rows(incident_id="INC-M", author_id="op-1", sequences=[3])


def test_pass_item1_rekey_keeps_the_pin_cipher(tmp_path):
    """PASS (item 1), on a real SQLCipher file: ``rekey`` keeps the pin, the journal verifies under the new
    passphrase, the co-signing rule still holds and the old passphrase no longer opens the file."""
    p = tmp_path / "c.sqlite"
    _cosigned_vault(p)
    v = _open(p)
    pin = v._redaction_pin()
    assert pin
    v.rekey(PASS2, author_id="op-1", origin="user")
    assert v._redaction_pin() == pin and v.verify_audit_chain(), v.last_chain_error
    v.close()
    v = _open(p, PASS2)
    assert v._redaction_pin() == pin and v.verify_audit_chain(), v.last_chain_error
    with pytest.raises(ValueError, match="co-signs"):
        v.redact_journal_rows(incident_id="INC-M", author_id="op-1", sequences=[3])
    v.close()
    with pytest.raises(Exception):
        _open(p, PASS)


def test_control_s2_01_the_cosigning_rule_holds_on_an_untouched_vault(tmp_path):
    """Control for S2-01: with the file as kibisis wrote it, a further legacy redaction without the pinned
    signing key is refused, one with the key is accepted, and the journal verifies."""
    p = tmp_path / "v.sqlite"
    _cosigned_vault(p)
    v = _open(p)
    with pytest.raises(ValueError, match="co-signs"):
        v.redact_journal_rows(incident_id="INC-M", author_id="op-1", sequences=[3])
    v.redact_journal_rows(incident_id="INC-M", author_id="op-1", sequences=[3],
                          redaction_signing_key=_pem_private(SIGNERS["a"]))
    assert v.verify_audit_chain(), v.last_chain_error


def test_finding_s2_01_a_legacy_mac_put_back_removes_the_cosigning_rule(tmp_path):
    """S2-01 (Medium). The pin row is deleted and the vault's old legacy-set meta MAC is put back (the
    legacy set never covered the pin). The writable open accepts that MAC, drops the unsigned quorum and
    vault_id, and signs the pin's ABSENCE into the full-set MAC: the next legacy redaction needs no key.
    Correct: the open is refused, or the co-signing rule still holds (the stored records carry
    signatures, so a pin existed). xfail(strict) while the defect exists (convention: module docstring)."""
    p = tmp_path / "v.sqlite"
    legacy_mac, _ = _cosigned_vault(p)
    _edit(p, "DELETE FROM vault_meta WHERE key='redaction_pubkey_pin'",
          ("UPDATE vault_meta SET value = ? WHERE key = 'meta_mac'", (legacy_mac,)))
    try:
        v = _open(p)
    except VaultIntegrityError:
        return
    with pytest.raises(ValueError):
        v.redact_journal_rows(incident_id="INC-M", author_id="op-1", sequences=[3])


@pytest.mark.parametrize("read_only", [True, False])
def test_finding_s2_01_a_legacy_mac_put_back_signs_in_another_signers_pin(tmp_path, read_only):
    """S2-01 (Medium). The pin is replaced by signer ``b``'s, the redaction record is re-signed by ``b``
    (its payload holds no secret; its HMAC is untouched) and the legacy-set MAC is put back. Both opens
    verify the journal against ``b``'s key, and the writable one signs ``b``'s pin into the full-set MAC,
    after which the real signer's key is refused. Correct: the open is refused, or verification fails, or
    the stored pin is not the planted one. xfail(strict) (convention: module docstring)."""
    p = tmp_path / "v.sqlite"
    legacy_mac, payload = _cosigned_vault(p)
    pin_b = A._redaction_pubkey_pin(_pem_public(SIGNERS["b"]))
    scheme, signature = A._sign_redaction_asymmetric(_pem_private(SIGNERS["b"]), payload)
    _edit(p, ("UPDATE vault_meta SET value = ? WHERE key = 'redaction_pubkey_pin'", (pin_b,)),
          ("UPDATE audit_redactions SET sig_scheme = ?, signature = ?", (scheme, signature)),
          ("UPDATE vault_meta SET value = ? WHERE key = 'meta_mac'", (legacy_mac,)))
    try:
        v = _open(p, read_only=read_only)
    except VaultIntegrityError:
        return
    assert not (v.verify_audit_chain() and v._redaction_pin() == pin_b)


def test_control_s2_02_adoption_without_a_planted_pin_leaves_none(tmp_path):
    """Control for S2-02: a file with no passphrase and no pin row is adopted with no pin, and a legacy
    row of it can then be redacted without any signing key."""
    p = tmp_path / "k.sqlite"
    _legacy_vault(p, passphrase=None).close()
    v = _open(p, PASS, adopt_keyless=True)
    assert v._redaction_pin() is None and v.verify_audit_chain(), v.last_chain_error
    v.redact_journal_rows(incident_id="INC-M", author_id="op-1", sequences=[1])
    assert v.verify_audit_chain(), v.last_chain_error


def test_finding_s2_02_adoption_signs_a_pin_nobody_signed(tmp_path):
    """S2-02 (Low). A file with no passphrase carries a ``redaction_pubkey_pin`` row (anyone who can write
    the file can put one there). Adoption drops the other unsigned policy rows (quorum, quorum floor,
    high-water mark) but keeps this one and signs it: from then on no legacy row can be redacted without a
    key the operator never had, and the ``migrate`` event does not mention it. Correct: the pin is dropped
    like the other unsigned policy rows, or at least the adoption record names it. xfail(strict)
    (convention: module docstring)."""
    p = tmp_path / "k.sqlite"
    _legacy_vault(p, passphrase=None).close()
    pin_b = A._redaction_pubkey_pin(_pem_public(SIGNERS["b"]))
    _edit(p, ("INSERT OR REPLACE INTO vault_meta(key, value) VALUES('redaction_pubkey_pin', ?)", (pin_b,)))
    v = _open(p, PASS, adopt_keyless=True)
    migrate = _journal(v, "action = 'migrate'")[-1][5]
    assert v._redaction_pin() is None or any("redaction" in str(k) for k in migrate)


def _keyless_vault(path, legacy, redact):
    """A vault with no passphrase and three journal rows (format 3 when ``legacy``), row 2 redacted on
    request. Closed on return."""
    if legacy:
        v = _legacy_vault(path, passphrase=None)
    else:
        v = _open(path, None)
        for i in range(1, 4):
            v.remember("cat", f"key_{i}", f"value {i}", origin="user", author_id="op-1")
    if redact:
        v.redact_journal_rows(incident_id="INC-K", author_id="op-1", sequences=[2])
    assert v.verify_audit_chain(), v.last_chain_error
    v.close()


@pytest.mark.parametrize("legacy", [False, True])
def test_control_s2_08_a_keyless_vault_without_a_redacted_row_is_adopted(tmp_path, legacy):
    """Control for S2-08: the same file with no redacted row is adopted under a passphrase and verifies; and
    the file with the redacted row still opens and verifies without a passphrase."""
    p = tmp_path / "k.sqlite"
    _keyless_vault(p, legacy, redact=False)
    v = _open(p, PASS, adopt_keyless=True)
    assert v.verify_audit_chain(), v.last_chain_error
    v.close()
    q = tmp_path / "r.sqlite"
    _keyless_vault(q, legacy, redact=True)
    v = _open(q, None)
    assert v.verify_audit_chain(), v.last_chain_error


@pytest.mark.parametrize("legacy", [False, True])
def test_finding_s2_08_a_keyless_vault_with_a_redacted_row_cannot_be_adopted(tmp_path, legacy):
    """S2-08 (Medium). A vault used without a passphrase has one redacted journal row (``redact_journal_rows``
    works there). Giving it a passphrase (``adopt_keyless=True``) is refused, every time: the adoption
    rewrites each journal row under the new key from its clear fields, and a redacted row has none (format
    4: new salt and commitments of blanks; older formats: a new event hash the ``audit_redactions`` record
    does not match). Correct: the adoption succeeds and the journal verifies with the row still redacted.
    xfail(strict) while the defect exists (convention: module docstring)."""
    p = tmp_path / "k.sqlite"
    _keyless_vault(p, legacy, redact=True)
    v = _open(p, PASS, adopt_keyless=True)
    assert v.verify_audit_chain(), v.last_chain_error
    assert [r[0] for r in _journal(v, "redacted = 1")] == [2]


# ======================================================================================================
# Item 2: JOURNAL_PROTECTED_ACTIONS against the journal actions of the merge code
# ======================================================================================================


def test_pass_item2_protected_merge_rows_refuse_redaction_and_hold_no_entry_names(tmp_path):
    """PASS (item 2): ``vault_merge`` and ``merge_peer_reset`` rows are refused by ``redact_journal_rows``
    and their clear fields hold only vault ids, hashes, counts and conflict ids (no entry name or text)."""
    va, vb = _conflicted(tmp_path, key="acct-" + VALUE)
    va.reset_merge_peer(vb.vault_id, author_id="op")
    rows = _journal(va, "action IN ('vault_merge', 'merge_peer_reset')")
    assert {r[1] for r in rows} == {"vault_merge", "merge_peer_reset"}
    for seq, action, category, key, redacted, meta in rows:
        assert category == "_merge" and key == vb.vault_id and not redacted
        assert VALUE not in json.dumps(meta) and "acct-" not in json.dumps(meta)
        with pytest.raises(ValueError, match="never redacted"):
            va.redact_journal_rows(incident_id="INC", author_id="op", sequences=[seq])
    assert va.verify_audit_chain(), va.last_chain_error


def test_pass_item2_redacting_resolved_and_apply_rows_keeps_listing_and_merging(tmp_path):
    """PASS (item 2): ``merge_apply`` and ``merge_conflict_resolved`` rows (not protected: they name an
    entry) can be redacted; the conflict list, the peer's cursor check and the next merge are unaffected."""
    va, vb = _conflicted(tmp_path)
    vb.remember("doc", "fresh", "fresh text from b", origin="user", author_id="op")
    merge_vaults(va, vb, author_id="op", origin="user")
    [conflict] = va.list_merge_conflicts()
    va.resolve_merge_conflict(conflict["conflict_id"], decision="keep_local", author_id="op")
    seqs = [r[0] for r in _journal(va, "action IN ('merge_apply', 'merge_conflict_resolved')")]
    assert len(seqs) >= 2
    va.redact_journal_rows(incident_id="INC", author_id="op", sequences=seqs)
    assert va.verify_audit_chain(), va.last_chain_error
    assert va.list_merge_conflicts() == []
    assert [c["status"] for c in va.list_merge_conflicts(status=None)] == ["resolved"]
    merge_vaults(va, vb, author_id="op", origin="user")
    merge_vaults(vb, va, author_id="op", origin="user")
    assert va.verify_audit_chain() and vb.verify_audit_chain()


def _purge_closed_conflict(tmp_path):
    """A conflict that a spill purge closed: its only way out of the journal's open set is the one
    ``merge_conflict_closed`` row. Returns (vault a, vault b, that row's sequence)."""
    va, vb = _conflicted(tmp_path, b_text=VALUE)
    va.spill_purge(incident_id="INC-4", author_id="op", values=[VALUE], origin="user")
    closed = _journal(va, "action = 'merge_conflict_closed'")
    assert len(closed) == 1
    return va, vb, closed[0][0]


def test_control_s2_03_the_closed_conflict_lists_and_a_vault_merge_row_is_refused(tmp_path):
    """Control for S2-03: before any redaction the purged conflict lists as closed with no open one, and
    redacting the ``vault_merge`` row the same check reads is refused."""
    va, _vb, _seq = _purge_closed_conflict(tmp_path)
    assert va.list_merge_conflicts() == []
    assert [c["status"] for c in va.list_merge_conflicts(status=None)] == ["purged"]
    merge_seq = _journal(va, "action = 'vault_merge'")[-1][0]
    with pytest.raises(ValueError, match="never redacted"):
        va.redact_journal_rows(incident_id="INC", author_id="op", sequences=[merge_seq])


def test_finding_s2_03_redacting_a_merge_conflict_closed_row_breaks_the_conflict_list(tmp_path):
    """S2-03 (Medium). ``merge_conflict_closed`` is the row ``_journaled_open_conflicts`` relies on to take
    a conflict out of the open set (its docstring: "it never has to be redacted"), but it is not in
    ``JOURNAL_PROTECTED_ACTIONS``: ``redact_journal_rows`` blanks it, the journal still verifies, and
    ``list_merge_conflicts`` then raises VaultIntegrityError ("changed outside kibisis") until a merge with
    that peer records the conflict as lost. Correct: the redaction is refused, as for ``vault_merge``, or
    the list keeps working. xfail(strict) (convention: module docstring)."""
    va, _vb, seq = _purge_closed_conflict(tmp_path)
    try:
        va.redact_journal_rows(incident_id="INC", author_id="op", sequences=[seq])
    except ValueError:
        return
    assert va.verify_audit_chain(), va.last_chain_error
    assert va.list_merge_conflicts() == []


# ======================================================================================================
# Item 3: spill_purge against merge records
# ======================================================================================================


def _baseline_text(v, peer_id):
    row = v._conn.execute("SELECT baseline_envelope_json FROM merge_peers WHERE peer_vault_id = ?", (peer_id,)).fetchone()
    if row is None:
        return ""
    return json.dumps(v._open_merge_blob(f"baseline:{peer_id}", row[0]), default=str)


def _exported(v, path):
    v.export_snapshot(path, scope="*")
    return Path(path).read_text(encoding="utf-8")


def test_pass_item3_a_purged_value_does_not_come_back_through_merge_records(tmp_path):
    """PASS (item 3): the value sits in the sealed baseline, in an open conflict's peer snapshot and in an
    entry. After ``spill_purge`` on one side it is gone from the baseline, the conflict is closed with no
    snapshots, ``take_peer`` is refused, and two further merges bring it back into neither vault."""
    va, vb = _pair(tmp_path)
    va.remember("doc", "sec", "shared text " + VALUE, origin="user", author_id="op")
    merge_vaults(va, vb, author_id="op", origin="user")
    va.remember("doc", "k", "local text on a", origin="user", author_id="op")
    vb.remember("doc", "k", "peer text " + VALUE, origin="user", author_id="op")
    merge_vaults(va, vb, author_id="op", origin="user")
    bid = vb.vault_id
    [conflict] = va.list_merge_conflicts()
    assert VALUE in _baseline_text(va, bid) and VALUE in json.dumps(conflict, default=str)  # fixture holds it

    record = va.spill_purge(incident_id="INC-3", author_id="op", pattern=VALUE, origin="user")
    assert record["after_check"]["other_tables"] == 0 and record["after_check"]["journal"] == 0
    assert VALUE not in _baseline_text(va, bid)
    assert va.list_merge_conflicts() == []
    closed = va.list_merge_conflicts(status=None)
    assert [c["status"] for c in closed] == ["purged"] and VALUE not in json.dumps(closed, default=str)
    with pytest.raises(Exception):
        va.resolve_merge_conflict(conflict["conflict_id"], decision="take_peer", author_id="op")
    assert _clear_cells_holding(va, VALUE) == []

    for i in range(2):
        merge_vaults(va, vb, author_id="op", origin="user")
        assert VALUE not in _exported(va, tmp_path / f"a{i}.json")
        assert VALUE not in _exported(vb, tmp_path / f"b{i}.json")
        assert VALUE not in _baseline_text(va, bid) and VALUE not in _baseline_text(vb, va.vault_id)
        assert VALUE not in json.dumps(va.list_merge_conflicts(status=None), default=str)
        assert VALUE not in json.dumps(vb.list_merge_conflicts(status=None), default=str)
    assert _clear_cells_holding(va, VALUE) == [] and _clear_cells_holding(vb, VALUE) == []
    assert va.verify_audit_chain() and vb.verify_audit_chain()


def test_pass_item3_journal_protected_rows_counts_the_row_left_clear(tmp_path):
    """PASS (item 3): a ``tombstone`` row (protected) names an entry whose key holds the value. The purge
    leaves that row clear and says so: ``journal_protected_rows`` is 1 in the journaled record, the
    after-check counts 1 journal cell and does not pass."""
    key = "acct-" + VALUE
    va, vb = _pair(tmp_path)
    va.remember("doc", key, "base for it", origin="user", author_id="op")
    merge_vaults(va, vb, author_id="op", origin="user")
    va.tombstone("doc", key, reason="revocation", author_id="op", origin="user")
    record = va.spill_purge(incident_id="INC-5", author_id="op", pattern=VALUE, origin="user")
    event = _journal(va, "action = 'spill_purge'")[-1][5]
    left = [r for r in _journal(va) if VALUE in r[3]]
    assert [r[1] for r in left] == ["tombstone"]
    assert event["journal_protected_rows"] == 1
    assert record["after_check"]["journal"] == 1 and record["after_check"]["passed"] is False


def test_pass_item2_a_tombstone_row_written_by_a_merge_is_counted_when_left_clear(tmp_path):
    """PASS (items 2 and 3): the one protected action the merge code writes with an entry name in it is
    ``tombstone`` (a tombstone carried from the peer: category and key are the entry's). A purge on the
    receiving vault of a value that is part of that key leaves the row clear, as documented, and reports
    it: ``journal_protected_rows`` is 1 and the after-check does not pass."""
    key = "acct-" + VALUE
    va, vb = _pair(tmp_path)
    va.remember("doc", key, "base for it", origin="user", author_id="op")
    merge_vaults(va, vb, author_id="op", origin="user")
    va.tombstone("doc", key, reason="revocation", author_id="op", origin="user")
    merge_vaults(va, vb, author_id="op", origin="user")
    carried = [r for r in _journal(vb, "action = 'tombstone'") if r[5].get("merged_from_vault_id") == va.vault_id]
    assert len(carried) == 1 and carried[0][3] == key
    record = vb.spill_purge(incident_id="INC-7", author_id="op", pattern=VALUE, origin="user")
    event = _journal(vb, "action = 'spill_purge'")[-1][5]
    assert [r[1] for r in _journal(vb) if VALUE in r[3]] == ["tombstone"]
    assert event["journal_protected_rows"] == 1
    assert record["after_check"]["journal"] == 1 and record["after_check"]["passed"] is False


def test_control_s2_04_a_value_held_only_in_conflict_text_is_cleared(tmp_path):
    """Control for S2-04: when the value is in the conflict's entry text only, the purge leaves no clear
    cell holding it and the after-check counts none outside the journal."""
    va, _vb = _conflicted(tmp_path, b_text="peer text " + VALUE)
    record = va.spill_purge(incident_id="INC-6", author_id="op", pattern=VALUE, origin="user")
    assert _clear_cells_holding(va, VALUE) == []
    assert record["after_check"]["other_tables"] == 0


def test_finding_s2_04_a_purged_key_name_stays_in_the_closed_conflict_record(tmp_path):
    """S2-04 (Medium). The value is part of the KEY of an entry that has an open conflict. The purge deletes
    the entry, redacts its journal rows, closes the conflict and clears its snapshots, but leaves
    ``merge_conflicts.key`` as it was: the name stays in the file in clear and
    ``list_merge_conflicts(status=None)`` returns it. The after-check counts the cell (it fails), but no
    call removes it. Correct: nothing the purge matched is left in the conflict record. xfail(strict)
    (convention: module docstring)."""
    va, _vb = _conflicted(tmp_path, key="acct-" + VALUE)
    record = va.spill_purge(incident_id="INC-6", author_id="op", pattern=VALUE, origin="user")
    assert [c["status"] for c in va.list_merge_conflicts(status=None)] == ["purged"]
    assert VALUE not in json.dumps(va.list_merge_conflicts(status=None), default=str)
    assert _clear_cells_holding(va, VALUE) == []
    assert record["after_check"]["other_tables"] == 0


# ======================================================================================================
# Item 4: merge records dropped at adoption against the conflict/journal reconciliation
# ======================================================================================================


def _adopted_after_conflict(tmp_path):
    """Vault a had no passphrase while it merged with b and got an open conflict; it is then adopted."""
    va, vb = _conflicted(tmp_path, pa=None, pb=PB)
    aid = va.vault_id
    [conflict] = va.list_merge_conflicts()
    held = (va._conn.execute("SELECT count(*) FROM merge_conflicts").fetchone()[0],
            va._conn.execute("SELECT count(*) FROM merge_peers").fetchone()[0])
    before = len(_journal(va))
    va.close()
    adopted = _open(tmp_path / "a.sqlite", PA, adopt_keyless=True)
    return adopted, vb, aid, conflict["conflict_id"], held, before


def test_pass_item4_every_dropped_merge_record_is_journaled_and_merging_resumes(tmp_path):
    """PASS (item 4), and the control for S2-05: after adoption the conflict is listed as closed (purged)
    with a ``merge_conflict_closed`` row, the baseline is gone with a ``merge_peer_reset`` row, the open
    list is empty and the journal verifies; the vault keeps its id. The peer refuses the adopted journal
    (its rows were re-keyed) with a message naming ``reset_merge_peer`` and changes nothing; after that
    reset the two merge again, hold the differences as conflicts, and both journals verify."""
    k, vb, aid, cid, held, before = _adopted_after_conflict(tmp_path)
    assert held == (1, 1)
    assert k.vault_id == aid and k.verify_audit_chain(), k.last_chain_error
    new = [r for r in _journal(k) if r[0] > before]
    assert [(r[1], r[3]) for r in new if r[1].startswith("merge_")] == [
        ("merge_conflict_closed", cid), ("merge_peer_reset", vb.vault_id)]
    assert k.list_merge_conflicts() == []
    assert [(c["conflict_id"], c["status"]) for c in k.list_merge_conflicts(status=None)] == [(cid, "purged")]
    assert k._conn.execute("SELECT count(*) FROM merge_peers").fetchone()[0] == 0

    rows_k, rows_b = len(_journal(k)), len(_journal(vb))
    with pytest.raises(ValueError, match="reset_merge_peer"):
        merge_vaults(k, vb, author_id="op", origin="user")
    assert (len(_journal(k)), len(_journal(vb))) == (rows_k, rows_b)
    assert k.merge_from(vb, author_id="op", origin="user", dry_run=True)["conflicts_opened"] >= 1

    vb.reset_merge_peer(aid, author_id="op")
    rep_k, _rep_b = merge_vaults(k, vb, author_id="op", origin="user")
    assert rep_k["conflict_records_lost"] == 0 and rep_k["conflict_records_unjournaled"] == 0
    assert {c["key"] for c in k.list_merge_conflicts()} == {c["key"] for c in vb.list_merge_conflicts()} >= {"k"}
    assert [r["applied_count"] for r in merge_vaults(k, vb, author_id="op", origin="user")] == [0, 0]
    assert k.verify_audit_chain() and vb.verify_audit_chain()


def test_finding_s2_05_the_adoption_record_counts_snapshots_not_merge_records(tmp_path):
    """S2-05 (Informational). The vault held two merge records (one conflict, one baseline) and two are
    journaled as dropped, but ``merge_records_dropped_from_keyless_vault`` in the ``migrate`` event is 4:
    ``_drop_unsealed_merge_records`` adds one per unsealed snapshot of a conflict (local, peer, base).
    Correct: the number of records that went, as its docstring says. xfail(strict) (convention: module
    docstring)."""
    k, _vb, _aid, _cid, held, _before = _adopted_after_conflict(tmp_path)
    migrate = _journal(k, "action = 'migrate'")[-1][5]
    assert migrate["merge_records_dropped_from_keyless_vault"] == sum(held)


# ======================================================================================================
# Item 5: the read-only helpers for files that lack format 4 columns or merge tables
# ======================================================================================================

ITEM5_EDITS = {f"drop column {c}": [f"ALTER TABLE audit_journal DROP COLUMN {c}"] for c in F4_COLUMNS}
ITEM5_EDITS.update({
    "drop every format 4 column": [f"ALTER TABLE audit_journal DROP COLUMN {c}" for c in F4_COLUMNS],
    "drop audit_redactions": ["DROP TABLE audit_redactions"],
    "drop merge_conflicts": ["DROP TABLE merge_conflicts"],
    "drop merge_peers": ["DROP TABLE merge_peers"],
    "drop both merge tables": ["DROP TABLE merge_conflicts", "DROP TABLE merge_peers"],
    "drop column format": ["ALTER TABLE audit_journal DROP COLUMN format"],
    "drop audit_head": ["DROP TABLE audit_head"],
})


def _reports(path, read_only):
    """(journal reported as verifying, number of open conflicts reported or None when the call raised)."""
    try:
        v = _open(path, PA, read_only=read_only)
    except Exception:  # noqa: BLE001 - a refused open reports nothing
        return False, None
    try:
        verifies = v.verify_audit_chain() is True
    except Exception:  # noqa: BLE001
        verifies = False
    try:
        open_conflicts = len(v.list_merge_conflicts())
    except Exception:  # noqa: BLE001
        open_conflicts = None
    v.close()
    return verifies, open_conflicts


@pytest.mark.parametrize("edit", sorted(ITEM5_EDITS))
def test_pass_item5_a_read_only_open_is_never_cleaner_than_a_writable_one(tmp_path, edit):
    """PASS (item 5): a current file (format 4 rows, one redacted row, one open conflict) loses a column or
    a table. Whenever the writable open of a copy does not report a verifying journal, the read-only open
    does not either, and the read-only open never reports "no open conflicts" (it reports the one, or
    raises). The file the read-only open looked at is byte-identical afterwards."""
    va, vb = _conflicted(tmp_path)
    va.redact_journal_rows(incident_id="INC", author_id="op", sequences=[1])
    assert va.verify_audit_chain() and len(va.list_merge_conflicts()) == 1
    va._conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    va.close()
    vb.close()
    ro, rw = _copy(tmp_path / "a.sqlite", tmp_path / "ro.sqlite"), _copy(tmp_path / "a.sqlite", tmp_path / "rw.sqlite")
    assert _reports(tmp_path / "a.sqlite", True) == (True, 1)  # the unedited file, read-only
    for path in (ro, rw):
        _edit(path, *ITEM5_EDITS[edit])
    before = Path(ro).read_bytes()
    ro_verifies, ro_open = _reports(ro, True)
    assert Path(ro).read_bytes() == before
    wal = Path(str(ro) + "-wal")
    assert not wal.exists() or wal.read_bytes() == b""  # sqlite leaves an empty sidecar; nothing is in it
    rw_verifies, _rw_open = _reports(rw, False)
    assert not (ro_verifies and not rw_verifies)
    assert ro_open in (None, 1)


def test_pass_item5_a_missing_redaction_table_does_not_excuse_a_legacy_redacted_row(tmp_path):
    """PASS (item 5): a file with a redacted format 3 row loses ``audit_redactions`` (a read-only open reads
    a missing table as empty). Neither the read-only open nor the writable open of a copy reports a
    verifying journal."""
    p = tmp_path / "v.sqlite"
    _cosigned_vault(p)
    v = _open(p)
    v._conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    v.close()
    ro, rw = _copy(p, tmp_path / "ro.sqlite"), _copy(p, tmp_path / "rw.sqlite")
    for path in (ro, rw):
        _edit(path, "DROP TABLE audit_redactions")
    before = Path(ro).read_bytes()
    for path, read_only in ((ro, True), (rw, False)):
        try:
            v = _open(path, read_only=read_only)
        except VaultIntegrityError:
            continue
        assert v.verify_audit_chain() is False and "redact" in (v.last_chain_error or "")
        v.close()
    assert Path(ro).read_bytes() == before


# ======================================================================================================
# Item 6: the Python and the Rust journal verifier (helpers copied from test_review_n2_verifier_parity.py)
# ======================================================================================================

KEY = bytes(range(32))  # throwaway test key
GENESIS = "0" * 64
T0 = 1765000000


def _salt(i):
    return hashlib.sha256(b"seams salt %d" % i).hexdigest()


def v4row(seq, prev, action="put", category="cat", key="k", scope="default", value_sha256=None, author="op",
          meta_text='{"version":1}'):
    s = _salt(seq)
    value_sha256 = hashlib.sha256(b"v%d" % seq).hexdigest() if value_sha256 is None else value_sha256
    loc = N.locator_commitment_v4(s, scope, category, key)
    val = N.value_commitment_v4(s, value_sha256)
    met = N.meta_commitment_v4(s, meta_text)
    ts = float(T0 + seq)
    eh = N.event_hash_v4(seq, ts, action, scope, loc, val, prev, author, met)
    return dict(sequence=seq, timestamp=ts, action=action, category=category, key=key, scope=scope,
                value_sha256=value_sha256, prev_hash=prev, event_hash=eh, author_id=author, metadata_json=meta_text,
                format=4, commitment_salt=s, locator_commitment=loc, value_commitment=val, meta_commitment=met,
                redacted=0)


def with_meta(text):
    return lambda seq, prev: v4row(seq, prev, meta_text=text)


def oldrow(fmt):
    def make(seq, prev, meta_text='{"version":1}'):
        value_sha256 = hashlib.sha256(b"v%d" % seq).hexdigest()
        ts = float(T0 + seq)
        eh = _event_hash(seq, ts, "put", "cat", "k", "default", value_sha256, prev, "op", json.loads(meta_text), fmt=fmt)
        return dict(sequence=seq, timestamp=ts, action="put", category="cat", key="k", scope="default",
                    value_sha256=value_sha256, prev_hash=prev, event_hash=eh, author_id="op", metadata_json=meta_text,
                    format=fmt, commitment_salt=None, locator_commitment=None, value_commitment=None,
                    meta_commitment=None, redacted=0)
    return make


def redaction_event(meta=None, text=None):
    if text is None:
        text = json.dumps(meta, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return lambda s, p: v4row(s, p, action="journal_redaction", category="_redaction", key="INC", scope="_audit",
                              value_sha256="", meta_text=text)


def chain(makers):
    rows, prev = [], GENESIS
    for i, make in enumerate(makers, 1):
        row = make(i, prev)
        rows.append(row)
        prev = row["event_hash"]
    return rows


def blank(row):
    """What a redaction (or a writer to the file) does to a row."""
    row.update(category="", key="", value_sha256="", metadata_json="{}", commitment_salt=None, redacted=1)
    return row


def head_of(rows):
    last = rows[-1]
    return dict(sequence=last["sequence"], event_hash=last["event_hash"],
                mac=N.head_mac_v1(KEY, last["sequence"], last["event_hash"]))


def native_accepts(rows):
    """True/False, or the exception the binding raised."""
    try:
        return N.verify_chain(rows, head_of(rows), KEY, True) is None
    except Exception as exc:  # noqa: BLE001 - the kind of failure is what is reported
        return exc


def python_accepts(rows, floor=3, redactions=None):
    """As ``verify_audit_chain`` feeds the rows: the stored text is parsed, then given beside the row."""
    try:
        verifier = A.ChainVerifier(KEY, format_floor=floor, head_required=True, redactions=redactions)
        for r in rows:
            try:
                metadata = json.loads(r["metadata_json"])
                if not isinstance(metadata, dict):
                    raise ValueError("metadata is not a JSON object")
            except (TypeError, ValueError):
                return False
            ev = AuditEvent(
                sequence=r["sequence"], timestamp=r["timestamp"], action=r["action"], category=r["category"],
                key=r["key"], scope=r["scope"], value_sha256=r["value_sha256"], prev_hash=r["prev_hash"],
                event_hash=r["event_hash"], author_id=r["author_id"], metadata=metadata, format=r["format"],
                commitment_salt=r["commitment_salt"], locator_commitment=r["locator_commitment"],
                value_commitment=r["value_commitment"], meta_commitment=r["meta_commitment"],
                redacted=bool(r["redacted"]),
            )
            if not verifier.feed(ev, metadata_text=r["metadata_json"]):
                return False
        return bool(verifier.finish(head_of(rows)))
    except Exception as exc:  # noqa: BLE001
        return exc


def covered_journal(meta=None, text=None):
    """Row 1 redacted, row 2 clear, row 3 the event that should cover row 1."""
    if meta is None and text is None:
        meta = {"cause": "manual_redaction", "incident_id": "INC", "legacy_sequences": [], "redacted_sequences": [1]}
    rows = chain([v4row, v4row, redaction_event(meta, text)])
    blank(rows[0])
    return rows


def _legacy_redacted_journal():
    """Format 3 row 1 redacted with a valid audit_redactions record, named by a later journal_redaction."""
    rows = chain([oldrow(3), oldrow(3), v4row, redaction_event(
        {"cause": "manual_redaction", "incident_id": "INC", "legacy_sequences": [1], "redacted_sequences": []})])
    original = rows[0]["event_hash"]
    rows[0].update(category="", key="", value_sha256="", metadata_json="{}", redacted=1)
    redacted_at = float(T0 + 50)
    payload = A._redaction_payload_v2(1, 3, original, "INC", "op", row_action="put", row_scope="default",
                                      row_timestamp=rows[0]["timestamp"], row_author_id="op", redacted_at=redacted_at)
    record = {"sequence": 1, "original_format": 3, "original_event_hash": original, "incident_id": "INC",
              "author_id": "op", "redacted_at": redacted_at, "hmac_mac": A._redaction_mac_v2(KEY, payload),
              "sig_scheme": None, "signature": None}
    return rows, {1: record}


def _null_metadata(rows, index=0):
    rows[index]["metadata_json"] = None
    return rows


def _redacted_row_with_empty_commitments():
    def make(seq, prev):
        ts = float(T0 + seq)
        eh = N.event_hash_v4(seq, ts, "put", "default", "", "", prev, "op", "")
        return dict(sequence=seq, timestamp=ts, action="put", category="", key="", scope="default", value_sha256="",
                    prev_hash=prev, event_hash=eh, author_id="op", metadata_json="{}", format=4, commitment_salt=None,
                    locator_commitment="", value_commitment="", meta_commitment="", redacted=1)
    return chain([make, v4row, redaction_event({"redacted_sequences": [1]})])


_BIG = "9" * 5000
_DEEP = '{"a":' + "[" * 70 + "]" * 70 + ',"redacted_sequences":[1]}'

PARITY_GAPS = {
    # name: (journal builder, what the crate says, what Python says)
    "committed text with unsorted keys": (lambda: chain([with_meta('{"b":1,"a":2}'), v4row]), True, False),
    "committed text with a space": (lambda: chain([with_meta('{"a": 1}'), v4row]), True, False),
    "committed text with an escaped letter": (lambda: chain([with_meta('{"a":"\\u00e9"}'), v4row]), True, False),
    "committed text with a duplicate key": (lambda: chain([with_meta('{"a":1,"a":1}'), v4row]), True, False),
    "coverage list written with a space": (lambda: covered_journal(text='{"redacted_sequences": [1]}'), True, False),
    "an integer of 5000 digits": (lambda: chain([with_meta('{"a":' + _BIG + '}'), v4row]), True, False),
    "a 5000-digit integer in the coverage list": (
        lambda: covered_journal(text='{"redacted_sequences":[' + _BIG + ',1]}'), True, False),
    "70 nested arrays beside the coverage list": (lambda: covered_journal(text=_DEEP), False, True),
    "redacted row with NULL metadata": (lambda: _null_metadata(covered_journal()), True, False),
    "clear row with NULL metadata committed as {}": (
        lambda: _null_metadata(chain([with_meta("{}"), v4row])), True, False),
    "redacted row with empty-string commitments": (_redacted_row_with_empty_commitments, True, False),
}


def test_control_s2_06_the_verifiers_agree_on_sound_and_on_plainly_bad_journals():
    """Control for S2-06: both verifiers accept a clean journal, a covered redaction, canonical metadata
    with awkward content and a coverage list with repeats and a zero; both refuse an uncovered redaction
    and a row whose metadata was swapped after the commitment."""
    accepted = [
        chain([v4row, v4row]),
        covered_journal(),
        chain([with_meta('{"a":"\u00e9","b":[1,2.5,null,true],"c":{"d":"x"}}'), v4row]),
        covered_journal({"redacted_sequences": [1, 1]}),
        covered_journal({"redacted_sequences": [0, 1]}),
    ]
    for rows in accepted:
        assert native_accepts(rows) is True and python_accepts(rows) is True
    uncovered = covered_journal({"redacted_sequences": []})
    swapped = chain([v4row, v4row])
    swapped[0]["metadata_json"] = '{"version":2}'
    for rows in (uncovered, swapped):
        assert native_accepts(rows) is False and python_accepts(rows) is False


@pytest.mark.parametrize("name", sorted(PARITY_GAPS))
def test_control_s2_06_each_listed_difference_is_as_recorded(name):
    """Control for S2-06: each journal of the finding gets exactly the two verdicts the notes record, as
    verdicts (neither verifier raises)."""
    build, crate, python = PARITY_GAPS[name]
    assert native_accepts(build()) is crate
    assert python_accepts(build()) is python


@pytest.mark.xfail(strict=True, reason="S2-06")
@pytest.mark.parametrize("name", sorted(PARITY_GAPS))
def test_finding_s2_06_the_two_verifiers_decide_this_journal_differently(name):
    """S2-06 (Informational, parity; none is reachable without the signing key, or it fails on the strict
    side). After both verifiers were changed they still disagree on: (a) format 4 metadata text that was
    committed as stored but is not Python's canonical form (the crate checks the commitment only, Python
    also re-serialises); (b) an integer literal over 4300 digits (``json.loads`` refuses, the crate passes
    over it); (c) nesting deeper than the crate's JSON_MAX_DEPTH = 64 in a ``journal_redaction`` event (the
    crate reads no coverage, Python does); (d) ``metadata_json`` NULL (the crate takes None as empty, Python
    calls it unreadable); (e) empty-string commitments on a redacted row (the crate checks presence, Python
    truth). Correct: one verdict. xfail(strict) (convention: module docstring)."""
    build, _crate, _python = PARITY_GAPS[name]
    assert native_accepts(build()) is python_accepts(build())


def test_pass_item6_the_documented_limits_of_the_crate_verifier():
    """PASS (item 6): two differences are the crate's stated scope (src/journal.rs: "Supports format 3 and
    format 4 rows (including redacted format 4 rows ...)"): format 1 and 2 rows, and a redacted format 3 row
    backed by an audit_redactions record, verify in Python and are refused by the crate as unsupported."""
    for fmt in (1, 2):
        for rows in (chain([oldrow(fmt), oldrow(fmt)]), chain([oldrow(fmt), v4row])):
            assert python_accepts(rows, floor=1) is True and native_accepts(rows) is False
    assert python_accepts(chain([oldrow(3), v4row]), floor=1) is True
    assert native_accepts(chain([oldrow(3), v4row])) is True
    rows, redactions = _legacy_redacted_journal()
    assert python_accepts(rows, floor=3, redactions=redactions) is True
    assert native_accepts(rows) is False


def _vault_with_row1_metadata(tmp_path, text):
    p = tmp_path / "v.sqlite"
    v = _open(p)
    v.remember("c", "k", "some text", origin="user", author_id="op")
    assert v.verify_audit_chain()
    v.close()
    _edit(p, ("UPDATE audit_journal SET metadata_json = ? WHERE sequence = 1", (text,)))
    return _open(p, read_only=True)


def test_control_s2_07_unreadable_metadata_is_a_verdict(tmp_path):
    """Control for S2-07: metadata that is not a JSON object, or not JSON, makes ``verify_audit_chain``
    return False with ``last_chain_error`` set."""
    for i, text in enumerate(("[[[[]]]]", "{", "[" * 500 + "]" * 500)):
        (tmp_path / str(i)).mkdir()
        v = _vault_with_row1_metadata(tmp_path / str(i), text)
        assert v.verify_audit_chain() is False and "metadata_json" in v.last_chain_error


def test_finding_s2_07_deeply_nested_metadata_raises_instead_of_a_verdict(tmp_path):
    """S2-07 (Low). ``verify_audit_chain`` parses ``metadata_json`` before any hash is checked and catches
    TypeError and ValueError only: a row whose stored text is 200 000 nested arrays (400 kB, written by
    anyone who can write the file; no key needed) makes it raise RecursionError instead of returning False.
    The crate's reader stops at depth 64 with a verdict. Correct: False, with the row named. xfail(strict)
    (convention: module docstring)."""
    v = _vault_with_row1_metadata(tmp_path, "[" * 200_000 + "]" * 200_000)
    assert v.verify_audit_chain() is False


# ======================================================================================================
# Item 7: a peer whose vault_id is 'unassigned'
# ======================================================================================================


def _unassigned_read_only(tmp_path, kind):
    p = tmp_path / "u.sqlite"
    if kind == "no stored id":
        v = _open(p, None)
        v.remember("doc", "k", "peer text", origin="user", author_id="op")
        v.close()
        return _open(p, None, read_only=True), p
    raise AssertionError(f"unexpected kind: {kind}")


def test_pass_item7_a_legacy_meta_mac_peer_is_refused_at_open(tmp_path):
    """SIDE-03: a peer whose meta MAC covers only the legacy six-key set is refused on open (both
    read-only and writable), so it can never enter a merge."""
    p = tmp_path / "p.sqlite"
    v = _open(p, PB)
    v.remember("doc", "k", "peer text", origin="user", author_id="op")
    assert v._peek_vault_id()
    legacy_mac = vault_meta_mac(v._signing_key, v._meta_mac_fields(), VAULT_META_BOUND_KEYS_V1)
    v._conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    v.close()
    _edit(p, ("UPDATE vault_meta SET value = ? WHERE key = 'meta_mac'", (legacy_mac,)))
    before = _file_bytes(p)
    for ro in (True, False):
        with pytest.raises(VaultIntegrityError, match="six-key"):
            _open(p, PB, read_only=ro)
    assert _file_bytes(p) == before


@pytest.mark.parametrize("kind", ["no stored id"])
def test_pass_item7_an_unassigned_peer_leaves_nothing_behind(tmp_path, kind):
    """PASS (item 7): the peer is a read-only open that reports ``vault_id == 'unassigned'`` (a file with no
    stored id; a file whose meta MAC covers the legacy set only, so its stored id is not trusted). A dry
    run reports and leaves both files byte-identical; every real merge is refused before anything is
    stored; no baseline, cursor, conflict or journal row is keyed by 'unassigned'."""
    peer, peer_path = _unassigned_read_only(tmp_path, kind)
    assert peer.vault_id == "unassigned" and peer.verify_audit_chain(), peer.last_chain_error
    local_path = tmp_path / "l.sqlite"
    local = _open(local_path, PA)
    local.remember("doc", "k", "local text", origin="user", author_id="op")
    local._conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    before_local, before_peer = _file_bytes(local_path), _file_bytes(peer_path)

    report = local.merge_from(peer, author_id="op", origin="user", dry_run=True)
    assert report["dry_run"] is True and report["peer_vault_id"] == "unassigned" and report["conflicts_opened"] == 1
    assert (_file_bytes(local_path), _file_bytes(peer_path)) == (before_local, before_peer)

    attempts = [
        lambda: merge_vaults(local, peer, author_id="op", origin="user", dry_run=True),
        lambda: merge_vaults(peer, local, author_id="op", origin="user", dry_run=True),
        lambda: local.merge_from(peer, author_id="op", origin="user"),
        lambda: merge_vaults(local, peer, author_id="op", origin="user"),
        lambda: merge_vaults(peer, local, author_id="op", origin="user"),
        lambda: peer.merge_from(local, author_id="op", origin="user"),
        lambda: peer.merge_from(local, author_id="op", origin="user", dry_run=True),
    ]
    for attempt in attempts:
        with pytest.raises(Exception):  # ValueError (no vault_id yet) or ReadOnlyVaultError
            attempt()
        assert (_file_bytes(local_path), _file_bytes(peer_path)) == (before_local, before_peer)

    assert local._conn.execute("SELECT count(*) FROM merge_peers").fetchone()[0] == 0
    assert local._conn.execute("SELECT count(*) FROM merge_conflicts").fetchone()[0] == 0
    assert _journal(local, "category = '_merge'") == []
    assert _clear_cells_holding(local, "unassigned") == []
    assert local.list_merge_conflicts() == [] and local.verify_audit_chain(), local.last_chain_error
