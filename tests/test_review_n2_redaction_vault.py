"""Review N2 (commit af4b22e): journal redaction against a real vault file (checklist items 1, 4, 6, 7).

TEST CONVENTION: a finding test ASSERTS THE CORRECT/SECURE BEHAVIOUR and is marked
``@pytest.mark.xfail(strict=True, reason="<finding id>")`` while the defect exists, so this file is green
now and turns red the day the defect is fixed. Beside each finding test is a positive control (a plain
passing test showing the fixture works and the neighbouring correct behaviour holds). Checks that hold
are plain tests named ``test_pass_*``. Review only: nothing under src/ or bindings/ is changed.

Party model: "a writer to the file" edits the SQLite file with plain ``sqlite3`` and never has the
passphrase. As in the project's own review tests, the vault is keyed (passphrase given) while SQLCipher is
switched off, so the file is readable and writable from outside and only the MACs protect it.
"""

import hashlib
import json
import re
import sqlite3
from pathlib import Path

import pytest

import kibisis.vault as vault_module
from kibisis import SQLiteMemoryVault
from kibisis._vault_crypto import VaultIntegrityError
from kibisis._vault_merge import merge_vaults

PASS = "review-n2 redaction passphrase (test only)"
VALUE = "deploy on fridays"
SPILL = "ZEBRA-CODEWORD-7731"


@pytest.fixture(autouse=True)
def _no_sqlcipher(monkeypatch):
    monkeypatch.delenv("KIBISIS_PASSPHRASE", raising=False)
    monkeypatch.delenv("KIBISIS_PASSPHRASE_FILE", raising=False)
    monkeypatch.delenv("KIBISIS_VERIFICATION_QUORUM", raising=False)
    monkeypatch.setattr(vault_module, "sqlcipher3", sqlite3)
    monkeypatch.setattr(vault_module, "_sqlcipher_available", lambda: False)
    monkeypatch.setenv("KIBISIS_ALLOW_PLAINTEXT", "1")


def _open(path, **kw):
    return SQLiteMemoryVault(str(path), passphrase=PASS, auto_gate=False, **kw)


def _open_unkeyed(path):
    return SQLiteMemoryVault(str(path), allow_plaintext=True, auto_gate=False)


def _file_writer(path, *statements):
    """Edits made behind the vault's back, with no key."""
    conn = sqlite3.connect(str(path))
    try:
        for statement in statements:
            conn.execute(statement)
        conn.commit()
    finally:
        conn.close()


def _seq(v, action, last=True):
    rows = [r[0] for r in v._conn.execute("SELECT sequence FROM audit_journal WHERE action = ? ORDER BY sequence", (action,))]
    return rows[-1] if last else rows[0]


def _redacted(v):
    return {r[0]: r[1] for r in v._conn.execute("SELECT sequence, redacted FROM audit_journal")}


def _raw(path):
    out = b""
    for suffix in ("", "-wal", "-shm", "-journal"):
        f = Path(str(path) + suffix)
        if f.exists():
            out += f.read_bytes()
    return out


def _value_comes_back(path, category="decision", key="k", content=VALUE):
    """True when the vault opens and takes a write of a tombstoned value: the insecure outcome."""
    try:
        v = _open(path)
    except VaultIntegrityError:
        return False
    try:
        v.remember(category, key, content, origin="model")
        return True
    except vault_module.TombstonedValueError:
        return False
    finally:
        v.close()


def _tombstoned_vault(path):
    v = _open(path)
    v.remember("decision", "k", VALUE, origin="model")
    v.tombstone("decision", "k", reason="no", author_id="alice", origin="user")
    return v


def _spilled_vault(path, **purge_kw):
    v = _open(path)
    v.remember("proj", "leak", SPILL, origin="user", author_id="op-1")
    receipt = v.spill_purge(incident_id="INC-S", author_id="op-1", values=[SPILL], origin="user", **purge_kw)
    return v, receipt


DELETE_TOMBSTONES = "DELETE FROM rejected_value_tombstones"

# --- item 1: salt and the manual redaction path ---------------------------------------------------------------


def test_pass_salts_are_32_bytes_lowercase_hex_and_unique_per_row(tmp_path):
    """PASS (item 1): every format 4 row has its own 64-character lowercase hex salt, taken from
    ``os.urandom(32)`` (``_vault_audit.py`` ``_record_audit_event``); convention: module docstring."""
    v = _open(tmp_path / "v.sqlite")
    for i in range(60):
        v.remember("c", f"k{i}", "same value", origin="user", author_id="op-1")
    salts = [r[0] for r in v._conn.execute("SELECT commitment_salt FROM audit_journal")]
    v.close()
    assert len(salts) == 60 and len(set(salts)) == 60
    assert all(re.fullmatch(r"[0-9a-f]{64}", s) for s in salts)


def _quartz_vault(path):
    v = _open_unkeyed(path)
    v.remember("QUARTZCATEGORY", "QUARTZKEYNAME", "QUARTZ content value 4411", metadata={"note": "QUARTZMETA"},
               origin="user", author_id="op-1")
    for i in range(40):
        v.remember("filler", f"f{i}", "filler " * 30 + str(i), origin="user", author_id="op-1")
    row = dict(v._conn.execute("SELECT * FROM audit_journal WHERE sequence = 1").fetchone())
    v.purge("QUARTZCATEGORY", "QUARTZKEYNAME", author_id="op-1", origin="user")
    v.scrub()
    needles = {"category": b"QUARTZCATEGORY", "key": b"QUARTZKEYNAME", "metadata": b"QUARTZMETA",
               "salt hex": row["commitment_salt"].encode(), "salt bytes": bytes.fromhex(row["commitment_salt"]),
               "value_sha256": row["value_sha256"].encode()}
    seqs = [r[0] for r in v._conn.execute("SELECT sequence FROM audit_journal WHERE category = 'QUARTZCATEGORY'")]
    return v, needles, seqs


def _found(path, needles):
    data = _raw(path)
    return sorted(label for label, needle in needles.items() if needle in data)


def test_pass_manual_redaction_leaves_no_salt_or_clear_text_in_a_plaintext_file(tmp_path):
    """PASS (item 1): ``redact_journal_rows`` on its own (not a spill purge) ends with ``scrub()``; afterwards
    the db, -wal and -shm of a PLAINTEXT vault hold neither the row's salt (hex or raw) nor its category, key,
    metadata or value digest, with the vault still open and after close; no free pages are left. Convention:
    module docstring."""
    p = tmp_path / "v.sqlite"
    v, needles, seqs = _quartz_vault(p)
    assert {"category", "key", "salt hex", "value_sha256"} <= set(_found(p, needles))  # control: they were there
    result = v.redact_journal_rows(incident_id="INC-B", author_id="op-1", sequences=seqs)
    assert result["redacted_sequences"] == seqs and v.verify_audit_chain()
    assert _found(p, needles) == []
    assert v._conn.execute("PRAGMA freelist_count").fetchone()[0] == 0
    v.close()
    assert _found(p, needles) == []


def test_pass_control_n2_09_a_tombstone_that_deletes_content_records_its_scrub_debt(tmp_path, monkeypatch):
    """Positive control for N2-09: the neighbouring erasure (a tombstone that deletes the entry) records the
    scrub debt in its own transaction (``_vault_tombstone.py:499-501``), so a scrub that cannot run is still
    owed afterwards."""
    p = tmp_path / "v.sqlite"
    v = _open_unkeyed(p)
    v.remember("QUARTZCATEGORY", "QUARTZKEYNAME", "QUARTZ content value 4411", origin="user", author_id="op-1")

    def locked():
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(v, "scrub", locked)
    try:
        v.tombstone("QUARTZCATEGORY", "QUARTZKEYNAME", reason="no", author_id="op-1", origin="user")
    except sqlite3.OperationalError:
        pass
    assert v.scrub_owed() is True
    v.close()


def _redact_with_failing_scrub(path, monkeypatch):
    v, needles, seqs = _quartz_vault(path)

    def locked():
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(v, "scrub", locked)
    with pytest.raises(sqlite3.OperationalError):
        v.redact_journal_rows(incident_id="INC-B", author_id="op-1", sequences=seqs)
    monkeypatch.undo()
    monkeypatch.setattr(vault_module, "sqlcipher3", sqlite3)
    monkeypatch.setattr(vault_module, "_sqlcipher_available", lambda: False)
    monkeypatch.setenv("KIBISIS_ALLOW_PLAINTEXT", "1")
    assert all(_redacted(v)[s] == 1 for s in seqs)  # the redaction itself is committed
    return v, needles


def test_finding_n2_09_a_committed_redaction_whose_scrub_did_not_run_owes_no_scrub(tmp_path, monkeypatch):
    """N2-09 (Medium): ``redact_journal_rows`` commits the redaction and only then calls ``scrub()``; it never
    records scrub debt (``_owe_scrub``) in the transaction. If the scrub fails (a busy lock) or the process
    dies in between, nothing remembers that a scrub is owed. Correct: the debt is recorded with the redaction.
    xfail(strict) while the defect exists (convention: module docstring)."""
    v, _ = _redact_with_failing_scrub(tmp_path / "v.sqlite", monkeypatch)
    try:
        assert v.scrub_owed() is True
    finally:
        v.close()


def test_finding_n2_09_the_salt_and_names_of_a_redacted_row_stay_in_the_file_after_reopen(tmp_path, monkeypatch):
    """N2-09 (Medium): consequence of the missing debt: after close and a normal reopen (which pays owed
    scrubs) the raw PLAINTEXT file still holds the redacted row's salt, category and key, so the "redacted"
    row can be read back and checked against its commitments. Correct: nothing is left. xfail(strict)
    (convention: module docstring)."""
    p = tmp_path / "v.sqlite"
    v, needles = _redact_with_failing_scrub(p, monkeypatch)
    v.close()
    _open_unkeyed(p).close()
    assert _found(p, needles) == []


# --- item 4: redacting events that other checks read ----------------------------------------------------------


def test_pass_control_n2_01_deleting_a_tombstone_row_alone_is_refused_at_open(tmp_path):
    """Positive control for N2-01/N2-02: the value is refused while the tombstone stands, and a tombstone row
    deleted behind the vault's back is caught by the open-time reconciliation with the journal."""
    p = tmp_path / "v.sqlite"
    v = _tombstoned_vault(p)
    with pytest.raises(vault_module.TombstonedValueError):
        v.remember("decision", "k", VALUE, origin="model")
    v.close()
    _file_writer(p, DELETE_TOMBSTONES)
    with pytest.raises(VaultIntegrityError):
        _open(p)
    assert _value_comes_back(p) is False


@pytest.mark.parametrize("flag", [1, 2])
def test_finding_n2_01_file_writer_flags_the_tombstone_event_redacted_and_deletes_the_row(tmp_path, flag):
    """N2-01 (High): ``_check_tombstones`` (``_vault_crypto.py:1100-1102``) skips journal rows whose ``redacted``
    column is non-zero, and nothing at open authenticates that column. A writer to the file (no key) sets
    ``redacted`` on the ``tombstone`` event and deletes the tombstone row: the vault opens and the rejected
    value is accepted again. Only an explicit ``verify_audit_chain()`` would object. Correct: the open is
    refused or the write is refused. xfail(strict) while the defect exists (convention: module docstring)."""
    p = tmp_path / "v.sqlite"
    _tombstoned_vault(p).close()
    _file_writer(p, f"UPDATE audit_journal SET redacted = {flag} WHERE action = 'tombstone'", DELETE_TOMBSTONES)
    assert _value_comes_back(p) is False


def test_finding_n2_01_same_edit_brings_back_a_spill_purged_value(tmp_path):
    """N2-01 (High): the same two statements against the tombstone a spill purge wrote: the purged value can
    be stored again. Correct: refused. xfail(strict) (convention: module docstring)."""
    p = tmp_path / "v.sqlite"
    v, receipt = _spilled_vault(p)
    assert receipt["after_check"]["passed"] is True
    with pytest.raises(vault_module.TombstonedValueError):  # control inside the test
        v.remember("proj", "again", SPILL, origin="model")
    v.close()
    _file_writer(p, "UPDATE audit_journal SET redacted = 1 WHERE action = 'tombstone'", DELETE_TOMBSTONES)
    assert _value_comes_back(p, "proj", "again", SPILL) is False


def test_pass_spill_purge_keeps_its_own_tombstone_event_so_the_row_cannot_be_deleted_quietly(tmp_path):
    """PASS (item 4): a spill purge does not redact the ``tombstone`` event it writes for the purged value
    (``_vault_spill.py:527``), so deleting that tombstone row afterwards is still caught at open. Convention:
    module docstring."""
    p = tmp_path / "v.sqlite"
    v, receipt = _spilled_vault(p)
    assert receipt["after_check"]["passed"] is True
    assert _redacted(v)[_seq(v, "tombstone")] == 0
    v.close()
    _file_writer(p, DELETE_TOMBSTONES)
    assert _value_comes_back(p, "proj", "again", SPILL) is False


def test_finding_n2_02_redacting_a_tombstone_event_lets_the_row_be_deleted_unnoticed(tmp_path):
    """N2-02 (High): an AUTHENTIC redaction of a ``tombstone`` event (``redact_journal_rows`` takes any
    sequence) removes that tombstone from the open-time reconciliation for good. A writer to the file then
    deletes the row: the vault opens, ``verify_audit_chain()`` is True and the rejected value is written
    again, with no trace. Correct: a tombstone event is not redactable, or its identity stays enforceable.
    xfail(strict) while the defect exists (convention: module docstring)."""
    p = tmp_path / "v.sqlite"
    v = _tombstoned_vault(p)
    # The docstring's first alternative: a tombstone event is not redactable, so the call is refused.
    with pytest.raises(ValueError, match="tombstone event, which is never redacted"):
        v.redact_journal_rows(incident_id="INC-T", author_id="alice", sequences=[_seq(v, "tombstone")])
    assert v.verify_audit_chain()
    with pytest.raises(vault_module.TombstonedValueError):  # control inside the test: still refused
        v.remember("decision", "k", VALUE, origin="model")
    v.close()
    _file_writer(p, DELETE_TOMBSTONES)
    assert _value_comes_back(p) is False


def test_finding_n2_02_redacting_the_spill_tombstone_event_lets_the_purged_value_return(tmp_path):
    """N2-02 (High): the same through the manual path against a spill purge's own tombstone event.
    xfail(strict) (convention: module docstring)."""
    p = tmp_path / "v.sqlite"
    v, _ = _spilled_vault(p)
    with pytest.raises(ValueError, match="tombstone event, which is never redacted"):
        v.redact_journal_rows(incident_id="INC-T", author_id="op-1", sequences=[_seq(v, "tombstone")])
    assert v.verify_audit_chain()
    v.close()
    _file_writer(p, DELETE_TOMBSTONES)
    assert _value_comes_back(p, "proj", "again", SPILL) is False


@pytest.mark.parametrize("how", ["reason text matches the pattern", "same value digest", "same entry name"])
def test_finding_n2_02_a_spill_purge_redacts_an_ordinary_tombstone_event_it_selects(tmp_path, how):
    """N2-02 (High): a spill purge selects journal rows by entry name, value digest or pattern and skips only
    ``tombstone`` events of category ``spill_purge`` (``_vault_spill.py:527-541``). An ordinary tombstone
    whose event matches is redacted, and its row can then be deleted by a writer to the file without the
    open noticing. Correct: the open is refused. xfail(strict) (convention: module docstring)."""
    p = tmp_path / "v.sqlite"
    v = _open(p)
    if how == "reason text matches the pattern":
        v.remember("decision", "k", VALUE, origin="model")
        v.tombstone("decision", "k", reason="ZEBRA related", author_id="alice", origin="user")
        v.remember("proj", "leak", SPILL, origin="user", author_id="op-1")
        v.spill_purge(incident_id="INC-S", author_id="op-1", values=[SPILL], pattern="ZEBRA", origin="user")
        where = "category = 'decision'"
    elif how == "same value digest":
        v.remember("proj", "leak", SPILL, origin="user", author_id="op-1")
        v.remember("decision", "k", VALUE, origin="model")
        v.tombstone("decision", "k", reason="no", author_id="alice", origin="user")
        v.spill_purge(incident_id="INC-S", author_id="op-1", values=[VALUE], origin="user")  # later: full purge
        where = "category = 'decision'"
    else:
        v.remember("decision", "k", SPILL, origin="user", author_id="op-1")
        v.tombstone("decision", "k", content="another rejected value", reason="no", author_id="alice", origin="user")
        v.spill_purge(incident_id="INC-S", author_id="op-1", entries=[("decision", "k", "default")], origin="user")
        where = "category = 'decision'"
    ordinary = [r[0] for r in v._conn.execute(
        "SELECT sequence FROM audit_journal WHERE action = 'tombstone' AND redacted = 1")]
    rows_before = v._conn.execute(f"SELECT count(*) FROM rejected_value_tombstones WHERE {where}").fetchone()[0]
    v.close()
    assert rows_before >= 1  # control: the ordinary tombstone row exists
    _file_writer(p, f"DELETE FROM rejected_value_tombstones WHERE {where}")
    opened = True
    try:
        _open(p).close()
    except VaultIntegrityError:
        opened = False
    assert not (ordinary and opened), "an ordinary tombstone's event was redacted and its row deleted unnoticed"
    assert opened is False


def test_pass_control_n2_03_a_lifted_tombstone_reopens(tmp_path):
    """Positive control for N2-03: tombstone, lift, reopen works."""
    p = tmp_path / "v.sqlite"
    v = _tombstoned_vault(p)
    assert v.lift_tombstone("decision", "k", author_id="alice", origin="user") == 1
    v.close()
    v = _open(p)
    assert v.verify_audit_chain()
    v.close()


def test_finding_n2_03_redacting_a_tombstone_lifted_event_makes_the_vault_unopenable(tmp_path):
    """N2-03 (Medium): after the ``tombstone_lifted`` event is redacted the journal verifies, but the next open
    raises VaultIntegrityError ("journaled tombstone(s) have no row"): the lift is no longer seen, the
    ``tombstone`` event is, and the row is rightly gone. The vault cannot be opened again through the API.
    Correct: the redaction is refused, or tombstone and lift are redacted as a pair. xfail(strict) while the
    defect exists (convention: module docstring)."""
    p = tmp_path / "v.sqlite"
    v = _tombstoned_vault(p)
    v.lift_tombstone("decision", "k", author_id="alice", origin="user")
    try:
        v.redact_journal_rows(incident_id="INC-L", author_id="alice", sequences=[_seq(v, "tombstone_lifted")])
    except (ValueError, PermissionError):
        pass  # a refusal would be a correct outcome
    assert v.verify_audit_chain()
    v.close()
    _open(p).close()


def test_pass_control_n2_04_successive_redactions_of_ordinary_rows_keep_the_chain_valid(tmp_path):
    """Positive control for N2-04: two redactions, and two spill purges whose pattern does not touch the first
    incident's records, leave the journal verifying."""
    v = _open(tmp_path / "v.sqlite")
    v.remember("a", "k1", "v1", origin="user", author_id="op-1")
    v.remember("a", "k2", "v2", origin="user", author_id="op-1")
    v.redact_journal_rows(incident_id="INC-A", author_id="op-1", sequences=[1])
    v.redact_journal_rows(incident_id="INC-B", author_id="op-1", sequences=[2])
    assert v.verify_audit_chain()
    v.remember("notes", "n1", "first " + SPILL, origin="user", author_id="op-1")
    one = v.spill_purge(incident_id="INC-1", author_id="op-1", values=["first " + SPILL], pattern="ZEBRA", origin="user")
    v.remember("notes", "n2", "second " + SPILL, origin="user", author_id="op-1")
    two = v.spill_purge(incident_id="INC-2", author_id="op-1", values=["second " + SPILL], pattern="ZEBRA", origin="user")
    assert one["after_check"]["passed"] and two["after_check"]["passed"] and v.verify_audit_chain()
    v.close()


def test_finding_n2_04_redacting_a_journal_redaction_event_breaks_the_chain_for_good(tmp_path):
    """N2-04 (Medium): ``redact_journal_rows`` accepts the sequence of a ``journal_redaction`` event. Once that
    event is blanked, the rows it covered are "not covered by a later journal_redaction event" and
    ``verify_audit_chain()`` is False from then on (redacting them again is a no-op: they are already
    flagged). Correct: the call is refused, or the chain still verifies. xfail(strict) while the defect exists
    (convention: module docstring)."""
    v = _open(tmp_path / "v.sqlite")
    v.remember("a", "k1", "v1", origin="user", author_id="op-1")
    first = v.redact_journal_rows(incident_id="INC-A", author_id="op-1", sequences=[1])
    assert v.verify_audit_chain()
    try:
        v.redact_journal_rows(incident_id="INC-B", author_id="op-1", sequences=[first["event_sequence"]])
    except (ValueError, PermissionError):
        pass  # a refusal would be a correct outcome
    try:
        assert v.verify_audit_chain(), v.last_chain_error
    finally:
        v.close()


def test_finding_n2_04_a_second_spill_purge_redacts_the_first_ones_journal_redaction_event(tmp_path):
    """N2-04 (Medium): reachable through ``spill_purge`` alone: the pattern is searched in every unredacted
    row's key and metadata, including earlier ``journal_redaction`` and ``spill_purge`` events, whose key and
    metadata carry the incident id. Two purges for incidents named after the spilled word (``INC-ZEBRA-1``,
    pattern ``ZEBRA``) leave ``journal_chain_valid`` False and the journal unverifiable for good. Correct:
    the second purge passes and the chain verifies. xfail(strict) (convention: module docstring)."""
    v = _open(tmp_path / "v.sqlite")
    v.remember("notes", "n1", "first " + SPILL, origin="user", author_id="op-1")
    one = v.spill_purge(incident_id="INC-ZEBRA-1", author_id="op-1", values=["first " + SPILL], origin="user")
    assert one["after_check"]["passed"] is True  # control inside the test
    v.remember("notes", "n2", "second " + SPILL, origin="user", author_id="op-1")
    # The second incident id does not hold the pattern word: an id the pattern matches is refused
    # (second-pass review E2-05). The pattern still finds the first purge's rows, named INC-ZEBRA-1.
    with pytest.raises(ValueError, match="incident id matches the pattern"):
        v.spill_purge(incident_id="INC-ZEBRA-2", author_id="op-1", values=["second " + SPILL], pattern="ZEBRA",
                      origin="user")
    two = v.spill_purge(incident_id="INC-STRIPES-2", author_id="op-1", values=["second " + SPILL], pattern="ZEBRA",
                        origin="user")
    try:
        assert two["after_check"]["journal_chain_valid"] is True
        assert v.verify_audit_chain(), v.last_chain_error
    finally:
        v.close()


def _adopted_vault(path):
    v = _open_unkeyed(path)
    v.remember("a", "k1", "v1", origin="user", author_id="op-1")
    v.close()
    return _open(path, adopt_keyless=True)


def test_pass_control_n2_05_keyless_adoption_is_reported_and_survives_reopen(tmp_path):
    """Positive control for N2-05: a keyed open that adopts a keyless file reports it, also after reopen."""
    p = tmp_path / "v.sqlite"
    v = _adopted_vault(p)
    assert v.keyless_adoption()["entries"] == 1
    v.close()
    v = _open(p)
    assert v.keyless_adoption()["entries"] == 1
    v.close()


def test_finding_n2_05_redacting_the_migrate_event_hides_the_keyless_adoption_notice(tmp_path):
    """N2-05 (Medium): ``keyless_adoption()`` (``_vault_crypto.py:513-542``) reads the latest ``migrate`` event's
    metadata. Redacting that event empties the metadata, so ``health`` / ``review list`` stop saying that the
    vault's rows were adopted on nobody's word, while the chain verifies and the vault reopens. Correct: the
    notice stays (or the event cannot be redacted). xfail(strict) while the defect exists (convention:
    module docstring)."""
    p = tmp_path / "v.sqlite"
    v = _adopted_vault(p)
    try:
        v.redact_journal_rows(incident_id="INC-M", author_id="op-1", sequences=[_seq(v, "migrate")])
    except (ValueError, PermissionError):
        pass  # a refusal would be a correct outcome
    assert v.verify_audit_chain()
    v.close()
    v = _open(p)
    try:
        assert v.keyless_adoption() is not None
    finally:
        v.close()


def test_pass_redacting_review_and_spill_evidence_events_changes_no_verdict(tmp_path):
    """PASS (item 4): the review quorum is counted from the entry's own ``human_reviews`` metadata, not from the
    journal, so redacting the admission/review events, the ``purge`` and the ``spill_purge`` evidence event
    leaves the entry's state, the evidence record, the chain and the reopen as they were; the purged value is
    still refused. Convention: module docstring."""
    p = tmp_path / "v.sqlite"
    v = _open(p)
    v.remember("decision", "k", "ship it", origin="model")
    v.admit("decision", "k", reviewer="alice", reviewer_origin="user")
    state = v.get("decision", "k").epistemic_state
    v.remember("proj", "leak", SPILL, origin="user", author_id="op-1")
    receipt = v.spill_purge(incident_id="INC-3", author_id="op-1", entries=[("proj", "leak", "default")], origin="user")
    seqs = [r[0] for r in v._conn.execute(
        "SELECT sequence FROM audit_journal WHERE redacted = 0 AND action NOT IN ('journal_redaction', 'tombstone')")]
    assert _seq(v, "spill_purge") in seqs
    v.redact_journal_rows(incident_id="INC-3b", author_id="op-1", sequences=seqs)
    assert v.verify_audit_chain() and v.verify_evidence_record(receipt)
    v.close()
    v = _open(p)
    assert v.get("decision", "k").epistemic_state == state
    with pytest.raises(vault_module.TombstonedValueError):
        v.remember("proj", "again", SPILL, origin="user", author_id="op-1")
    v.close()


def test_pass_redacting_merge_events_does_not_disturb_a_later_merge(tmp_path):
    """PASS (item 4): merge progress is kept in ``merge_peers`` / ``merge_conflicts``; after the ``merge_apply``
    event is redacted the chain verifies and the next merge brings over the new entry. The ``vault_merge``
    event is a protected action (the merge cursor checks read it back): naming it refuses the whole call and
    redacts nothing. Convention: module docstring."""
    pa, pb = tmp_path / "a.sqlite", tmp_path / "b.sqlite"
    a, b = _open(pa), _open(pb)
    a.remember("m", "a1", "value from a", origin="user", author_id="op-1")
    b.remember("m", "b1", "value from b", origin="user", author_id="op-1")
    merge_vaults(a, b, author_id="op-1", origin="user")
    seqs = [r[0] for r in a._conn.execute("SELECT sequence FROM audit_journal WHERE action IN ('merge_apply', 'vault_merge')")]
    assert len(seqs) == 2
    with pytest.raises(ValueError, match="vault_merge"):
        a.redact_journal_rows(incident_id="INC-MG", author_id="op-1", sequences=seqs)
    assert a._conn.execute("SELECT count(*) FROM audit_journal WHERE redacted != 0").fetchone()[0] == 0
    ordinary = [r[0] for r in a._conn.execute("SELECT sequence FROM audit_journal WHERE action = 'merge_apply'")]
    result = a.redact_journal_rows(incident_id="INC-MG", author_id="op-1", sequences=ordinary)
    assert result["redacted_sequences"] == ordinary and len(ordinary) == 1
    assert a.verify_audit_chain()
    b.remember("m", "b2", "second from b", origin="user", author_id="op-1")
    merge_vaults(a, b, author_id="op-1", origin="user")
    assert a.get("m", "b2") is not None and a.verify_audit_chain() and b.verify_audit_chain()
    a.close()
    b.close()
    _open(pa).close()


def test_pass_only_a_person_can_redact_the_journal(tmp_path):
    """PASS (item 4): a model or tool origin is refused by ``redact_journal_rows`` and nothing changes."""
    v = _open(tmp_path / "v.sqlite")
    v.remember("a", "k1", "v1", origin="user", author_id="op-1")
    for origin in ("model", "tool"):
        with pytest.raises(PermissionError):
            v.redact_journal_rows(incident_id="I", author_id="x", sequences=[1], origin=origin)
    assert _redacted(v) == {1: 0} and v.verify_audit_chain()
    v.close()


# --- item 6: completeness of a spill purge ---------------------------------------------------------------------

ORCHID = "ORCHIDVALUE-9917"


def _orchid_vault(path, opener):
    v = opener(path)
    v.remember("notes", "n1", ORCHID, origin="user", author_id="op-1")
    v.remember("notes", ORCHID, "an entry whose key is the value", origin="user", author_id="op-1")
    v.remember(ORCHID, "n3", "an entry whose category is the value", origin="user", author_id="op-1")
    v.remember("notes", "n4", "other content", metadata={"ref": ORCHID}, origin="user", author_id="op-1")
    return v


def _table_hits(path, needle):
    conn = sqlite3.connect(str(path))
    hits = []
    try:
        for (table,) in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall():
            try:
                rows = conn.execute(f'SELECT * FROM "{table}"').fetchall()
            except sqlite3.Error:
                continue
            for row in rows:
                for cell in row:
                    blob = cell if isinstance(cell, bytes) else str(cell).encode("utf-8", "replace")
                    if needle.encode() in blob or needle.lower().encode() in blob.lower():
                        hits.append(table)
    finally:
        conn.close()
    return sorted(set(hits))


def test_pass_control_n2_16_a_purge_by_value_and_pattern_removes_the_content_copy(tmp_path):
    """Positive control for N2-16: the entry whose CONTENT is the value is gone from the tables and the raw
    file, its journal rows are redacted, the value is refused afterwards and neither the receipt nor the
    refusal text carries it."""
    p = tmp_path / "v.sqlite"
    v = _open_unkeyed(p)
    v.remember("notes", "n1", ORCHID, origin="user", author_id="op-1")
    receipt = v.spill_purge(incident_id="INC-D", author_id="op-1", values=[ORCHID], pattern=ORCHID, origin="user")
    assert receipt["after_check"]["passed"] is True
    assert ORCHID not in json.dumps(receipt, default=str)
    with pytest.raises(vault_module.TombstonedValueError) as refused:
        v.remember("notes", "again", ORCHID, origin="user", author_id="op-1")
    assert ORCHID not in str(refused.value)
    v.close()
    assert ORCHID.encode() not in _raw(p) and _table_hits(p, ORCHID) == []


def test_pass_a_pattern_purge_removes_entries_that_carry_the_value_as_key_or_category(tmp_path):
    """PASS (item 6): with the value given as ``pattern`` too, the entries that carry it as their KEY or their
    CATEGORY are deleted and their journal rows redacted. Convention: module docstring."""
    p = tmp_path / "v.sqlite"
    v = _orchid_vault(p, _open_unkeyed)
    v.spill_purge(incident_id="INC-D", author_id="op-1", values=[ORCHID], pattern=ORCHID, origin="user")
    left = [tuple(r) for r in v._conn.execute("SELECT category, key FROM entities")]
    journal_hits = v._conn.execute(
        "SELECT count(*) FROM audit_journal WHERE category LIKE ? OR key LIKE ? OR metadata_json LIKE ?",
        (f"%{ORCHID}%",) * 3).fetchone()[0]
    v.close()
    assert ("notes", ORCHID) not in left and (ORCHID, "n3") not in left and ("notes", "n1") not in left
    assert journal_hits == 0


@pytest.mark.parametrize("with_pattern", [True, False], ids=["value and pattern", "value only"])
def test_finding_n2_16_an_entry_that_carries_the_value_in_its_metadata_survives_the_purge(tmp_path, with_pattern):
    """N2-16 (Medium): the purge of a value that also sits inside another entry's METADATA (and, without a
    pattern, of one that is an entry's CATEGORY) tombstones the string but does not delete or rewrite the
    entry that carries it: the value stays in ``entities``, in the search index and in the raw PLAINTEXT file.
    The receipt says ``passed: False``, which is honest. Correct: nothing of the value is left. xfail(strict)
    while the defect exists (convention: module docstring)."""
    p = tmp_path / "v.sqlite"
    v = _orchid_vault(p, _open_unkeyed)
    kw = {"pattern": ORCHID} if with_pattern else {}
    receipt = v.spill_purge(incident_id="INC-D", author_id="op-1", values=[ORCHID], origin="user", **kw)
    v.close()
    assert ORCHID not in json.dumps(receipt, default=str)  # control inside the test: the receipt does not leak it
    assert _table_hits(p, ORCHID) == []
    assert ORCHID.encode() not in _raw(p)


def test_pass_n2_16_the_receipt_reports_the_leftovers_honestly(tmp_path):
    """PASS (item 6): the receipt's ``after_check`` counts what is left. Since the N2-16 repair the entry that
    carried the value in its metadata is deleted too, so nothing is left and the check passes; the journal rows
    naming the value are redacted. Convention: module docstring."""
    p = tmp_path / "v.sqlite"
    v = _orchid_vault(p, _open_unkeyed)
    receipt = v.spill_purge(incident_id="INC-D", author_id="op-1", values=[ORCHID], pattern=ORCHID, origin="user")
    check = receipt["after_check"]
    journal_hits = v._conn.execute(
        "SELECT count(*) FROM audit_journal WHERE category LIKE ? OR key LIKE ? OR metadata_json LIKE ?",
        (f"%{ORCHID}%",) * 3).fetchone()[0]
    left = [tuple(r) for r in v._conn.execute("SELECT category, key FROM entities")]
    v.close()
    assert check["passed"] is True and check["entries"] == 0 and left == []
    assert check["journal_chain_valid"] is True and journal_hits == 0


def test_pass_keyed_vault_keeps_no_plain_digest_of_a_purged_value(tmp_path):
    """PASS (item 6): in a keyed vault the tombstone and its journal event hold KEYED digests; the plain
    SHA-256 of the purged value is nowhere in the file. Convention: module docstring."""
    p = tmp_path / "v.sqlite"
    v, receipt = _spilled_vault(p)
    v.close()
    assert receipt["after_check"]["passed"] is True
    assert hashlib.sha256(SPILL.encode()).hexdigest().encode() not in _raw(p)
    assert SPILL.encode() not in _raw(p)


@pytest.mark.xfail(strict=True, reason="N2-12")
def test_finding_n2_12_unkeyed_vault_keeps_the_plain_sha256_of_a_purged_value(tmp_path):
    """N2-12 (Low): in an unkeyed (plaintext, no passphrase) vault the spill tombstone row and its unredacted
    ``tombstone`` journal event keep the plain, unsalted SHA-256 of the purged value, which the Format 4
    design removed from the journal because it confirms a low-entropy value by guessing. Correct: no unsalted
    digest of a purged value is left. xfail(strict) while the defect exists (convention: module docstring)."""
    p = tmp_path / "v.sqlite"
    v = _open_unkeyed(p)
    v.remember("proj", "leak", SPILL, origin="user", author_id="op-1")
    receipt = v.spill_purge(incident_id="INC-S", author_id="op-1", values=[SPILL], origin="user")
    v.close()
    assert receipt["after_check"]["passed"] is True and SPILL.encode() not in _raw(p)  # control inside the test
    assert hashlib.sha256(SPILL.encode()).hexdigest().encode() not in _raw(p)


def test_pass_control_n2_18_a_pattern_does_not_touch_rows_it_does_not_match(tmp_path):
    """Positive control for N2-18: a purge with pattern ZEBRA leaves an unrelated entry's journal row alone."""
    v = _open(tmp_path / "v.sqlite")
    v.remember("notes", "keep", "harmless text", origin="user", author_id="op-1")
    v.remember("proj", "leak", SPILL, origin="user", author_id="op-1")
    v.spill_purge(incident_id="INC-S", author_id="op-1", values=[SPILL], pattern="ZEBRA", origin="user")
    assert _redacted(v)[1] == 0 and v.verify_audit_chain()
    v.close()


def test_finding_n2_18_the_pattern_is_matched_against_metadata_key_names(tmp_path):
    """N2-18 (Medium): the design matches the pattern against ``category``, ``key`` and the string LEAVES of the
    metadata; the code runs the regex over the raw ``metadata_json`` text (``_vault_spill.py:533-538``), so a
    pattern that happens to be a metadata key name (here ``version``, present in every ``put`` event) redacts
    journal rows of entries that have nothing to do with the spill. Correct: the unrelated row is untouched.
    xfail(strict) while the defect exists (convention: module docstring)."""
    v = _open(tmp_path / "v.sqlite")
    v.remember("notes", "keep", "harmless text", origin="user", author_id="op-1")
    v.remember("proj", "leak", "version 7 of the plan", origin="user", author_id="op-1")
    v.spill_purge(incident_id="INC-S", author_id="op-1", values=["version 7 of the plan"], pattern="version", origin="user")
    try:
        assert v.get("notes", "keep") is not None  # control inside the test: the entry itself was not purged
        assert _redacted(v)[1] == 0
    finally:
        v.close()


def _journal_names(v):
    return [tuple(r) for r in v._conn.execute("SELECT category, key FROM audit_journal WHERE redacted = 0")]


def test_pass_control_n2_18_a_same_case_pattern_redacts_the_journal_rows_of_an_entry_deleted_earlier(tmp_path):
    """Positive control for the N2-18 case test: written in the same case, the pattern redacts the journal rows
    that still name an entry deleted before the purge."""
    v = _open(tmp_path / "v.sqlite")
    v.remember("notes", "Orchid-Plan", "harmless", origin="user", author_id="op-1")
    v.purge("notes", "Orchid-Plan", author_id="op-1", origin="user")
    v.remember("notes", "live", "the orchid plan is secret", origin="user", author_id="op-1")
    v.spill_purge(incident_id="INC-C", author_id="op-1", pattern="Orchid", origin="user")
    names = _journal_names(v)
    v.close()
    assert ("notes", "Orchid-Plan") not in names


def test_finding_n2_18_the_journal_pattern_is_case_sensitive_so_a_name_survives(tmp_path):
    """N2-18 (Medium): entries are searched with a case-folded substring, journal rows with
    ``re.compile(pattern)`` (case-sensitive; ``_vault_spill.py:520``), where the design says "case-folded".
    Pattern ``orchid`` purges the live entry but leaves the journal rows naming the earlier-deleted entry
    ``Orchid-Plan`` in clear text. Correct: they are redacted. xfail(strict) while the defect exists
    (convention: module docstring)."""
    v = _open(tmp_path / "v.sqlite")
    v.remember("notes", "Orchid-Plan", "harmless", origin="user", author_id="op-1")
    v.purge("notes", "Orchid-Plan", author_id="op-1", origin="user")
    v.remember("notes", "live", "the orchid plan is secret", origin="user", author_id="op-1")
    v.spill_purge(incident_id="INC-C", author_id="op-1", pattern="orchid", origin="user")
    names = _journal_names(v)
    live = v.get("notes", "live")
    v.close()
    assert live is None  # control inside the test: the entry search did match in the other case
    assert ("notes", "Orchid-Plan") not in names


@pytest.mark.parametrize("pattern", ["plan (draft", "[secret"])
def test_finding_n2_18_a_literal_pattern_with_a_bracket_aborts_the_whole_purge(tmp_path, pattern):
    """N2-18 (Medium): the pattern is documented as a substring, but the journal step compiles it as a regular
    expression: text with an unbalanced ``(`` or ``[`` raises ``re.error`` and the purge is rolled back
    (nothing is purged; the vault is intact). Correct: the purge runs. xfail(strict) while the defect exists
    (convention: module docstring)."""
    v = _open(tmp_path / "v.sqlite")
    v.remember("notes", "k1", f"the {pattern} text", origin="user", author_id="op-1")
    try:
        receipt = v.spill_purge(incident_id="INC-R", author_id="op-1", pattern=pattern, origin="user")
        assert receipt["after_check"]["passed"] is True
    finally:
        assert v.verify_audit_chain()  # control inside the test: a failed purge leaves a valid vault
        v.close()


def test_finding_n2_18_a_dot_in_the_pattern_redacts_an_unrelated_row(tmp_path):
    """N2-18 (Medium): the same root cause the other way round: pattern ``a.c`` (literal text for the entry
    search) is a wildcard for the journal step and redacts the journal row of the unrelated entry ``abc``.
    Correct: untouched. xfail(strict) while the defect exists (convention: module docstring)."""
    v = _open(tmp_path / "v.sqlite")
    v.remember("notes", "abc", "unrelated", origin="user", author_id="op-1")
    v.remember("notes", "k1", "the a.c text", origin="user", author_id="op-1")
    v.spill_purge(incident_id="INC-R", author_id="op-1", pattern="a.c", origin="user")
    try:
        assert v.get("notes", "abc") is not None  # control inside the test: the entry itself was not purged
        assert _redacted(v)[1] == 0
    finally:
        v.close()


# --- item 7: downgrade -------------------------------------------------------------------------------------------


def test_pass_new_keyed_vault_pins_floor_4_and_a_lowered_floor_is_refused(tmp_path):
    """PASS (item 7): a new keyed vault records ``journal_format_floor = 4`` under the meta MAC; a writer to the
    file who lowers it (to re-express a row in an older layout) is refused at open. The only format the
    writer emits is ``JOURNAL_FORMAT`` (4); there is no switch back. Convention: module docstring."""
    p = tmp_path / "v.sqlite"
    v = _open(p)
    v.remember("x", "y", "z", origin="user", author_id="op-1")
    assert int(v._meta("journal_format_floor")) == 4
    assert [r[0] for r in v._conn.execute("SELECT format FROM audit_journal")] == [4]
    v.close()
    _file_writer(p, "UPDATE vault_meta SET value = 3 WHERE key = 'journal_format_floor'")
    with pytest.raises(VaultIntegrityError):
        _open(p)


def test_pass_snapshot_export_carries_no_salt(tmp_path):
    """PASS (item 1): ``export_snapshot`` does not export ``commitment_salt`` (convention: module docstring)."""
    v = _open(tmp_path / "v.sqlite")
    v.remember("x", "y", "z", origin="user", author_id="op-1")
    salt = v._conn.execute("SELECT commitment_salt FROM audit_journal").fetchone()[0]
    snap = v.export_snapshot()
    v.close()
    assert salt not in json.dumps(snap, default=str)


@pytest.mark.xfail(strict=True, reason="N2-17")
def test_finding_n2_17_exported_format4_events_cannot_be_verified(tmp_path):
    """N2-17 (Informational): ``export_snapshot`` (``_vault_snapshot.py:196-227``) exports format 4 rows without
    their three commitments and without the ``redacted`` flag, so the exported ``audit_events`` cannot be
    re-hashed by anyone (the format 4 event hash is over the commitments) and a redacted row looks like a row
    with empty names. Correct: the commitments and the flag are exported (the salt is not). xfail(strict)
    while the defect exists (convention: module docstring)."""
    v = _open(tmp_path / "v.sqlite")
    v.remember("x", "y", "z", origin="user", author_id="op-1")
    event = v.export_snapshot()["audit_events"][0]
    v.close()
    assert event["format"] == 4  # control inside the test
    assert {"locator_commitment", "value_commitment", "meta_commitment", "redacted"} <= set(event)
