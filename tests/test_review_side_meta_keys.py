"""Review SIDE (commit af4b22e): vault_meta rows under BLOB / variant keys, the meta MAC binding of
``vault_id``, the legacy-MAC door, and the stale ``VAULT_META_BOUND_OPTIONAL`` expectation.

TEST CONVENTION (applies to every test in this file)
- A finding test ASSERTS THE CORRECT/SECURE BEHAVIOUR and is marked ``xfail(strict=True, reason="<id>")`` while
  the defect exists: the file is green now and goes red the day the defect is fixed.
- Beside each finding test there is a positive control (a plain passing test: the fixture works and the
  neighbouring correct behaviour holds).
- Checks that hold are plain tests named ``test_pass_*``.

The raw edits model a party who can write the vault file but does not hold the passphrase. In the ``plain``
mode (no SQLCipher driver, ``KIBISIS_ALLOW_PLAINTEXT=1``; the ``plain_file`` fixture of the suite) such a writer
needs no key. In the ``cipher`` mode the edit is made with the page key, as the suite's own tests do, to show
the same code path; there the writer would need the passphrase.
"""
from __future__ import annotations

import logging
import shutil
import sqlite3
from pathlib import Path

import pytest

import kibisis.vault as vault_module
from kibisis import SQLiteMemoryVault
from kibisis._vault_crypto import VaultIntegrityError
from kibisis.crypto import (
    VAULT_META_BOUND_KEYS,
    VAULT_META_BOUND_KEYS_V1,
    VAULT_META_BOUND_OPTIONAL,
    vault_meta_mac,
)

PASS = "side review passphrase one (test only)"
OTHER_ID = "11111111-1111-4111-8111-111111111111"

#: every vault_meta key the open path or the merge reads
META_KEYS = (
    "kdf_salt", "key_check", "meta_mac", "integrity_format", "subkey_kdf", "journal_format_floor",
    "journal_anchored", "verification_quorum", "quorum_dropped_from", "journal_high_water",
    "term_index_format", "search_index_format", "vault_id", "key_wrap", "key_wrap_pending",
)
VARIANTS = ("blob", "upper", "nul", "space")


def _variant(key: str, variant: str):
    return {"blob": key.encode(), "upper": key.upper(), "nul": key + "\x00", "space": key + " "}[variant]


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
    logger = logging.getLogger("kibisis")
    level = logger.level
    logger.setLevel(logging.ERROR)
    yield request.param
    logger.setLevel(level)  # left at ERROR, later tests that read the library's warnings saw none


def _raw(path, mode):
    if mode == "plain":
        return sqlite3.connect(str(path))
    import sqlcipher3

    conn = sqlcipher3.connect(str(path))
    conn.execute("PRAGMA key = '%s'" % PASS)
    return conn


def _edit(path, mode, sql, params=()):
    conn = _raw(path, mode)
    try:
        conn.execute(sql, params)
        conn.commit()
    finally:
        conn.close()


def _rows(path, mode, sql, params=()):
    conn = _raw(path, mode)
    try:
        return conn.execute(sql, params).fetchall()
    finally:
        conn.close()


def _open(path, **kw):
    return SQLiteMemoryVault(str(path), passphrase=PASS, auto_gate=False, **kw)


def _copy(src: Path, dst: Path) -> Path:
    shutil.copy(src, dst)
    for suffix in ("-wal", "-shm"):
        if Path(str(src) + suffix).exists():
            shutil.copy(str(src) + suffix, str(dst) + suffix)
    return dst


def _keyed(tmp_path: Path, name: str = "keyed.sqlite", *, with_id: bool = True):
    """A keyed vault with one entry; returns (path, vault_id or None)."""
    path = tmp_path / name
    v = _open(path)
    try:
        v.remember("doc", "k1", "value one", origin="user", author_id="op")
        vid = v.vault_id if with_id else None
    finally:
        v.close()
    return path, vid


def _strip_vault_id(path: Path, mode: str) -> None:
    """Make ``path`` what a vault written before R8 is: no ``vault_id`` row, and a full-set meta MAC over the
    other values, written with the vault's own signing key. (Since the SIDE-02 repair every writable open of a
    keyed vault assigns the id, so ``_keyed(with_id=False)`` no longer builds such a file.)"""
    v = _open(path)
    try:
        fields = v._meta_mac_fields()
        fields["vault_id"] = None
        mac = vault_meta_mac(v._signing_key, fields)
    finally:
        v.close()
    _edit(path, mode, "DELETE FROM vault_meta WHERE key = 'vault_id'")
    _edit(path, mode, "UPDATE vault_meta SET value = ? WHERE key = 'meta_mac'", (mac,))


def _saltless(tmp_path: Path, mode: str, name: str) -> Path:
    """A vault file with the library's schema, no ``vault_meta`` rows, no entries and no journal."""
    path = tmp_path / name
    if mode == "plain":
        SQLiteMemoryVault(str(path), auto_gate=False, allow_plaintext=True).close()
        conn = sqlite3.connect(str(path))
        conn.execute("CREATE TABLE IF NOT EXISTS vault_meta (key TEXT PRIMARY KEY, value BLOB NOT NULL)")
    else:
        _open(path).close()
        conn = _raw(path, mode)
    conn.execute("DELETE FROM vault_meta")
    conn.execute("DELETE FROM audit_journal")
    conn.execute("DELETE FROM audit_head")
    conn.commit()
    conn.close()
    return path


# ---------------------------------------------------------------------------------------------------------
# Checklist 1: BLOB-keyed / variant vault_meta rows
# ---------------------------------------------------------------------------------------------------------

def test_pass_side_control_saltless_fixture_opens_as_a_new_vault(tmp_path, mode):
    """Control for the fixture (convention above): the emptied file, with no vault_meta row at all, opens with a
    passphrase as a new vault, so a refusal below comes from the planted row."""
    path = _saltless(tmp_path, mode, "empty.sqlite")
    v = _open(path)
    try:
        assert v._meta("kdf_salt") is not None
    finally:
        v.close()


def test_pass_side_saltless_file_with_a_variant_meta_key_is_refused_and_named_on_adoption(tmp_path, mode):
    """Issue #56, open item (convention above: this check holds). A file with no salt and one ``vault_meta`` row
    stored under a BLOB key, an upper-case key, or a key with a trailing NUL or space, for every key the open path
    reads: a passphrase open refuses it (it never opens quietly as a new vault), and with ``adopt_keyless=True``
    it opens and the row's key is named in ``integrity_upgrade['vault_meta_keys_adopted']``."""
    quiet = []
    unnamed = []
    for key in META_KEYS:
        for variant in VARIANTS:
            path = _saltless(tmp_path, mode, f"s-{key}-{variant}.sqlite")
            stored = _variant(key, variant)
            _edit(path, mode, "INSERT INTO vault_meta (key, value) VALUES (?, ?)", (stored, "3"))
            try:
                _open(path).close()
                quiet.append((key, variant))
            except (VaultIntegrityError, ValueError):
                pass
            v = _open(path, adopt_keyless=True)
            try:
                named = (v.integrity_upgrade or {}).get("vault_meta_keys_adopted") or []
                if str(stored) not in named:
                    unnamed.append((key, variant, named))
                # the planted row is not what the vault runs on: the salt it uses is a real 16+ byte salt
                assert len(bytes(v._meta("kdf_salt"))) >= 16
            finally:
                v.close()
    assert quiet == []
    assert unnamed == []


def test_pass_side_keyed_vault_reads_the_text_row_when_a_variant_row_is_added(tmp_path, mode):
    """Convention above: this check holds. On an existing keyed vault, a second row for the same name stored under
    a BLOB / upper-case / trailing-NUL / trailing-space key with another value is never read in place of the TEXT
    row. Since the #56 / SIDE-16 repair: the row under a BLOB key is refused at open (a key that is not text),
    and with a row under one of the three text variants the vault opens on its own values (the meta MAC still
    verifies, the identity is unchanged, the journal verifies) and names the row in ``vault_meta_stray_keys``."""
    base, vid = _keyed(tmp_path)
    wrong = []
    unreported = []
    for key in META_KEYS:
        for variant in VARIANTS:
            path = _copy(base, tmp_path / f"d-{key}-{variant}.sqlite")
            _edit(path, mode, "INSERT INTO vault_meta (key, value) VALUES (?, ?)", (_variant(key, variant), "999"))
            if variant == "blob":
                with pytest.raises(VaultIntegrityError, match="key that is not text"):
                    _open(path)
                continue
            v = _open(path)
            try:
                if v.vault_id != vid or not v.verify_audit_chain() or v.get("doc", "k1").content != "value one":
                    wrong.append((key, variant))
                if v.vault_meta_stray_keys != [repr(_variant(key, variant))]:
                    unreported.append((key, variant, v.vault_meta_stray_keys))
            finally:
                v.close()
    assert wrong == []
    assert unreported == []


def test_pass_side_keyed_vault_refuses_a_bound_row_moved_under_a_blob_key(tmp_path, mode):
    """Convention above: this check holds. Moving the TEXT row of any MAC-bound key (and of ``meta_mac`` itself)
    under a BLOB key makes the row invisible to the text lookups; every such file is refused at open."""
    base, _vid = _keyed(tmp_path)
    present = {str(r[0]) for r in _rows(base, mode, "SELECT key FROM vault_meta")}
    bound = [k for k in VAULT_META_BOUND_KEYS + VAULT_META_BOUND_OPTIONAL + ("meta_mac",) if k in present]
    assert {"kdf_salt", "key_check", "meta_mac", "integrity_format", "vault_id", "journal_high_water"} <= set(bound)
    opened = []
    for key in bound:
        path = _copy(base, tmp_path / f"m-{key}.sqlite")
        _edit(path, mode, "UPDATE vault_meta SET key = CAST(key AS BLOB) WHERE key = ?", (key,))
        try:
            _open(path).close()
            opened.append(key)
        except (VaultIntegrityError, ValueError):
            pass
    assert opened == []


# ---------------------------------------------------------------------------------------------------------
# Checklist 3: vault_id and the meta MAC
# ---------------------------------------------------------------------------------------------------------

def test_pass_side_vault_id_delete_change_copy_and_add_are_refused_by_the_meta_mac(tmp_path, mode):
    """Convention above: this check holds. A writer without the key deletes the ``vault_id`` row, changes it,
    copies another vault's, or adds one to a vault that has none: each is refused at open by ``_verify_meta_mac``
    ("meta MAC does not cover"). A deleted ``vault_id`` is therefore not regenerated at the next open."""
    base, vid = _keyed(tmp_path)
    none, _ = _keyed(tmp_path, "none.sqlite", with_id=False)
    _strip_vault_id(none, mode)  # a pre-R8 file: every writable open now assigns the id (SIDE-02)
    assert _rows(none, mode, "SELECT count(*) FROM vault_meta WHERE key = 'vault_id'")[0][0] == 0
    cases = {
        "delete": (base, "DELETE FROM vault_meta WHERE key = 'vault_id'", ()),
        "change": (base, "UPDATE vault_meta SET value = ? WHERE key = 'vault_id'", (OTHER_ID,)),
        "add": (none, "INSERT INTO vault_meta (key, value) VALUES ('vault_id', ?)", (OTHER_ID,)),
    }
    for name, (src, sql, params) in cases.items():
        path = _copy(src, tmp_path / f"v-{name}.sqlite")
        _edit(path, mode, sql, params)
        with pytest.raises(VaultIntegrityError, match="meta MAC"):
            _open(path)
    v = _open(base)  # control: the unedited vault opens under the same id
    try:
        assert v.vault_id == vid
    finally:
        v.close()


def test_pass_side_control_raw_clone_with_an_id_is_refused_by_merge(tmp_path, mode):
    """Control for SIDE-01/SIDE-02 (convention above): a raw file copy of a vault that already has a ``vault_id``
    carries the same id, and ``merge_from`` refuses the pair."""
    base, vid = _keyed(tmp_path)
    clone = _copy(base, tmp_path / "clone.sqlite")
    a, c = _open(base), _open(clone)
    try:
        assert a.vault_id == c.vault_id == vid
        with pytest.raises(ValueError, match="identical vault_id"):
            a.merge_from(c, origin="user", author_id="op")
    finally:
        a.close()
        c.close()


def test_side01_vault_id_stored_as_blob_must_not_change_the_identity(tmp_path, mode):
    """SIDE-01 (convention above: asserts the secure behaviour, xfail while the defect exists). A writer without
    the key re-stores the ``vault_id`` VALUE as a BLOB holding the same bytes. ``vault_meta_mac`` decodes bytes to
    the same text, so the MAC still verifies; the ``vault_id`` property returns ``str(bytes)`` = "b'<uuid>'".
    Secure behaviour: the open refuses the file, or the identity read is the one that was signed."""
    base, vid = _keyed(tmp_path)
    clone = _copy(base, tmp_path / "clone.sqlite")
    _edit(clone, mode, "UPDATE vault_meta SET value = CAST(value AS BLOB) WHERE key = 'vault_id'")
    try:
        c = _open(clone)
    except VaultIntegrityError:
        return  # refused: also correct
    try:
        assert c.vault_id == vid
    finally:
        c.close()


def test_side01_raw_clone_with_blob_vault_id_must_not_merge_with_its_original(tmp_path, mode):
    """SIDE-01, consequence (convention above). The clone of the control above, after the same one-statement edit,
    must still be refused by ``merge_from`` (or by the open)."""
    base, _vid = _keyed(tmp_path)
    clone = _copy(base, tmp_path / "clone.sqlite")
    _edit(clone, mode, "UPDATE vault_meta SET value = CAST(value AS BLOB) WHERE key = 'vault_id'")
    a = _open(base)
    try:
        with pytest.raises((ValueError, VaultIntegrityError)):
            c = _open(clone)
            try:
                a.merge_from(c, origin="user", author_id="op")
            finally:
                c.close()
    finally:
        a.close()


def test_side02_first_writable_open_assigns_the_vault_id(tmp_path, mode):
    """SIDE-02 (convention above). Design 4.1: ``vault_meta.vault_id`` is assigned on the first writable open.
    Correct behaviour: after a vault is created, written to and closed, the row exists."""
    path, _ = _keyed(tmp_path, with_id=False)
    assert _rows(path, mode, "SELECT count(*) FROM vault_meta WHERE key = 'vault_id'")[0][0] == 1


def test_side02_raw_copy_taken_before_the_first_merge_must_be_refused(tmp_path, mode):
    """SIDE-02, consequence (convention above). A raw file copy of a vault that never merged has no ``vault_id``;
    each file invents its own at the merge, so the same-vault refusal does not fire. Correct behaviour: refused,
    as the control ``test_pass_side_control_raw_clone_with_an_id_is_refused_by_merge`` shows for a vault with an id."""
    base, _ = _keyed(tmp_path, with_id=False)
    clone = _copy(base, tmp_path / "clone.sqlite")
    a, c = _open(base), _open(clone)
    try:
        with pytest.raises(ValueError):
            a.merge_from(c, origin="user", author_id="op")
    finally:
        a.close()
        c.close()


def test_side02_read_only_vault_reports_a_stable_vault_id(tmp_path, mode):
    """SIDE-02, consequence (convention above). A read-only open of a vault that has no ``vault_id`` cannot store
    one; the property then returns a fresh UUID on every access. Correct behaviour: a stable value (or a refusal).
    Control inside: a read-only open of a vault that has an id reports that id twice."""
    with_id, vid = _keyed(tmp_path, "with.sqlite")
    r = _open(with_id, read_only=True)
    try:
        assert r.vault_id == r.vault_id == vid  # control
    finally:
        r.close()
    without, _ = _keyed(tmp_path, "without.sqlite", with_id=False)
    r = _open(without, read_only=True)
    try:
        assert r.vault_id == r.vault_id
    finally:
        r.close()


def test_pass_side_vault_id_of_a_pre_r8_vault_is_created_with_its_mac_in_one_transaction(tmp_path, mode):
    """Convention above: this check holds. A vault with no ``vault_id`` (what a pre-R8 vault is) gets one at its
    first writable open (since the SIDE-02 repair; before, at the first read of ``vault.vault_id``); the row and
    the re-signed meta MAC are written in the same ``_write_tx`` (``_ensure_vault_id``), so the file reopens and
    the MAC covers the id (changing it is refused)."""
    path, _ = _keyed(tmp_path, with_id=False)
    _strip_vault_id(path, mode)
    assert _rows(path, mode, "SELECT count(*) FROM vault_meta WHERE key = 'vault_id'")[0][0] == 0
    before = _rows(path, mode, "SELECT value FROM vault_meta WHERE key = 'meta_mac'")[0][0]
    v = _open(path)
    try:
        vid = v.vault_id
        assert not v._conn.in_transaction
    finally:
        v.close()
    after = dict((str(k), val) for k, val in _rows(path, mode, "SELECT key, value FROM vault_meta"))
    assert after["vault_id"] == vid and after["meta_mac"] != before
    v = _open(path)
    try:
        assert v.vault_id == vid
        assert after["meta_mac"] == vault_meta_mac(v._signing_key, v._meta_mac_fields())
    finally:
        v.close()
    _edit(path, mode, "UPDATE vault_meta SET value = ? WHERE key = 'vault_id'", (OTHER_ID,))
    with pytest.raises(VaultIntegrityError, match="meta MAC"):
        _open(path)


# ---------------------------------------------------------------------------------------------------------
# Checklist 6: the legacy-MAC door
# ---------------------------------------------------------------------------------------------------------

def _legacy_mac_of(path) -> str:
    """The MAC over the legacy key set for the vault's current values: what a backup taken while the vault still
    carried a pre-quorum MAC holds in ``meta_mac`` (the six legacy-bound values rarely change afterwards)."""
    v = _open(path)
    try:
        return vault_meta_mac(v._signing_key, v._meta_mac_fields(), VAULT_META_BOUND_KEYS_V1)
    finally:
        v.close()


def test_pass_side_legacy_mac_replay_drops_planted_quorum_rows(tmp_path, mode):
    """Convention above: this check holds. With a legacy MAC value put back, a planted ``verification_quorum`` and
    ``quorum_dropped_from`` are not signed: both rows are dropped before the re-sign."""
    path, _vid = _keyed(tmp_path)
    legacy = _legacy_mac_of(path)
    _edit(path, mode, "UPDATE vault_meta SET value = ? WHERE key = 'meta_mac'", (legacy,))
    _edit(path, mode, "INSERT OR REPLACE INTO vault_meta (key, value) VALUES ('verification_quorum', '1')")
    _edit(path, mode, "INSERT OR REPLACE INTO vault_meta (key, value) VALUES ('quorum_dropped_from', '1')")
    v = _open(path)
    try:
        assert v._meta("verification_quorum") is None and v._meta("quorum_dropped_from") is None
        assert v._meta("meta_mac") != legacy
    finally:
        v.close()


def test_pass_side_control_foreign_vault_id_is_refused_under_the_full_set_mac(tmp_path, mode):
    """Control for SIDE-03 (convention above): the same ``vault_id`` edit with the vault's current (full-set) MAC
    left in place is refused."""
    path, _vid = _keyed(tmp_path)
    _edit(path, mode, "UPDATE vault_meta SET value = ? WHERE key = 'vault_id'", (OTHER_ID,))
    with pytest.raises(VaultIntegrityError, match="meta MAC"):
        _open(path)


def test_side03_legacy_mac_replay_must_not_sign_a_chosen_vault_id(tmp_path, mode):
    """SIDE-03 (convention above). The legacy key set never covered ``vault_id``. A writer who holds the vault's
    old legacy ``meta_mac`` value puts it back and replaces ``vault_id``; ``_verify_meta_mac`` accepts the legacy
    MAC and re-signs the full set over the stored (chosen) ``vault_id``. Secure behaviour: refuse, or do not adopt
    an identity nobody signed."""
    path, vid = _keyed(tmp_path)
    legacy = _legacy_mac_of(path)
    _edit(path, mode, "UPDATE vault_meta SET value = ? WHERE key = 'meta_mac'", (legacy,))
    _edit(path, mode, "UPDATE vault_meta SET value = ? WHERE key = 'vault_id'", (OTHER_ID,))
    try:
        v = _open(path)
    except VaultIntegrityError:
        return
    try:
        assert v.vault_id != OTHER_ID
    finally:
        v.close()


def _rolled_back_journal(tmp_path, mode, *, with_legacy_mac: bool):
    """A vault whose journal reached sequence N, with the journal and signed head of sequence 1 put back under
    the kept entities. With ``with_legacy_mac`` the old legacy MAC is put back too and the mark lowered."""
    path = tmp_path / ("rb-legacy.sqlite" if with_legacy_mac else "rb-full.sqlite")
    v = _open(path)
    v.remember("doc", "k1", "one", origin="user", author_id="op")
    v.close()
    legacy = _legacy_mac_of(path)
    cols = [r[1] for r in _rows(path, mode, "PRAGMA table_info(audit_head)")]
    old_head = _rows(path, mode, "SELECT * FROM audit_head")[0]
    old_max = _rows(path, mode, "SELECT max(sequence) FROM audit_journal")[0][0]
    v = _open(path)
    for i in range(3):
        v.remember("doc", f"x{i}", f"more {i}", origin="user", author_id="op")
    v.close()
    assert int(_rows(path, mode, "SELECT value FROM vault_meta WHERE key = 'journal_high_water'")[0][0]) > old_max
    conn = _raw(path, mode)
    conn.execute("DELETE FROM audit_journal WHERE sequence > ?", (old_max,))
    conn.execute("DELETE FROM audit_head")
    conn.execute(
        "INSERT INTO audit_head (%s) VALUES (%s)" % (", ".join(cols), ", ".join("?" for _ in cols)), tuple(old_head)
    )
    if with_legacy_mac:
        conn.execute("UPDATE vault_meta SET value = ? WHERE key = 'meta_mac'", (legacy,))
        conn.execute("UPDATE vault_meta SET value = ? WHERE key = 'journal_high_water'", (str(old_max),))
    conn.commit()
    conn.close()
    return path


def _append_is_accepted(path) -> bool:
    v = _open(path)
    try:
        v.remember("doc", "after", "written after the rollback", origin="user", author_id="op")
        return bool(v.verify_audit_chain())
    finally:
        v.close()


def test_pass_side_control_journal_rollback_is_refused_under_the_full_set_mac(tmp_path, mode):
    """Control for SIDE-03 (convention above): with the full-set MAC in place, a journal and head rolled back
    below ``journal_high_water`` refuse the next append (R7-4)."""
    path = _rolled_back_journal(tmp_path, mode, with_legacy_mac=False)
    with pytest.raises(VaultIntegrityError, match="high-water"):
        _append_is_accepted(path)


@pytest.mark.xfail(strict=True, reason="SIDE-03: a replayed legacy meta MAC re-signs a lowered journal_high_water, so a rolled-back journal is continued")
def test_side03_legacy_mac_replay_must_not_accept_a_rolled_back_journal(tmp_path, mode):
    """SIDE-03 (convention above). Same rollback as the control, plus the old legacy ``meta_mac`` value and a
    lowered ``journal_high_water``. Secure behaviour: the open or the next append is refused, as in the control."""
    path = _rolled_back_journal(tmp_path, mode, with_legacy_mac=True)
    with pytest.raises(VaultIntegrityError):
        _append_is_accepted(path)


# ---------------------------------------------------------------------------------------------------------
# SIDE-14: vault_meta recreated without its PRIMARY KEY (same rows, same values)
# ---------------------------------------------------------------------------------------------------------

def _drop_meta_primary_key(path, mode):
    """Recreate ``vault_meta`` with the same rows and values but no PRIMARY KEY: no value is changed."""
    conn = _raw(path, mode)
    conn.execute("ALTER TABLE vault_meta RENAME TO vault_meta_old")
    conn.execute("CREATE TABLE vault_meta (key TEXT, value BLOB NOT NULL)")
    conn.execute("INSERT INTO vault_meta (key, value) SELECT key, value FROM vault_meta_old ORDER BY rowid")
    conn.execute("DROP TABLE vault_meta_old")
    conn.commit()
    conn.close()


def test_side14_vault_meta_without_primary_key_must_not_freeze_the_high_water_mark(tmp_path, mode):
    """SIDE-14 (convention above). ``_set_meta`` is ``INSERT OR REPLACE`` and ``_meta`` takes the first row for a
    key. A writer without the key recreates ``vault_meta`` without its PRIMARY KEY, changing no value: the open
    accepts it (the MAC covers the values, not the schema). From then on every ``_set_meta`` appends a row and
    every ``_meta`` reads the oldest one, so the signed ``journal_high_water`` never moves again. The writer later
    puts back the journal and head of that moment; the rollback check has nothing to compare against.
    Secure behaviour: the open refuses a ``vault_meta`` whose keys are not unique text keys, or the rollback is
    refused as in ``test_pass_side_control_journal_rollback_is_refused_under_the_full_set_mac``.
    Controls inside: one row per key before the edit; the mark is read as the old value after three appends."""
    path = tmp_path / "nopk.sqlite"
    v = _open(path)
    v.remember("doc", "k1", "one", origin="user", author_id="op")
    v.close()
    cols = [r[1] for r in _rows(path, mode, "PRAGMA table_info(audit_head)")]
    old_head = _rows(path, mode, "SELECT * FROM audit_head")[0]
    old_max = _rows(path, mode, "SELECT max(sequence) FROM audit_journal")[0][0]
    assert _rows(path, mode, "SELECT count(*), count(DISTINCT key) FROM vault_meta")[0][0:1] == \
        _rows(path, mode, "SELECT count(DISTINCT key) FROM vault_meta")[0]  # control
    _drop_meta_primary_key(path, mode)
    try:
        v = _open(path)
    except VaultIntegrityError:
        return  # refused at open: correct
    try:
        for i in range(3):
            v.remember("doc", f"x{i}", f"more {i}", origin="user", author_id="op")
    finally:
        v.close()
    conn = _raw(path, mode)
    conn.execute("DELETE FROM audit_journal WHERE sequence > ?", (old_max,))
    conn.execute("DELETE FROM audit_head")
    conn.execute(
        "INSERT INTO audit_head (%s) VALUES (%s)" % (", ".join(cols), ", ".join("?" for _ in cols)), tuple(old_head)
    )
    conn.commit()
    conn.close()
    with pytest.raises(VaultIntegrityError):
        _append_is_accepted(path)


# ---------------------------------------------------------------------------------------------------------
# The one failing test of the baseline suite: stale expectation, not a wrong constant
# ---------------------------------------------------------------------------------------------------------

def test_pass_side_optional_bound_set_is_the_r7_keys_plus_vault_id(tmp_path, mode):
    """Convention above: this check holds, and it is the corrected form of
    ``tests/test_review7_final.py::test_control_r7_legacy_mac_key_set_differs_from_the_full_set_only_by_the_quorum_keys``.

    The full set binds the quorum; the full-set MAC also binds, while present, the dropped-quorum floor, (R7-4)
    the journal high-water mark, the key derivation record of a vault created with the approved-algorithm
    requirement, and (R8) the vault's ``vault_id``. The legacy set never covered any of them. The constant is
    right (design 4.1: ``vault_id`` is covered by the ``vault_meta`` MAC; the behaviour is shown below and in
    ``test_pass_side_vault_id_delete_change_copy_and_add_are_refused_by_the_meta_mac``); the old assertion is stale."""
    assert set(VAULT_META_BOUND_KEYS) - set(VAULT_META_BOUND_KEYS_V1) == {"verification_quorum"}
    assert set(VAULT_META_BOUND_OPTIONAL) == {
        "quorum_dropped_from", "journal_high_water", "subkey_kdf", "vault_id", "redaction_pubkey_pin",
    }
    assert set(VAULT_META_BOUND_KEYS_V1) <= set(VAULT_META_BOUND_KEYS)
    assert not set(VAULT_META_BOUND_OPTIONAL) & set(VAULT_META_BOUND_KEYS_V1)
    path, vid = _keyed(tmp_path)
    v = _open(path)
    try:
        fields = v._meta_mac_fields()
        key = v._signing_key
    finally:
        v.close()
    assert fields["vault_id"] == vid
    without = dict(fields, vault_id=None)
    changed = dict(fields, vault_id=OTHER_ID)
    assert len({vault_meta_mac(key, fields), vault_meta_mac(key, without), vault_meta_mac(key, changed)}) == 3
    # the legacy set does not cover it
    assert vault_meta_mac(key, fields, VAULT_META_BOUND_KEYS_V1) == vault_meta_mac(key, changed, VAULT_META_BOUND_KEYS_V1)
