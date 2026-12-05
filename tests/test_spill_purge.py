"""Spill purge with evidence: one principal-only operation that removes a value from every store
inside the vault file, rotates the page key, and returns a record with no content in it.

Every test runs on a vault under ``tmp_path``. The SQLCipher tests are skipped where sqlcipher3 is
missing; the ones that need the Argus library or jsonschema skip without them (CI has neither).
"""

import hashlib
import json
import os
import shutil
import sqlite3

import pytest

import kibisis.vault as vault_module
from kibisis import SQLiteMemoryVault, TombstonedValueError
from kibisis._dense import EmbedCache, purge_texts_in_cache_file
from kibisis.spill import EVIDENCE_SCHEMA_ID, evidence_schema, validate_evidence_record

OLD = "spill purge old passphrase (test only)"
NEW = "spill purge new passphrase (test only)"

# Made-up words, so a hit anywhere in the file is the planted text and nothing else.
WORDS = ("zarquonblix", "vextrumolid", "quibbanthor")
VALUE = f"the {WORDS[0]} convoy leaves {WORDS[1]} at dawn via {WORDS[2]}"
KEY_MARKER = "plokkendraft"
CATEGORY_MARKER = "grumbelwick"
PATTERN = WORDS[1]

needs_sqlcipher = pytest.mark.skipif(
    not vault_module._sqlcipher_available(), reason="sqlcipher3 is not installed"
)


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    for name in ("KIBISIS_PASSPHRASE", "KIBISIS_PASSPHRASE_FILE", "KIBISIS_ALLOW_PLAINTEXT"):
        monkeypatch.delenv(name, raising=False)


def _vault(path, passphrase=OLD, **kw):
    return SQLiteMemoryVault(str(path), passphrase=passphrase, auto_gate=False, **kw)


def _plant(v):
    """The value under two keys and two scopes, an archived copy, and two unrelated entries."""
    v.remember("note", "first", VALUE, origin="user", author_id="person")
    v.remember("note", "second", VALUE, origin="user", author_id="person", scope="other")
    v.remember("log", "archived", VALUE + " ", origin="user", author_id="person")
    v.archive("log", "archived")
    v.remember("note", "keep-1", "an unrelated entry that stays", origin="user", author_id="person")
    v.remember("note", "keep-2", "another entry that stays", origin="user", author_id="person")


def _keyed(path, passphrase):
    import sqlcipher3

    conn = sqlcipher3.connect(str(path))
    conn.execute("PRAGMA key = '%s'" % passphrase.replace("'", "''"))
    conn.execute("SELECT count(*) FROM sqlite_master").fetchall()
    return conn


def _hits(conn, needles):
    """{table: n} for every cell of every table that holds one of ``needles`` (case-insensitive)."""
    wanted = [n.lower().encode("utf-8") for n in needles]
    found = {}
    tables = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()]
    for table in tables:
        try:
            rows = conn.execute(f'SELECT * FROM "{table}"').fetchall()
        except Exception:  # a virtual table that cannot be read row by row; its shadow tables are scanned
            continue
        for row in rows:
            for cell in row:
                if isinstance(cell, str):
                    blob = cell.lower().encode("utf-8")
                elif isinstance(cell, (bytes, bytearray, memoryview)):
                    blob = bytes(cell).lower()
                else:
                    continue
                if any(w in blob for w in wanted):
                    found[table] = found.get(table, 0) + 1
    return found


def _record_strings(record):
    return json.dumps(record, sort_keys=True).lower()


# --- build item 2: dense vectors -------------------------------------------------------------------


def _cache_with_value(root):
    cache = EmbedCache(root, "test-model")
    vec = b"\x00\x00\x80\x3f" * 8
    cache.put("passage", [(EmbedCache.key(VALUE), vec), (EmbedCache.key("an unrelated entry that stays"), vec)],
              user_key=EmbedCache.user_key("user-1"))
    cache.put("query", [(EmbedCache.key(VALUE), vec)])
    path = cache.path
    cache.close()
    return path


def _cache_rows(path):
    conn = sqlite3.connect(str(path))
    try:
        key = EmbedCache.key(VALUE)
        return (
            conn.execute("SELECT COUNT(*) FROM vectors WHERE sha256 = ?", (key,)).fetchone()[0],
            conn.execute("SELECT COUNT(*) FROM user_vectors WHERE sha256 = ?", (key,)).fetchone()[0],
            conn.execute("SELECT COUNT(*) FROM vectors").fetchone()[0],
        )
    finally:
        conn.close()


def test_the_vault_file_has_no_vector_tables_and_tombstone_plus_scrub_leave_the_dense_cache_alone(tmp_path):
    """What tombstone() + scrub() did before this change, and still do: the vector tables live in the
    adapter's own cache file, which the vault never opens, so the value's rows survive there."""
    cache_path = _cache_with_value(tmp_path / "dense")
    v = _vault(tmp_path / "v.sqlite", passphrase=None, allow_plaintext=True)
    try:
        _plant(v)
        tables = {r[0] for r in v._conn.execute("SELECT name FROM sqlite_master").fetchall()}
        assert "vectors" not in tables and "user_vectors" not in tables
        v.tombstone("note", "first", author_id="person", scope="default")
        v.scrub()
    finally:
        v.close()
    assert _cache_rows(cache_path) == (2, 1, 3)


def test_purge_texts_in_cache_file_removes_the_value_under_every_kind_and_user(tmp_path):
    cache_path = _cache_with_value(tmp_path / "dense")
    out = purge_texts_in_cache_file(cache_path, [VALUE])
    assert out == {"vectors_removed": 2, "links_removed": 1, "remaining": 0}
    assert _cache_rows(cache_path) == (0, 0, 1)
    conn = sqlite3.connect(str(cache_path))
    try:
        assert conn.execute("PRAGMA freelist_count").fetchone()[0] == 0
    finally:
        conn.close()


def test_spill_purge_removes_the_value_from_a_dense_cache_it_is_given(tmp_path):
    cache_path = _cache_with_value(tmp_path / "dense")
    v = _vault(tmp_path / "v.sqlite", passphrase=None, allow_plaintext=True)
    try:
        _plant(v)
        record = v.spill_purge(
            incident_id="INC-0001", author_id="operator-1", values=[VALUE], dense_caches=[cache_path], origin="user"
        )
    finally:
        v.close()
    assert _cache_rows(cache_path) == (0, 0, 1)
    assert record["counts"]["vectors_removed"] == 2
    assert record["after_check"]["vectors"] == 0


# --- the purge itself -------------------------------------------------------------------------------


def test_a_request_outside_the_principal_class_is_refused_and_changes_nothing(tmp_path):
    v = _vault(tmp_path / "v.sqlite", passphrase=None, allow_plaintext=True)
    try:
        _plant(v)
        before = v._conn.execute("SELECT COUNT(*) FROM entities").fetchone()[0]
        for origin in ("model", "tool"):
            with pytest.raises(PermissionError):
                v.spill_purge(incident_id="INC-0001", author_id="agent", values=[VALUE], origin=origin)
        assert v._conn.execute("SELECT COUNT(*) FROM entities").fetchone()[0] == before
        assert v._conn.execute("SELECT COUNT(*) FROM rejected_value_tombstones").fetchone()[0] == 0
    finally:
        v.close()


def test_incident_id_and_selectors_are_checked_before_anything_is_written(tmp_path):
    v = _vault(tmp_path / "v.sqlite", passphrase=None, allow_plaintext=True)
    try:
        _plant(v)
        with pytest.raises(ValueError):
            v.spill_purge(incident_id="has spaces and words", author_id="operator-1", values=[VALUE], origin="user")
        with pytest.raises(ValueError):
            v.spill_purge(incident_id="INC-0001", author_id="operator-1", origin="user")  # nothing to look for
        assert v._conn.execute("SELECT COUNT(*) FROM rejected_value_tombstones").fetchone()[0] == 0
    finally:
        v.close()


@needs_sqlcipher
def test_after_a_purge_no_table_holds_the_value_or_its_words_and_the_file_has_no_free_pages(tmp_path):
    path = tmp_path / "v.sqlite"
    v = _vault(path)
    _plant(v)
    v.close()
    raw = _keyed(path, OLD)
    try:
        before = _hits(raw, WORDS)
    finally:
        raw.close()
    # The scan can see the planted words in the search index before the purge, so a clean scan
    # afterwards means they are gone and not that the scan cannot read the index.
    assert any(t.startswith("entities_search") for t in before), before

    v = _vault(path)
    try:
        record = v.spill_purge(
            incident_id="INC-0001", author_id="operator-1", entries=[("note", "first", "default")], origin="user"
        )
        # Measured before anything else touches the vault: a later recall or refused write appends to
        # the write-ahead log again (journal and receipt rows, none of them with the value).
        assert v._conn.execute("PRAGMA freelist_count").fetchone()[0] == 0
        assert not os.path.exists(str(path) + "-wal") or os.path.getsize(str(path) + "-wal") == 0
        assert v.verify_audit_chain()
        assert v.recall(WORDS[0]).results == []
        with pytest.raises(TombstonedValueError):
            v.remember("note", "again", VALUE, origin="user", author_id="person")
    finally:
        v.close()
    raw = _keyed(path, OLD)
    try:
        assert _hits(raw, list(WORDS) + [VALUE]) == {}
        assert raw.execute("PRAGMA freelist_count").fetchone()[0] == 0
        assert raw.execute("SELECT COUNT(*) FROM entities").fetchone()[0] == 2  # the two unrelated entries
    finally:
        raw.close()
    assert record["counts"]["entries_deleted"] == 3  # both scopes and the archived look-alike
    assert record["counts"]["values"] == 1
    assert sorted(record["scopes"]) == ["default", "other"]
    check = record["after_check"]
    assert check["passed"] is True
    assert (check["entries"], check["index"], check["journal"], check["other_tables"]) == (0, 0, 0, 0)
    assert (check["freelist_count"], check["wal_bytes"], check["scrub_debt_cleared"]) == (0, 0, True)
    assert check["journal_chain_valid"] is True


@needs_sqlcipher
def test_a_pattern_finds_the_entries_and_is_never_written_down(tmp_path):
    path = tmp_path / "v.sqlite"
    evidence = tmp_path / "evidence.json"
    v = _vault(path)
    try:
        _plant(v)
        record = v.spill_purge(
            incident_id="INC-0002", author_id="operator-1", pattern=PATTERN.upper(), evidence_path=evidence,
            origin="user",
        )
    finally:
        v.close()
    assert record["counts"]["entries_deleted"] == 3
    assert record["after_check"]["passed"] is True
    raw = _keyed(path, OLD)
    try:
        assert _hits(raw, list(WORDS)) == {}
    finally:
        raw.close()
    assert PATTERN not in evidence.read_text().lower()


@needs_sqlcipher
def test_a_pattern_found_in_an_entry_key_stays_in_the_journal_and_the_check_does_not_pass(tmp_path):
    """The journal keeps category and key in clear and cannot be edited without breaking its chain
    (the redactable journal is a later change). The purge removes the entry and reports the rest."""
    path = tmp_path / "v.sqlite"
    v = _vault(path)
    try:
        v.remember("note", f"about-{PATTERN}", "text with nothing in it", origin="user", author_id="person")
        v.remember("note", "other", "text with nothing in it either", origin="user", author_id="person")
        record = v.spill_purge(incident_id="INC-0006", author_id="operator-1", pattern=PATTERN, origin="user")
        assert v.verify_audit_chain()
        assert v.get("note", f"about-{PATTERN}") is None
        assert v.get("note", "other") is not None
        # The content was not what matched, so it is not blocked from being stored again.
        v.remember("note", "again", "text with nothing in it", origin="user", author_id="person")
    finally:
        v.close()
    check = record["after_check"]
    assert (check["entries"], check["index"]) == (0, 0)
    assert check["journal"] > 0 and check["passed"] is False
    assert PATTERN not in _record_strings(record)


@needs_sqlcipher
def test_a_snapshot_exported_before_the_purge_cannot_bring_the_value_back(tmp_path):
    path = tmp_path / "v.sqlite"
    snapshot = tmp_path / "before.json"
    v = _vault(path)
    try:
        _plant(v)
        v.export_snapshot(snapshot, scope="*")
        v.spill_purge(incident_id="INC-0003", author_id="operator-1", values=[VALUE], origin="user")
        try:
            v.import_snapshot(snapshot)
        except (TombstonedValueError, ValueError, PermissionError):
            pass  # refused as a whole, or entry by entry below: either way the value is not readmitted
        rows = v._conn.execute("SELECT id, scope, category, key, content, is_encrypted, encrypted_envelope_json, "
                               "tenant_sig FROM entities").fetchall()
        assert all(WORDS[0] not in v._open_entry(r) for r in rows)
        assert v.recall(WORDS[0]).results == []
    finally:
        v.close()


# --- build item 4: rekey ----------------------------------------------------------------------------


@needs_sqlcipher
def test_rekey_old_key_no_longer_opens_the_vault_new_key_does_and_the_journal_verifies(tmp_path):
    path = tmp_path / "v.sqlite"
    image = tmp_path / "block-image-before-rekey.sqlite"
    v = _vault(path)
    _plant(v)
    v._conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    shutil.copy(path, image)
    out = v.rekey(NEW, author_id="operator-1")
    try:
        assert out["old_key_opens"] is False and out["new_key_opens"] is True
        assert out["old_key_fingerprint"] != out["new_key_fingerprint"]
        assert len(out["old_key_fingerprint"]) == 16 and len(out["new_key_fingerprint"]) == 16
        assert v.verify_audit_chain()
        assert v.get("note", "keep-1").content == "an unrelated entry that stays"  # same connection, new key
        v.remember("note", "after", "written after the rekey", origin="user", author_id="person")
    finally:
        v.close()
    with pytest.raises(Exception):
        _vault(path, passphrase=OLD)
    with pytest.raises(Exception):
        _keyed(path, OLD)
    with pytest.raises(Exception):
        _keyed(image, NEW)  # an image taken before the rekey does not open under the new key
    # It still opens under the old one: what protects stale copies is destroying the old passphrase,
    # which is the operator's step and is named in the evidence record until it is done.
    _keyed(image, OLD).close()
    v = _vault(path, passphrase=NEW)
    try:
        assert v.verify_audit_chain()
        assert v.get("note", "first").content == VALUE
        assert v.get("note", "after").content == "written after the rekey"
        events = [e for e in v.list_audit_events(limit=50) if e.action == "rekey"]
        assert len(events) == 1
        assert events[0].metadata["old_key_fingerprint"] == out["old_key_fingerprint"]
        assert events[0].metadata["new_key_fingerprint"] == out["new_key_fingerprint"]
        assert OLD not in json.dumps(events[0].metadata) and NEW not in json.dumps(events[0].metadata)
        with pytest.raises(TombstonedValueError):  # tombstones written before the rekey still hold
            v.tombstone("note", "first", author_id="person")
            v.remember("note", "back", VALUE, origin="user", author_id="person")
    finally:
        v.close()
    ro = _vault(path, passphrase=NEW, read_only=True)
    try:
        assert ro.get("note", "keep-2").content == "another entry that stays"
    finally:
        ro.close()


@needs_sqlcipher
def test_a_second_rekey_works_and_an_interrupted_one_leaves_the_vault_open_under_its_current_key(tmp_path, monkeypatch):
    path = tmp_path / "v.sqlite"
    third = "spill purge third passphrase (test only)"
    v = _vault(path)
    _plant(v)
    v.rekey(NEW, author_id="operator-1")

    def killed(self, passphrase):
        raise RuntimeError("killed before the page key changed")

    monkeypatch.setattr(SQLiteMemoryVault, "_rekey_pages", killed)
    with pytest.raises(RuntimeError):
        v.rekey(third, author_id="operator-1")
    v.close()
    monkeypatch.undo()
    for name in ("KIBISIS_PASSPHRASE", "KIBISIS_PASSPHRASE_FILE", "KIBISIS_ALLOW_PLAINTEXT"):
        os.environ.pop(name, None)
    with pytest.raises(Exception):
        _vault(path, passphrase=third)
    v = _vault(path, passphrase=NEW)  # the pending wrap is ignored: the page key never changed
    try:
        assert v.get("note", "first").content == VALUE
        assert v.verify_audit_chain()
        out = v.rekey(third, author_id="operator-1")
        assert out["new_key_opens"] is True and out["old_key_opens"] is False
    finally:
        v.close()
    v = _vault(path, passphrase=third)
    try:
        assert v.get("note", "second", scope="other").content == VALUE
        assert v.verify_audit_chain()
    finally:
        v.close()


@needs_sqlcipher
def test_a_rekey_killed_after_the_page_key_changed_is_finished_by_the_next_writable_open(tmp_path):
    path = tmp_path / "v.sqlite"
    v = _vault(path)
    _plant(v)
    v.rekey(NEW, author_id="operator-1")
    v.close()
    # What a kill leaves between the page key change and the commit that records it: the pages are
    # under the new key and the key wrap is still filed as pending.
    raw = _keyed(path, NEW)
    raw.execute("UPDATE vault_meta SET key = 'key_wrap_pending' WHERE key = 'key_wrap'")
    raw.commit()
    raw.close()
    ro = _vault(path, passphrase=NEW, read_only=True)
    try:
        assert ro.get("note", "first").content == VALUE
    finally:
        ro.close()
    v = _vault(path, passphrase=NEW)
    try:
        names = {r[0] for r in v._conn.execute("SELECT key FROM vault_meta WHERE key LIKE 'key_wrap%'").fetchall()}
        assert names == {"key_wrap"}
        assert v.get("note", "first").content == VALUE
        assert v.verify_audit_chain()
        resumed = [e for e in v.list_audit_events(limit=50) if e.action == "rekey" and e.metadata.get("resumed")]
        assert len(resumed) == 1
    finally:
        v.close()


def test_rekey_is_refused_on_a_vault_without_page_encryption(tmp_path, monkeypatch):
    monkeypatch.setattr(vault_module, "sqlcipher3", sqlite3)
    monkeypatch.setattr(vault_module, "_sqlcipher_available", lambda: False)
    monkeypatch.setenv("KIBISIS_ALLOW_PLAINTEXT", "1")
    v = _vault(tmp_path / "v.sqlite")
    try:
        with pytest.raises(ValueError, match="SQLCipher"):
            v.rekey(NEW, author_id="operator-1")
    finally:
        v.close()


def test_keyfile_rotation_stages_a_new_key_and_replaces_the_old_file_only_on_commit(tmp_path):
    from kibisis import keys

    keyfile = tmp_path / "vault.key"
    keys.generate_keyfile(str(keyfile))
    old = keys.resolve_passphrase(env={"KIBISIS_PASSPHRASE_FILE": str(keyfile)})
    pending, new = keys.stage_keyfile_rotation(str(keyfile))
    assert new and new != old
    assert keys.resolve_passphrase(env={"KIBISIS_PASSPHRASE_FILE": str(keyfile)}) == old  # not yet
    assert os.stat(pending).st_mode & 0o777 == 0o600
    keys.commit_keyfile_rotation(str(keyfile))
    assert not os.path.exists(pending)
    assert keys.resolve_passphrase(env={"KIBISIS_PASSPHRASE_FILE": str(keyfile)}) == new
    assert os.stat(keyfile).st_mode & 0o777 == 0o600


# --- build item 7: the evidence record ---------------------------------------------------------------


def _purge_with_everything(tmp_path):
    """A purge that finds entries by entry, by value and by pattern, with a marker in a key and in a
    category, then rotates the key. Returns (record, evidence file path, vault path)."""
    path = tmp_path / "v.sqlite"
    evidence = tmp_path / "evidence.json"
    v = _vault(path)
    try:
        _plant(v)
        v.remember(CATEGORY_MARKER, KEY_MARKER, VALUE + " (third copy)", origin="user", author_id="person")
        record = v.spill_purge(
            incident_id="INC-0004", author_id="operator-1", entries=[(CATEGORY_MARKER, KEY_MARKER, "default")],
            values=[VALUE], pattern=PATTERN, new_passphrase=NEW, evidence_path=evidence, origin="user",
        )
    finally:
        v.close()
    return record, evidence, path


@needs_sqlcipher
def test_the_evidence_record_validates_and_holds_none_of_the_planted_strings(tmp_path):
    record, evidence, path = _purge_with_everything(tmp_path)
    on_disk = json.loads(evidence.read_text())
    assert on_disk == record
    assert os.stat(evidence).st_mode & 0o777 == 0o600
    assert record["schema"] == EVIDENCE_SCHEMA_ID
    assert validate_evidence_record(record) == []
    text = _record_strings(record)
    for planted in (*WORDS, VALUE.lower(), KEY_MARKER, CATEGORY_MARKER, PATTERN, OLD.lower(), NEW.lower(),
                    hashlib.sha256(VALUE.encode()).hexdigest()):
        assert planted not in text, planted
    assert record["rekey"]["performed"] is True
    assert record["rekey"]["old_key_opens"] is False and record["rekey"]["new_key_opens"] is True
    assert record["counts"]["entries_deleted"] == 4
    # No journal row holds the value or the pattern, so the content check passes. The journal still
    # names the purged entries (category and key in clear); that is counted under "outstanding".
    assert record["after_check"]["passed"] is True
    assert record["after_check"]["journal"] == 0
    codes = {item["code"]: item["count"] for item in record["outstanding"]}
    assert codes["journal_names_retained"] > 0
    assert "copies_not_tracked" in codes
    v = _vault(path, passphrase=NEW)
    try:
        assert v.verify_audit_chain()
        assert v.verify_evidence_record(record) is True
        tampered = json.loads(json.dumps(record))
        tampered["counts"]["entries_deleted"] = 0
        assert v.verify_evidence_record(tampered) is False
        event = [e for e in v.list_audit_events(limit=200) if e.action == "spill_purge"][-1]
        assert event.sequence == record["journal"]["sequence"] and event.event_hash == record["journal"]["event_hash"]
        assert KEY_MARKER not in json.dumps(event.metadata) and event.key == "INC-0004"
    finally:
        v.close()


@needs_sqlcipher
def test_the_schema_is_a_json_schema_the_record_passes(tmp_path):
    jsonschema = pytest.importorskip("jsonschema")
    record, _, _ = _purge_with_everything(tmp_path)
    schema = evidence_schema()
    jsonschema.Draft202012Validator.check_schema(schema)
    jsonschema.validate(record, schema)
    broken = dict(record, extra_field="content could hide here")
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(broken, schema)
    assert validate_evidence_record(broken) != []
    assert validate_evidence_record({k: v for k, v in record.items() if k != "after_check"}) != []


@needs_sqlcipher
def test_the_record_is_mirrored_to_argus_and_the_chain_verifies(tmp_path, monkeypatch):
    argus_ledger = pytest.importorskip("argus_ledger")
    ledger_path = tmp_path / "argus.jsonl"
    monkeypatch.setenv("ARGUS_LEDGER_PATH", str(ledger_path))
    record, evidence, _ = _purge_with_everything(tmp_path)
    ledger = argus_ledger.AppendOnlyLedger(str(ledger_path))
    report = ledger.verify_chain()
    assert getattr(report, "ok", getattr(report, "valid", None)) is True, report
    events = [e for e in ledger.iter_events() if e.event_type == "kibisis.spill_purge"]
    assert len(events) == 1
    payload = events[0].payload
    assert payload["record_sha256"] == hashlib.sha256(evidence.read_bytes()).hexdigest()
    assert payload["incident_id"] == "INC-0004" and payload["record_id"] == record["record_id"]
    ledger_text = ledger_path.read_text().lower()
    for planted in (*WORDS, KEY_MARKER, CATEGORY_MARKER):
        assert planted not in ledger_text, planted


def test_the_command_line_refuses_to_run_without_a_terminal(tmp_path, capsys):
    from kibisis.__main__ import main

    rc = main(["spill-purge", "--db", str(tmp_path / "v.sqlite"), "--incident", "INC-0005",
               "--entry", "note", "first", "--evidence", str(tmp_path / "evidence.json")])
    assert rc == 3
    assert "terminal" in capsys.readouterr().err.lower()
    assert not (tmp_path / "v.sqlite").exists() and not (tmp_path / "evidence.json").exists()
