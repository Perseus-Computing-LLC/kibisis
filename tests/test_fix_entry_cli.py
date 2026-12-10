"""Tests added with the repair of the entry-point findings (E2-01 to E2-13 without E2-08 and E2-10,
T2-04, T2-05). The finding tests themselves are in ``tests/test_r2pass_entry.py``; this file holds
what those do not show: the method the dry run asks (``upgrade_pending``), the refusals at the
vault API, the cases beside each repaired one, and that a refused command asked nothing and changed
nothing.

Everything is in-process: the subcommands are called as ``main([...])`` with the terminal check and
the prompts replaced by monkeypatch. Every vault lives under ``tmp_path``; passphrases, values and
signing keys are made up or generated here.
"""
from __future__ import annotations

import builtins
import getpass
import hashlib
import json
import os
import shutil
from pathlib import Path
from typing import Any, Dict, List, Sequence

import pytest

from kibisis import __main__ as cli
from kibisis import keys as keyfiles
from kibisis._vault_spill import refuse_ids_that_hold_a_value
from kibisis.vault import SQLiteMemoryVault

PASS_A = "fix-entry-throwaway-passphrase-A-2207"
PASS_B = "fix-entry-throwaway-passphrase-B-6113"
SECRET = "QX-purged-value-80412-marker"
CONTENT = "entry-content-marker-90210 gate opens"
FIXTURE = Path(__file__).parent / "fixtures" / "releases" / "vault-0.1.0a21-fallback.sqlite"
FIXTURE_PASS = "a21 fixture passphrase (test only)"


# --- helpers ----------------------------------------------------------------------------------------


def _files(db: Path) -> Dict[str, str]:
    """sha256 of every file whose name starts with the vault file name (-wal and -shm included)."""
    return {
        p.name: hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(db.parent.iterdir()) if p.name.startswith(db.name) and p.is_file()
    }


def _main(db: Path) -> str:
    return hashlib.sha256(Path(db).read_bytes()).hexdigest()


def _open(db, passphrase=PASS_A, **kw):
    return SQLiteMemoryVault(str(db), passphrase=passphrase, auto_gate=False, verification_quorum=1, **kw)


def _make(db: Path, passphrase: str = PASS_A, key: str = "k1", content: str = CONTENT) -> None:
    v = _open(db, passphrase)
    try:
        v.remember("note", key, content, origin="user", author_id="op")
        v.remember("note", key + "-spill", SECRET, origin="user", author_id="op")
    finally:
        v.close()


def _a21(tmp_path, name="a21.sqlite") -> Path:
    db = tmp_path / name
    shutil.copyfile(FIXTURE, db)
    return db


def _state(db, passphrase=PASS_A):
    """What a refused command must leave alone: journal rows, redaction marks, entries, chain result."""
    v = SQLiteMemoryVault(str(db), passphrase=passphrase, auto_gate=False)
    try:
        redacted = f"SELECT sequence FROM audit_journal WHERE {v._journal_redacted_sql()} ORDER BY sequence"
        return {
            "journal": [tuple(r) for r in v._conn.execute("SELECT sequence, event_hash FROM audit_journal ORDER BY sequence")],
            "redacted": [int(r[0]) for r in v._conn.execute(redacted)],
            "entries": [tuple(r) for r in v._conn.execute(
                "SELECT scope, category, key, archived, version FROM entities ORDER BY scope, category, key")],
            "chain": bool(v.verify_audit_chain()),
        }
    finally:
        v.close()


class _Asked:
    def __init__(self, answers: Sequence[str]) -> None:
        self.answers, self.questions = list(answers), []

    def __call__(self, prompt: str = "") -> str:
        self.questions.append(prompt)
        if not self.answers:
            raise EOFError
        return self.answers.pop(0)


class _Run:
    def __init__(self, rc, out, err, questions):
        self.rc, self.out, self.err, self.questions = rc, out, err, questions
        self.text = out + err + " ".join(questions)


def _cli(monkeypatch, capsys, argv, *, tty=True, inputs=(), secrets=()) -> _Run:
    asked, typed = _Asked(inputs), _Asked(secrets)
    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: tty, raising=False)
    monkeypatch.setattr(builtins, "input", asked)
    monkeypatch.setattr(getpass, "getpass", typed)
    capsys.readouterr()
    try:
        rc: Any = cli.main([str(a) for a in argv])
    except SystemExit as exc:
        rc = f"SystemExit({exc.code})"
    except BaseException as exc:  # noqa: BLE001 - an exception here is a traceback at a real terminal
        rc = f"RAISED {type(exc).__name__}: {exc}"
    cap = capsys.readouterr()
    return _Run(rc, cap.out, cap.err, asked.questions + typed.questions)


@pytest.fixture()
def env(monkeypatch):
    for name in ("KIBISIS_PASSPHRASE_FILE", "KIBISIS_SOURCE_PASSPHRASE_FILE", "KIBISIS_SCOPE", "KIBISIS_DB",
                 "KIBISIS_DB_PATH", "KIBISIS_ALLOW_PLAINTEXT", "KIBISIS_REQUIRE_FIPS"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("KIBISIS_PASSPHRASE", PASS_A)
    monkeypatch.setattr(cli, "account_identity", lambda: "op-fix")


def _pem_keys(tmp_path) -> Dict[str, Path]:
    from cryptography.hazmat.primitives import serialization as s
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

    ed = ed25519.Ed25519PrivateKey.generate()
    p384 = ec.generate_private_key(ec.SECP384R1())
    r = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def private(k):
        return k.private_bytes(s.Encoding.PEM, s.PrivateFormat.PKCS8, s.NoEncryption())

    def public(k):
        return k.public_key().public_bytes(s.Encoding.PEM, s.PublicFormat.SubjectPublicKeyInfo)

    blobs = {
        "ed.priv": private(ed), "ed.pub": public(ed), "p384.priv": private(p384), "p384.pub": public(p384),
        "rsa.priv": private(r), "rsa.pub": public(r), "text": b"this is not a key\n", "empty": b"",
    }
    out = {}
    for name, data in blobs.items():
        out[name] = tmp_path / f"key-{name}.pem"
        out[name].write_bytes(data)
    return out


# === E2-06 / D2: upgrade_pending and the dry run =====================================================


def test_upgrade_pending_names_what_a_writable_open_adds_to_the_older_file(tmp_path, env):
    """D2, the required test. On a copy of the 0.1.0a21 file ``upgrade_pending()`` is non-empty on a
    read-only handle and the file stays byte-identical; after one writable open and close it is empty
    on a new read-only handle; on a vault the current code created it is empty."""
    f = _a21(tmp_path)
    v = SQLiteMemoryVault(str(f), passphrase=FIXTURE_PASS, auto_gate=False, read_only=True)
    try:
        pending = v.upgrade_pending()
    finally:
        v.close()
    assert pending and all(isinstance(reason, str) and reason for reason in pending)
    text = "; ".join(pending)
    for table in ("audit_redactions", "merge_conflicts", "merge_peers"):
        assert f"table {table} is missing" in text, text
    for column in ("commitment_salt", "locator_commitment", "value_commitment", "meta_commitment", "redacted"):
        assert f"column audit_journal.{column} is missing" in text, text
    assert "vault_id" in text
    assert _main(f) == _main(FIXTURE)

    SQLiteMemoryVault(str(f), passphrase=FIXTURE_PASS, auto_gate=False).close()  # the upgrade
    assert _main(f) != _main(FIXTURE)
    v = SQLiteMemoryVault(str(f), passphrase=FIXTURE_PASS, auto_gate=False, read_only=True)
    try:
        assert v.upgrade_pending() == []
    finally:
        v.close()

    new = tmp_path / "new.sqlite"
    _make(new)
    for read_only in (True, False):
        v = _open(new, read_only=read_only)
        try:
            assert v.upgrade_pending() == [], read_only
        finally:
            v.close()


@pytest.mark.parametrize("older", ["target", "source"])
def test_merge_dry_run_refuses_the_older_file_and_names_which_vault(older, tmp_path, monkeypatch, capsys, env):
    """D2. ``merge --dry-run`` with one vault written by 0.1.0a21 and one current vault: exit 2, the
    refusal names the vault (target or source) and says why, nothing on stdout, both main files
    byte-identical and no -wal or -shm file left beside the current vault."""
    monkeypatch.setenv("KIBISIS_PASSPHRASE", FIXTURE_PASS)
    old, current = _a21(tmp_path, "old.sqlite"), tmp_path / "current.sqlite"
    _make(current, FIXTURE_PASS)
    before = (_files(old), _files(current))
    target, source = (old, current) if older == "target" else (current, old)
    run = _cli(monkeypatch, capsys, ["merge", "--target", target, "--source", source, "--dry-run"], tty=False)
    assert run.rc == 2, (run.rc, run.err)
    assert run.out == ""
    assert run.err.startswith(f"refused ({older}):"), run.err
    assert "older release" in run.err and "first writable open upgrades" in run.err
    assert "Nothing was changed" in run.err
    assert FIXTURE_PASS not in run.text
    assert (_files(old), _files(current)) == before


def test_merge_dry_run_works_once_the_older_file_was_upgraded(tmp_path, monkeypatch, capsys, env):
    """D2, the other side: after one writable open of the 0.1.0a21 file the same dry run gives its
    report with exit 0 and leaves both files byte-identical."""
    monkeypatch.setenv("KIBISIS_PASSPHRASE", FIXTURE_PASS)
    old, current = _a21(tmp_path, "old.sqlite"), tmp_path / "current.sqlite"
    _make(current, FIXTURE_PASS)
    SQLiteMemoryVault(str(old), passphrase=FIXTURE_PASS, auto_gate=False).close()
    before = (_files(old), _files(current))
    run = _cli(monkeypatch, capsys, ["merge", "--target", old, "--source", current, "--dry-run"], tty=False)
    assert run.rc == 0, run.err
    assert json.loads(run.out)["dry_run"] is True
    assert (_files(old), _files(current)) == before


def test_merge_without_dry_run_still_upgrades_and_merges_the_older_file(tmp_path, monkeypatch, capsys, env):
    """The refusal is the dry run's alone: a merge a person confirms upgrades the 0.1.0a21 target
    as before and its journal verifies afterwards."""
    monkeypatch.setenv("KIBISIS_PASSPHRASE", FIXTURE_PASS)
    old, current = _a21(tmp_path, "old.sqlite"), tmp_path / "current.sqlite"
    _make(current, FIXTURE_PASS)
    run = _cli(monkeypatch, capsys, ["merge", "--target", old, "--source", current, "--yes"])
    assert run.rc == 0, run.err
    assert json.loads(run.out)["dry_run"] is False
    assert _state(old, FIXTURE_PASS)["chain"]


# === E2-07 / D3: the conflicts listing ==============================================================


def test_conflicts_listing_reads_through_a_read_only_handle_and_resolve_through_a_writable_one(
        tmp_path, monkeypatch, capsys, env):
    """D3. Listing opens the vault with ``read_only=True``; ``--resolve`` opens it for writing."""
    db = tmp_path / "a.sqlite"
    _make(db)
    seen: List[Dict[str, Any]] = []
    real = cli.open_vault

    def spy(*args, **kw):
        seen.append(dict(kw))
        return real(*args, **kw)

    monkeypatch.setattr(cli, "open_vault", spy)
    run = _cli(monkeypatch, capsys, ["conflicts", "--db", db], tty=False)
    assert run.rc == 0 and json.loads(run.out) == []
    assert [kw.get("read_only") for kw in seen] == [True]
    seen.clear()
    run = _cli(monkeypatch, capsys, ["conflicts", "--db", db, "--resolve", "no-such-conflict", "--yes"])
    assert run.rc == 2, (run.rc, run.err)
    assert [bool(kw.get("read_only")) for kw in seen] == [False]


# === E2-13 / D8: confidential content in the listing ================================================


def _conflict(tmp_path, local_label, peer_label):
    va, vb = _open(tmp_path / "a.sqlite"), _open(tmp_path / "b.sqlite", PASS_B)
    try:
        va.remember("doc", "shared", "local " + CONTENT, origin="user", author_id="op-a", metadata=local_label)
        vb.remember("doc", "shared", "peer " + CONTENT, origin="user", author_id="op-b", metadata=peer_label)
        va.merge_from(vb, author_id="op-a", origin="user")
    finally:
        va.close()
        vb.close()
    return tmp_path / "a.sqlite"


@pytest.mark.parametrize("labelled", ["both", "local", "peer"])
def test_conflicts_listing_hides_every_side_when_one_is_labelled_and_show_content_prints_it(
        labelled, tmp_path, monkeypatch, capsys, env):
    """D8. One side labelled confidential hides the content of every side (the screen's rule), with
    the screen's wording for hidden text; the names and digests are still listed; ``--show-content``
    prints the content."""
    label = {"sensitivity": "Confidential "}  # the predicate strips and lower-cases, as the screen's does
    db = _conflict(tmp_path, label if labelled != "peer" else None, label if labelled != "local" else None)
    run = _cli(monkeypatch, capsys, ["conflicts", "--db", db], tty=False)
    assert run.rc == 0
    listed = json.loads(run.out)
    assert len(listed) == 1 and CONTENT not in run.text
    item = listed[0]
    assert (item["category"], item["key"]) == ("doc", "shared") and item["conflict_id"]
    for side in ("local", "peer"):
        assert item[side]["content"].startswith("(hidden: labelled confidential"), item[side]["content"]
    shown = _cli(monkeypatch, capsys, ["conflicts", "--db", db, "--show-content"], tty=False)
    assert shown.rc == 0
    full = json.loads(shown.out)[0]
    assert full["local"]["content"] == "local " + CONTENT and full["peer"]["content"] == "peer " + CONTENT
    for side in ("local", "peer"):  # only the content differs between the two listings
        assert {k: v for k, v in item[side].items() if k != "content"} == \
               {k: v for k, v in full[side].items() if k != "content"}


def test_conflicts_listing_prints_content_that_carries_no_label(tmp_path, monkeypatch, capsys, env):
    """D8, the control: a conflict with no confidential side is listed with its content, as before."""
    db = _conflict(tmp_path, None, {"sensitivity": "internal"})
    run = _cli(monkeypatch, capsys, ["conflicts", "--db", db], tty=False)
    item = json.loads(run.out)[0]
    assert item["local"]["content"] == "local " + CONTENT and item["peer"]["content"] == "peer " + CONTENT


def test_the_listing_uses_the_predicate_and_the_wording_of_the_screen():
    """D8. The predicate is a copy of the screen's; this keeps the two from drifting apart."""
    tui = pytest.importorskip("kibisis.tui")
    for metadata in ({"sensitivity": "confidential"}, {"sensitivity": " CONFIDENTIAL "}, {"sensitivity": "public"},
                     {"sensitivity": None}, {}, None, "confidential", ["sensitivity"], {"sensitivity": 5}):
        assert cli._labelled_confidential(metadata) == tui._is_confidential(metadata), metadata
    stem = "(hidden: labelled confidential; "
    assert tui._HIDDEN.startswith(stem) and cli._HIDDEN_CONTENT.startswith(stem)


# === E2-04 / D9: a passphrase after an option =======================================================


@pytest.mark.parametrize("argv_tail", [
    ["--source-passphrase", "{p}"],
    ["--target-passphrase", "{p}"],
    ["--passphrase", "{p}"],
    ["--source-passphrase={p}"],
    ["--passphrase={p}"],
    ["--source-passphrase", "-{p}"],          # a passphrase that starts with a dash
    ["--source-passphrase", "{p}", "--yes"],  # further options after it
    ["--source-passphrase"],                  # nothing after it
])
def test_merge_refuses_a_passphrase_option_with_a_fixed_text(argv_tail, tmp_path, monkeypatch, capsys, env):
    """D9. The three options are refused with exit 2 and one fixed text that names the key-file
    option; what followed the option is not printed and neither vault is touched."""
    t, s = tmp_path / "t.sqlite", tmp_path / "s.sqlite"
    _make(t)
    _make(s, PASS_B, key="other")
    before = (_files(t), _files(s))
    tail = [part.format(p=PASS_B) for part in argv_tail]
    run = _cli(monkeypatch, capsys, ["merge", "--target", t, "--source", s, "--dry-run"] + tail, tty=False)
    assert run.rc == "SystemExit(2)", run.rc
    assert run.out == "" and PASS_B not in run.text and PASS_A not in run.text
    assert run.err.startswith("refused: merge takes no passphrase on the command line")
    assert "--source-passphrase-file" in run.err
    assert (_files(t), _files(s)) == before
    fixed = _cli(monkeypatch, capsys, ["merge", "--target", t, "--source", s, "--source-passphrase", "another"],
                 tty=False)
    assert fixed.err == run.err


def test_merge_help_lists_no_option_that_takes_a_passphrase(monkeypatch, capsys, env):
    """D9. The refusing options are not offered: the help names the key-file option only."""
    run = _cli(monkeypatch, capsys, ["merge", "--help"])
    assert "--source-passphrase-file" in run.out
    assert "--source-passphrase " not in run.out and "--target-passphrase" not in run.out
    assert "--passphrase " not in run.out and "[--passphrase" not in run.out


def test_merge_short_forms_of_the_passphrase_options_print_no_passphrase(tmp_path, monkeypatch, capsys, env):
    """D9, beside the three options: a short form that names one of them alone (``--pass``,
    ``--target-pass``) gets the fixed refusal; one that could also be the key-file option
    (``--source-pass``) is an argument error. Neither prints what followed, neither touches a vault;
    short forms of the other options (``--dry`` for ``--dry-run``) work as before."""
    t, s = tmp_path / "t.sqlite", tmp_path / "s.sqlite"
    _make(t)
    _make(s, key="other")
    before = (_files(t), _files(s))
    base = ["merge", "--target", t, "--source", s]
    for short in ("--pass", "--target-pass"):
        run = _cli(monkeypatch, capsys, base + ["--dry-run", short, PASS_B], tty=False)
        assert run.rc == "SystemExit(2)", (short, run.rc)
        assert run.err.startswith("refused: merge takes no passphrase on the command line"), (short, run.err)
        assert PASS_B not in run.text and run.out == ""
    run = _cli(monkeypatch, capsys, base + ["--dry-run", "--source-pass", PASS_B], tty=False)
    assert run.rc == "SystemExit(2)", run.rc
    assert PASS_B not in run.text and run.out == ""
    assert (_files(t), _files(s)) == before
    run = _cli(monkeypatch, capsys, base + ["--dry"], tty=False)
    assert run.rc == 0 and json.loads(run.out)["dry_run"] is True, run.err


# === E2-05 / D6: an incident id or author id that holds the value ===================================


def test_refuse_ids_that_hold_a_value_compares_case_folded_and_names_no_value():
    """D6. The rule itself: an id that contains a value (case-folded), or that the pattern matches
    when a pattern is passed, is refused with a ``ValueError`` whose text holds neither; other ids
    pass."""
    refuse_ids_that_hold_a_value("INC-7", "op", [SECRET], None)
    refuse_ids_that_hold_a_value("INC-7", "op", [SECRET])
    refuse_ids_that_hold_a_value("INC-80412-x", "op", [])  # no pattern passed: only the values count
    refuse_ids_that_hold_a_value("INC-7", "op", [], "marker-xyz")
    refuse_ids_that_hold_a_value("INC-7", "op", ["", SECRET], None)  # an empty value matches nothing
    cases = [
        ("inc-" + SECRET.lower(), "op", [SECRET], None, "incident id"),
        (SECRET.upper(), "op", [SECRET], None, "incident id"),
        ("INC-7", "op:" + SECRET, [SECRET], None, "author id"),
        ("INC-80412-x", "op", [], "80412", "incident id"),
        ("INC-7", "team-MARKER", [], "marker", "author id"),
    ]
    for incident, author, values, pattern, which in cases:
        with pytest.raises(ValueError) as refused:
            refuse_ids_that_hold_a_value(incident, author, values, pattern)
        text = str(refused.value)
        assert which in text and "Nothing was changed" in text
        assert SECRET.lower() not in text.lower() and (pattern is None or pattern not in text.lower()), text


@pytest.mark.parametrize("how", ["value", "entry", "pattern", "author"])
def test_spill_purge_method_refuses_an_id_that_holds_the_value_and_changes_nothing(how, tmp_path, env):
    """D6, at the vault API: the refusal comes before the write transaction whether the value is
    typed, is the content of a named entry, or is a string the pattern locates in the vault; and
    for the author id as for the incident id. The journal, the entries and the files beside the
    vault are as before and no evidence file is written."""
    db, ev = tmp_path / "a.sqlite", tmp_path / "ev.json"
    _make(db)
    before = _state(db)
    v = _open(db)
    try:
        kwargs: Dict[str, Any] = {"incident_id": SECRET.lower(), "author_id": "op"}
        if how == "value":
            kwargs["values"] = [SECRET]
        elif how == "entry":
            kwargs["entries"] = [("note", "k1-spill", "default")]
        elif how == "pattern":
            kwargs["pattern"] = "80412"  # locates the entry whose content is SECRET
        else:
            kwargs.update(values=[SECRET], incident_id="INC-7", author_id="op:" + SECRET)
        with pytest.raises(ValueError) as refused:
            v.spill_purge(evidence_path=str(ev), origin="user", **kwargs)
        assert SECRET.lower() not in str(refused.value).lower()
        assert v.get("note", "k1-spill", scope="default") is not None
    finally:
        v.close()
    assert _state(db) == before and not ev.exists()


def test_spill_purge_command_refuses_before_the_question_and_writes_no_evidence(tmp_path, monkeypatch, capsys, env):
    """D6, at the command: an incident id that holds the typed value (other letter case) is refused
    with exit 2 before "Type the incident id"; the value is not printed and nothing is written."""
    db, ev = tmp_path / "a.sqlite", tmp_path / "ev.json"
    _make(db)
    before = _state(db)
    incident = SECRET.swapcase()
    run = _cli(monkeypatch, capsys, ["spill-purge", "--db", db, "--incident", incident, "--value", "1", "--evidence", ev],
               inputs=[incident], secrets=[SECRET])
    assert run.rc == 2, (run.rc, run.err)
    assert run.err.strip().startswith("refused:") and "incident id" in run.err
    assert not [q for q in run.questions if "incident id" in q]
    assert SECRET not in run.out and SECRET not in run.err
    assert _state(db) == before and not ev.exists()


def test_spill_purge_command_refuses_an_incident_id_the_typed_pattern_matches(tmp_path, monkeypatch, capsys, env):
    """D6, at the command: an incident id the typed pattern matches is refused with exit 2 before
    "Type the incident id"; the pattern is not printed and nothing is written. ``spill_purge``
    called directly makes the same comparison (next test)."""
    db, ev = tmp_path / "a.sqlite", tmp_path / "ev.json"
    _make(db)
    before = _state(db)
    run = _cli(monkeypatch, capsys, ["spill-purge", "--db", db, "--incident", "INC-QZX7731-2", "--pattern", "--evidence", ev],
               inputs=["INC-QZX7731-2"], secrets=["qzx7731"])
    assert run.rc == 2, (run.rc, run.err)
    assert run.err.strip().startswith("refused:") and "incident id matches the pattern" in run.err
    assert not [q for q in run.questions if "incident id" in q]
    assert "qzx7731" not in (run.out + run.err).lower()
    assert _state(db) == before and not ev.exists()


def test_spill_purge_method_refuses_an_id_its_pattern_matches_and_writes_nothing(tmp_path, env):
    """D6, at the vault method: an incident id or an author id the pattern matches is a ValueError
    that names which id and not the pattern, and the file's rows are as before. Fails at c780216,
    where the method compared the ids with the located values only."""
    db = tmp_path / "a.sqlite"
    _make(db)
    before = _state(db)
    vault = SQLiteMemoryVault(str(db), passphrase=PASS_A, auto_gate=False)
    try:
        for incident, author, label in (("INC-QZX7731-2", "op", "incident id"), ("INC-2", "op-qzx7731", "author id")):
            with pytest.raises(ValueError, match=f"the {label} matches the pattern") as refusal:
                vault.spill_purge(incident_id=incident, author_id=author, pattern="qzx7731", origin="user")
            assert "qzx7731" not in str(refusal.value).lower().replace(incident.lower(), "").replace(author.lower(), "")
    finally:
        vault.close()
    assert _state(db) == before


# === E2-02 / D5: rows and entries that do not exist =================================================


def test_redact_journal_names_the_missing_rows_and_redacts_none_of_the_rest(tmp_path, monkeypatch, capsys, env):
    """D5. One row that exists and two that do not: exit 2 before the question, the missing numbers
    named, the row that exists not redacted."""
    db = tmp_path / "a.sqlite"
    _make(db)
    before = _state(db)
    run = _cli(monkeypatch, capsys, ["redact-journal", "--db", db, "--incident", "INC-1", "--sequence", "1",
                                     "--sequence=-3", "--sequence", "4411"], inputs=["INC-1"])
    assert run.rc == 2, (run.rc, run.err)
    assert run.questions == []
    assert "no journal row with sequence -3, 4411" in run.err and "nothing was changed" in run.err
    assert _state(db) == before


def test_redact_journal_of_a_row_already_redacted_is_a_no_op_and_says_so(tmp_path, monkeypatch, capsys, env):
    """D5. A row that is already redacted stays a no-op with exit 0, and the output line says so."""
    db = tmp_path / "a.sqlite"
    _make(db)
    first = _cli(monkeypatch, capsys, ["redact-journal", "--db", db, "--incident", "INC-1", "--sequence", "1"],
                 inputs=["INC-1"])
    assert first.rc == 0 and "redacted 1 row(s)" in first.err and "already redacted" not in first.err
    once = _state(db)
    assert once["redacted"] == [1] and once["chain"]
    again = _cli(monkeypatch, capsys, ["redact-journal", "--db", db, "--incident", "INC-2", "--sequence", "1"],
                 inputs=["INC-2"])
    assert again.rc == 0, again.err
    assert "redacted 0 row(s)" in again.err and "already redacted, left as they were: 1" in again.err
    twice = _state(db)
    assert twice["redacted"] == [1] and twice["chain"]


def test_journal_rows_named_reads_only(tmp_path, env):
    """D5. The lookup the command uses: numbers that name a row map to whether it is redacted; zero,
    negative and unused numbers are left out; it works on a read-only handle."""
    db = tmp_path / "a.sqlite"
    _make(db)
    v = _open(db)
    try:
        v.redact_journal_rows(incident_id="INC-1", author_id="op", sequences=[2], origin="user")
    finally:
        v.close()
    main_before = _main(db)
    ro = _open(db, read_only=True)
    try:
        assert ro.journal_rows_named([1, 2, 0, -1, 99999, 2]) == {1: False, 2: True}
        assert ro.journal_rows_named([]) == {}
    finally:
        ro.close()
    assert _main(db) == main_before


def test_spill_purge_refuses_when_one_named_entry_is_missing_and_purges_none(tmp_path, monkeypatch, capsys, env):
    """D5. One entry that exists and one that does not: exit 2 before anything is typed or purged,
    the missing name printed, the entry that exists still there, no evidence file."""
    db, ev = tmp_path / "a.sqlite", tmp_path / "ev.json"
    _make(db)
    before = _state(db)
    run = _cli(monkeypatch, capsys, ["spill-purge", "--db", db, "--incident", "INC-1", "--scope", "default",
                                     "--entry", "note", "k1-spill", "--entry", "note", "no-such-key",
                                     "--evidence", ev], inputs=["INC-1"])
    assert run.rc == 2, (run.rc, run.err)
    assert run.questions == []
    assert "no entry note:no-such-key [scope=default]" in run.err and "k1-spill" not in run.err
    assert "nothing was purged" in run.err
    assert _state(db) == before and not ev.exists()


# === E2-01 / D11 and E2-03 / D10 ===================================================================


@pytest.mark.parametrize("command", ["redact-journal", "spill-purge"])
def test_missing_vault_is_refused_before_any_question_and_before_the_key_file_is_read(
        command, tmp_path, monkeypatch, capsys, env):
    """D11. The refusal is the one the other subcommands print, nothing is asked and no directory or
    file appears."""
    gone = tmp_path / "nowhere" / "v.sqlite"
    argv = {
        "redact-journal": ["redact-journal", "--db", gone, "--incident", "INC-1", "--sequence", "1"],
        "spill-purge": ["spill-purge", "--db", gone, "--incident", "INC-1", "--value", "1",
                        "--evidence", tmp_path / "ev.json"],
    }[command]
    run = _cli(monkeypatch, capsys, argv + ["--redaction-key", tmp_path / "no-such-key.pem"],
               inputs=["INC-1"], secrets=[SECRET])
    assert run.rc == 2 and run.questions == []
    assert "refused: no vault at" in run.err and "nothing was created" in run.err
    assert sorted(p.name for p in tmp_path.iterdir()) == []


@pytest.mark.parametrize("command", ["redact-journal", "spill-purge"])
def test_end_of_input_at_the_incident_question_prints_the_mismatch_line(command, tmp_path, monkeypatch, capsys, env):
    """D10. End of input at the incident question: exit 2 and the line a mismatch prints; nothing
    changed and no evidence file."""
    db, ev = tmp_path / "a.sqlite", tmp_path / "ev.json"
    _make(db)
    before = _state(db)
    argv = {
        "redact-journal": ["redact-journal", "--db", db, "--incident", "INC-1", "--sequence", "1"],
        "spill-purge": ["spill-purge", "--db", db, "--incident", "INC-1", "--scope", "default",
                        "--entry", "note", "k1-spill", "--evidence", ev],
    }[command]
    run = _cli(monkeypatch, capsys, argv, inputs=[])
    assert run.rc == 2, run.rc
    assert run.err.strip().splitlines()[-1] == "refused: incident id did not match; nothing was changed"
    assert len(run.questions) == 1 and "incident id" in run.questions[0]
    assert _state(db) == before and not ev.exists()


# === E2-12 / D7: a journal that does not verify =====================================================


def test_redact_journal_gives_the_reason_verify_prints_and_asks_nothing(tmp_path, monkeypatch, capsys, env):
    """D7. On a journal that does not verify, ``redact-journal`` ends with exit 2 before the question,
    with the reason ``verify`` prints for the same vault, and changes nothing."""
    db = tmp_path / "edited.sqlite"
    v = _open(db)
    for k in ("one", "two", "three"):
        v.remember("note", k, f"text {k}", origin="user", author_id="op")
    v._conn.execute("UPDATE audit_journal SET key = 'rewritten' WHERE sequence = 1")
    v._conn.commit()
    v.close()
    verify = _cli(monkeypatch, capsys, ["verify", "--db", db])
    assert verify.rc == 1
    reason = json.loads(verify.out)["error"]
    assert reason
    rows = lambda: [tuple(r) for r in _rows(db)]  # noqa: E731
    before = rows()
    run = _cli(monkeypatch, capsys, ["redact-journal", "--db", db, "--incident", "INC-1", "--sequence", "2"],
               inputs=["INC-1"])
    assert run.rc == 2, (run.rc, run.err)
    assert run.questions == []
    assert "does not verify" in run.err and str(reason) in run.err and "nothing was changed" in run.err
    assert rows() == before


def _rows(db):
    v = SQLiteMemoryVault(str(db), passphrase=PASS_A, auto_gate=False, read_only=True)
    try:
        return v._conn.execute("SELECT sequence, event_hash, key FROM audit_journal ORDER BY sequence").fetchall()
    finally:
        v.close()


# === E2-09 / D12 and T2-05 / D14: key files are parsed when read ====================================


@pytest.mark.parametrize("name", ["text", "empty", "ed.pub", "rsa.priv"])
@pytest.mark.parametrize("command", ["redact-journal", "spill-purge", "merge"])
def test_a_file_that_is_not_a_private_signing_key_stops_the_command_before_it_asks_or_changes_anything(
        command, name, tmp_path, monkeypatch, capsys, env):
    """D12 and D14. On a current vault (rows that need no co-signature) a ``--redaction-key`` file
    that is text, empty, a public key or an RSA key ends each of the three commands with exit 2:
    nothing asked, nothing redacted, purged or merged, no evidence file."""
    K = _pem_keys(tmp_path)
    db, other, ev = tmp_path / "a.sqlite", tmp_path / "b.sqlite", tmp_path / "ev.json"
    _make(db)
    _make(other, key="only-b")
    before = (_state(db), _state(other))
    argv = {
        "redact-journal": ["redact-journal", "--db", db, "--incident", "INC-1", "--sequence", "1"],
        "spill-purge": ["spill-purge", "--db", db, "--incident", "INC-1", "--value", "1", "--evidence", ev],
        "merge": ["merge", "--target", db, "--source", other, "--yes"],
    }[command]
    run = _cli(monkeypatch, capsys, argv + ["--redaction-key", K[name]], inputs=["INC-1"], secrets=[SECRET])
    assert run.rc == 2, (run.rc, run.err)
    assert run.questions == [] and run.out == ""
    assert run.err.startswith("refused: --redaction-key needs a PEM private signing key"), run.err
    assert (_state(db), _state(other)) == before and not ev.exists()


@pytest.mark.parametrize("name", ["ed.priv", "p384.priv"])
def test_a_private_signing_key_is_accepted_on_rows_that_need_no_co_signature(name, tmp_path, monkeypatch, capsys, env):
    """D12, the other side: the two supported kinds of key pass the check and the command runs."""
    K = _pem_keys(tmp_path)
    db = tmp_path / "a.sqlite"
    _make(db)
    run = _cli(monkeypatch, capsys, ["redact-journal", "--db", db, "--incident", "INC-1", "--sequence", "1",
                                     "--redaction-key", K[name]], inputs=["INC-1"])
    assert run.rc == 0 and "redacted 1 row(s)" in run.err, run.err
    assert _state(db)["chain"]


def test_verify_parses_the_public_key_file_whatever_the_vault_holds(tmp_path, monkeypatch, capsys, env):
    """D12. On a vault with no co-signed record: a public key of a supported kind is accepted (exit
    0); a private key, an RSA public key, text and an empty file are refused with exit 2, nothing on
    stdout, and the vault's main file as it was."""
    K = _pem_keys(tmp_path)
    db = tmp_path / "a.sqlite"
    _make(db)
    main_before = _main(db)
    for name in ("ed.pub", "p384.pub"):
        run = _cli(monkeypatch, capsys, ["verify", "--db", db, "--redaction-pubkey", K[name]])
        assert run.rc == 0 and json.loads(run.out) == {"error": None, "journal_valid": True}, (name, run.err)
    for name in ("ed.priv", "p384.priv", "rsa.pub", "text", "empty"):
        run = _cli(monkeypatch, capsys, ["verify", "--db", db, "--redaction-pubkey", K[name]])
        assert run.rc == 2 and run.out == "", (name, run.rc, run.out)
        assert run.err.startswith("refused: --redaction-pubkey needs a PEM public key"), (name, run.err)
    assert _main(db) == main_before


# === E2-11 / D4: a vault this account cannot create side files for ===================================


def test_read_only_open_in_a_directory_without_write_permission_names_the_side_files(tmp_path, env):
    """D4. A WAL-mode vault in a directory this account cannot write to: the read-only open is
    refused with a text that names the -wal and -shm files and the directory, and does not speak of
    the passphrase. In a directory it can write to, a wrong passphrase is still a passphrase failure."""
    ro = tmp_path / "ro"
    ro.mkdir()
    db = ro / "v.sqlite"
    _make(db)
    assert sorted(p.name for p in ro.iterdir()) == ["v.sqlite"]
    os.chmod(ro, 0o555)
    try:
        if os.access(ro, os.W_OK):
            pytest.skip("this account can write to a directory of mode 0555")
        with pytest.raises(ValueError) as refused:
            _open(db, read_only=True)
        assert sorted(p.name for p in ro.iterdir()) == ["v.sqlite"]
    finally:
        os.chmod(ro, 0o755)
    text = str(refused.value)
    assert "-wal" in text and "-shm" in text and str(ro) in text
    assert "passphrase" not in text and PASS_A not in text

    with pytest.raises(ValueError) as wrong:
        _open(db, "not-the-passphrase-of-this-vault", read_only=True)
    assert "passphrase" in str(wrong.value)
    v = _open(db, read_only=True)  # the directory can be written to again: the open works
    try:
        assert v.verify_audit_chain()
    finally:
        v.close()


def test_verify_in_a_directory_without_write_permission_refuses_with_the_cause(tmp_path, monkeypatch, capsys, env):
    """D4, at the command: exit 2, the cause on stderr, nothing on stdout."""
    ro = tmp_path / "ro"
    ro.mkdir()
    db = ro / "v.sqlite"
    _make(db)
    os.chmod(ro, 0o555)
    try:
        if os.access(ro, os.W_OK):
            pytest.skip("this account can write to a directory of mode 0555")
        run = _cli(monkeypatch, capsys, ["verify", "--db", db])
    finally:
        os.chmod(ro, 0o755)
    assert run.rc == 2 and run.out == "", (run.rc, run.out, run.err)
    assert "-wal" in run.err and "passphrase" not in run.err


def test_side_files_of_a_read_only_open_are_removed_by_the_next_writable_open(tmp_path, monkeypatch, capsys, env):
    """D4, what the help text of ``verify`` says: the -wal and -shm files a read-only command may
    leave are removed when the next writer closes the vault, and the main file is as it was."""
    db = tmp_path / "a.sqlite"
    _make(db)
    before = _files(db)
    assert _cli(monkeypatch, capsys, ["verify", "--db", db]).rc == 0
    assert set(_files(db)) - set(before) <= {"a.sqlite-wal", "a.sqlite-shm"}
    _open(db).close()
    assert _files(db) == before


# === T2-04 / D13: Ctrl-C on the screen ==============================================================


@pytest.mark.parametrize("where", ["screen", "open"])
def test_tui_returns_130_on_keyboard_interrupt_and_closes_the_vault(where, tmp_path, monkeypatch, capsys, env):
    """D13. ``KeyboardInterrupt`` out of the screen (or while the vault is being opened) ends ``tui``
    with 130, prints nothing, and the vault that was opened is closed."""
    tui = pytest.importorskip("kibisis.tui")
    db = tmp_path / "a.sqlite"
    _make(db)
    monkeypatch.setattr(cli, "require_terminal", lambda name: None)
    monkeypatch.setattr(tui, "require_terminal", lambda name: None)
    opened: List[Any] = []
    real = cli.open_vault

    def opener(*args, **kw):
        if where == "open":
            raise KeyboardInterrupt
        opened.append(real(*args, **kw))
        return opened[-1]

    def interrupted(vault, **kw):
        raise KeyboardInterrupt

    monkeypatch.setattr(cli, "open_vault", opener)
    monkeypatch.setattr(tui, "run_tui", interrupted)
    run = _cli(monkeypatch, capsys, ["tui", "--db", db])
    assert run.rc == 130, run.rc
    assert run.out == "" and run.err == ""
    if where == "screen":
        assert len(opened) == 1
        with pytest.raises(Exception):  # the handle was closed: its connection takes no statement
            opened[0]._conn.execute("SELECT 1")
    assert _state(db)["chain"]


def test_keyfile_helper_is_importable_for_these_tests():
    """Keeps the import of ``kibisis.keys`` honest: the environment names the tests clear exist."""
    assert keyfiles.ENV_FILE == "KIBISIS_PASSPHRASE_FILE" and keyfiles.ENV_VALUE == "KIBISIS_PASSPHRASE"
