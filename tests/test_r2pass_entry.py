"""Second-pass review, cut 2 of 3 ("entry points"), prefix E2. Tree at commit 6ca2f51.

Test convention (the common brief):

- A finding test ASSERTS THE CORRECT BEHAVIOUR. It is red while the defect exists and carries
  ``@pytest.mark.xfail(strict=True, reason="E2-nn")`` so this file passes as a whole.
- Beside each finding test is a control ``test_control_...`` that passes and shows the fixture works.
- A check that held is a plain passing test ``test_pass_...``; the notes list it under "PASS checks".

Everything is in-process: the subcommands are called as ``main([...])`` with the terminal check and the
prompts replaced by monkeypatch, the screen is driven through ``run_tui`` with a recording window, the MCP
server through ``handle_request``. Every vault lives under ``tmp_path``; passphrases and values are made up.
The ``admit`` and review subcommands are not called.

After the review: all thirteen findings are repaired and no mark is left in this file, so the finding
docstrings describe the defect as it was at commit 6ca2f51.
"""
from __future__ import annotations

import builtins
import getpass
import hashlib
import json
import os
import re
import shutil
import unicodedata
from pathlib import Path
from typing import Any, Dict, List, Sequence

import pytest

from kibisis import __main__ as cli
from kibisis import keys as keyfiles
from kibisis._vault_merge import merge_vaults
from kibisis._vault_spill import validate_incident_id
from kibisis.vault import SQLiteMemoryVault

PASS_A = "r2-entry-throwaway-passphrase-A-7731"
PASS_B = "r2-entry-throwaway-passphrase-B-9402"
SECRET = "ZQ-purged-value-55817-marker"
CONTENT = "entry-content-marker-31337 lobby opens"
FIXTURE = Path(__file__).parent / "fixtures" / "releases" / "vault-0.1.0a21-fallback.sqlite"
FIXTURE_PASS = "a21 fixture passphrase (test only)"
INCIDENT_RULE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
BAD_INCIDENTS = ("INC-1\n", "INC 1", "x" * 65, ".x", "INC-\u0661")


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


def _journal_len(vault) -> int:
    return int(vault._conn.execute("SELECT COUNT(*) FROM audit_journal").fetchone()[0])


def _redacted(vault) -> List[int]:
    sql = f"SELECT sequence FROM audit_journal WHERE {vault._journal_redacted_sql()} ORDER BY sequence"
    return [int(r[0]) for r in vault._conn.execute(sql)]


def _snapshot(db, passphrase=PASS_A):
    """What a refused command must leave alone: journal rows, redaction marks, entries, chain result."""
    v = SQLiteMemoryVault(str(db), passphrase=passphrase, auto_gate=False)
    try:
        return {
            "journal": [tuple(r) for r in v._conn.execute("SELECT sequence, event_hash FROM audit_journal ORDER BY sequence")],
            "redacted": _redacted(v),
            "entries": [tuple(r) for r in v._conn.execute(
                "SELECT scope, category, key, archived, version FROM entities ORDER BY scope, category, key")],
            "chain": bool(v.verify_audit_chain()),
        }
    finally:
        v.close()


def _journal_text(db, passphrase=PASS_A) -> str:
    v = SQLiteMemoryVault(str(db), passphrase=passphrase, auto_gate=False)
    try:
        return "\n".join(" ".join(str(x) for x in tuple(r)) for r in v._conn.execute("SELECT * FROM audit_journal"))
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

    @property
    def clean(self) -> bool:
        """The command ended by returning an exit code or by the argument parser, not by an exception."""
        return isinstance(self.rc, int) or str(self.rc).startswith("SystemExit")

    def leaks(self, *more: str) -> List[str]:
        marks = [PASS_A, PASS_B, SECRET, CONTENT, FIXTURE_PASS, "Traceback (most recent call last)", *more]
        return [m for m in marks if m and m in self.text]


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
                 "KIBISIS_ALLOW_PLAINTEXT", "KIBISIS_REQUIRE_FIPS"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("KIBISIS_PASSPHRASE", PASS_A)
    monkeypatch.setenv("KIBISIS_VERIFICATION_QUORUM", "1")
    monkeypatch.setenv("KIBISIS_SCOPE", "default")


def _keys(tmp_path) -> Dict[str, Path]:
    from cryptography.hazmat.primitives import serialization as s
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

    def priv(k, enc=None):
        return k.private_bytes(s.Encoding.PEM, s.PrivateFormat.PKCS8, enc or s.NoEncryption())

    def pub(k):
        return k.public_key().public_bytes(s.Encoding.PEM, s.PublicFormat.SubjectPublicKeyInfo)

    ed, ed2 = ed25519.Ed25519PrivateKey.generate(), ed25519.Ed25519PrivateKey.generate()
    p384 = ec.generate_private_key(ec.SECP384R1())
    r = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    blobs = {
        "ed.priv": priv(ed), "ed.pub": pub(ed), "ed2.priv": priv(ed2), "ed2.pub": pub(ed2),
        "p384.priv": priv(p384), "p384.pub": pub(p384), "rsa.priv": priv(r), "rsa.pub": pub(r),
        "ed.encpriv": priv(ed, s.BestAvailableEncryption(b"made-up-key-password")),
        "empty": b"", "text": b"this is not a key\n",
    }
    kd = tmp_path / "keys"
    kd.mkdir()
    out: Dict[str, Path] = {}
    for name, data in blobs.items():
        out[name] = kd / name
        out[name].write_bytes(data)
    out["dir"] = kd / "adir"
    out["dir"].mkdir()
    out["missing"] = kd / "no-such-key.pem"
    return out


class _Screen:
    """Stands in for a curses window: feeds key codes and prompt answers, records what is drawn."""

    def __init__(self, keys=(), *, answers=(), before_key=None, size=(24, 100)):
        self._keys, self._pos = list(keys), 0
        self._answers = list(answers)
        self._before_key = before_key
        self._size = size
        self.frames: List[List[str]] = []
        self.prompts = 0

    def getmaxyx(self):
        return self._size

    def erase(self):
        self.frames.append([])

    def addnstr(self, y, x, text, n, attr=0):
        if not self.frames:
            self.frames.append([])
        self.frames[-1].append(str(text))

    def hline(self, *args):
        pass

    def refresh(self):
        pass

    def keypad(self, flag):
        pass

    def move(self, y, x):
        pass

    def clrtoeol(self):
        pass

    def getch(self):
        if self._pos >= len(self._keys):
            return ord("q")
        key = self._keys[self._pos]
        if self._before_key is not None:
            self._before_key(self._pos, key)
        self._pos += 1
        return ord(key)

    def getstr(self, y, x, n):
        self.prompts += 1
        return (self._answers.pop(0) if self._answers else "").encode("utf-8")

    def lines(self) -> List[str]:
        return [line for frame in self.frames for line in frame]

    def text(self) -> str:
        return "\n".join(self.lines())


def _screen(monkeypatch, vault, keys, answers=(), before_key=None, scope=None) -> _Screen:
    """Run the operator screen's own key loop over ``keys``; the loop ends with ``q``."""
    from kibisis import tui

    screen = _Screen(keys, answers=answers, before_key=before_key)
    monkeypatch.setattr(tui, "require_terminal", lambda name: None)
    monkeypatch.setattr(tui.curses, "wrapper", lambda fn: fn(screen))
    monkeypatch.setattr(tui.curses, "curs_set", lambda n: None)
    monkeypatch.setattr(tui.curses, "echo", lambda: None)
    monkeypatch.setattr(tui.curses, "noecho", lambda: None)
    monkeypatch.setattr(tui.curses, "flushinp", lambda: None)
    monkeypatch.setattr(tui.curses, "ACS_HLINE", ord("-"), raising=False)
    assert tui.run_tui(vault, scope=scope) == 0
    return screen


def _conflicted_pair(tmp_path, keys=("shared",), local_origin="user"):
    """Two vaults that each wrote the same keys; ``a`` has merged ``b`` and holds one open conflict per key."""
    va, vb = _open(tmp_path / "a.sqlite"), _open(tmp_path / "b.sqlite", PASS_B)
    for k in keys:
        va.remember("doc", k, f"local {k} {CONTENT}", origin=local_origin, author_id="op-a")
        vb.remember("doc", k, f"peer {k} text", origin="user", author_id="op-b")
    va.merge_from(vb, author_id="op-a", origin="user")
    assert len(va.list_merge_conflicts()) == len(keys)
    return va, vb


def _purging_source(tmp_path, content: str) -> Path:
    """A vault (fixture passphrase) that held ``content`` under notes:draft and has purged it."""
    src = tmp_path / "purged-src.sqlite"
    s = _open(src, FIXTURE_PASS)
    try:
        s.remember("notes", "draft", content, origin="user", author_id="op")
        s.spill_purge(incident_id="INC-SRC", author_id="op", values=[content], origin="user")
    finally:
        s.close()
    return src


def _a21_draft_content(tmp_path) -> str:
    probe = _a21(tmp_path, "a21-read.sqlite")
    v = SQLiteMemoryVault(str(probe), passphrase=FIXTURE_PASS, auto_gate=False, read_only=True)
    try:
        return str(v.get("notes", "draft", scope="default").content)
    finally:
        v.close()


# === Item 1: who may act =================================================================================


def test_pass_item1_vault_api_refuses_model_tool_and_unknown_origin(tmp_path, env):
    """PASS check. merge_from, merge_vaults, redact_journal_rows, spill_purge and
    resolve_merge_conflict refuse origin model, tool and unknown, and nothing is changed."""
    va, vb = _conflicted_pair(tmp_path)
    try:
        va.remember("note", "spill", SECRET, origin="user", author_id="op-a")
        cid = va.list_merge_conflicts()[0]["conflict_id"]
        before = (_journal_len(va), _journal_len(vb), _redacted(va))
        calls = {
            "merge_from": lambda o: va.merge_from(vb, author_id="x", origin=o),
            "merge_vaults": lambda o: merge_vaults(va, vb, author_id="x", origin=o),
            "redact_journal_rows": lambda o: va.redact_journal_rows(
                incident_id="INC-1", author_id="x", sequences=[1], origin=o),
            "spill_purge": lambda o: va.spill_purge(incident_id="INC-1", author_id="x", values=[SECRET], origin=o),
            "resolve_merge_conflict": lambda o: va.resolve_merge_conflict(
                cid, decision="take_peer", author_id="x", origin=o),
        }
        for origin in ("model", "tool", "unknown"):
            for name, call in calls.items():
                with pytest.raises(PermissionError):
                    call(origin)
                assert (_journal_len(va), _journal_len(vb), _redacted(va)) == before, (name, origin)
        # A spelling that is not one of the known origins is an error, not a person.
        for origin in ("MODEL", "", "user "):
            for name, call in calls.items():
                with pytest.raises(ValueError):
                    call(origin)
        assert (_journal_len(va), _journal_len(vb), _redacted(va)) == before
        assert [c["conflict_id"] for c in va.list_merge_conflicts()] == [cid]
        assert va.get("note", "spill", scope="default").content == SECRET
    finally:
        va.close()
        vb.close()


def test_pass_item1_origins_the_vault_documents_as_a_person_are_user_import_and_unstated(tmp_path, env):
    """PASS check (a measurement of documented behaviour, not a refusal): the vault API takes origin
    ``import`` and an unstated origin (``None``) as a principal, as ``_ORIGIN_TO_CLASS`` and
    ``_requester_class`` say. No entry point reviewed here passes either: the subcommands and the screen
    pass ``user``, the MCP server passes ``model``."""
    db = tmp_path / "a.sqlite"
    _make(db)
    v = _open(db)
    try:
        done = v.redact_journal_rows(incident_id="INC-1", author_id="op", sequences=[1], origin="import")
        assert done["redacted_sequences"] == [1]
        record = v.spill_purge(incident_id="INC-2", author_id="op", values=[SECRET], origin=None)
        assert record["after_check"]["passed"] is True
        assert v.verify_audit_chain()
    finally:
        v.close()
    for name in ("__main__.py", "tui.py", "mcp_server.py"):
        source = (Path(cli.__file__).parent / name).read_text(encoding="utf-8")
        assert 'origin="import"' not in source and "origin=None" not in source, name


def test_pass_item1_mcp_tools_cannot_merge_resolve_redact_or_purge(tmp_path, env):
    """PASS check. The MCP server lists five tools; none starts a merge, resolves a conflict, redacts
    the journal or runs a spill purge, and the three reading tools add no journal row."""
    from kibisis import mcp_server
    from kibisis.mcp_server import KibisisMCPServer

    source = Path(mcp_server.__file__).read_text(encoding="utf-8")
    for name in ("merge_from", "merge_vaults", "resolve_merge_conflict", "redact_journal_rows", "spill_purge"):
        assert name not in source, name

    va, vb = _conflicted_pair(tmp_path, local_origin="model")
    try:
        srv = KibisisMCPServer(vault=va, scope="default")
        listed = srv.handle_request({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        names = sorted(t["name"] for t in listed["result"]["tools"])
        assert names == ["kibisis_forget", "kibisis_health", "kibisis_recall", "kibisis_remember",
                         "kibisis_verify_ledger"]

        def call(name, args):
            reply = srv.handle_request(
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": name, "arguments": args}})
            return reply["result"]

        for name in ("kibisis_merge", "kibisis_resolve_conflict", "kibisis_redact_journal", "kibisis_spill_purge",
                     "merge", "resolve_merge_conflict", "redact_journal_rows"):
            before = _journal_len(va)
            assert call(name, {"conflict_id": "x", "decision": "take_peer"})["isError"] is True
            assert _journal_len(va) == before

        # The reading tools write no journal row and leave the open conflict as it is.
        before = _journal_len(va)
        health = call("kibisis_health", {})
        assert health["isError"] is False and json.loads(health["content"][0]["text"])["open_merge_conflicts"] == 1
        assert call("kibisis_verify_ledger", {})["isError"] is False
        assert call("kibisis_recall", {"query": "local"})["isError"] is False
        assert _journal_len(va) == before

        # The writing tools act on the entry only; the conflict record is not closed by a model.
        call("kibisis_remember", {"category": "doc", "key": "shared", "content": "newer model text"})
        call("kibisis_forget", {"category": "doc", "key": "shared"})
        actions = {r[0] for r in va._conn.execute("SELECT action FROM audit_journal WHERE sequence > ?", (before,))}
        assert not actions & {"vault_merge", "merge_apply", "merge_conflict_resolved", "merge_conflict_closed",
                              "journal_redaction", "spill_purge"}, actions
        assert [c["status"] for c in va.list_merge_conflicts(status=None)] == ["open"]
        assert _redacted(va) == []
    finally:
        va.close()
        vb.close()


def test_pass_item1_person_subcommands_refuse_without_a_terminal(tmp_path, monkeypatch, capsys, env):
    """PASS check. merge, conflicts --resolve, redact-journal, spill-purge and tui end with exit 3 and
    change nothing when stdin is not a terminal; --yes does not replace the terminal."""
    va, vb = _conflicted_pair(tmp_path)
    cid = va.list_merge_conflicts()[0]["conflict_id"]
    va.close()
    vb.close()
    a = tmp_path / "a.sqlite"
    other = tmp_path / "other.sqlite"
    _make(other, key="other")
    before = (_files(a), _files(other))
    runs = {
        "merge": ["merge", "--target", a, "--source", other, "--yes"],
        "conflicts --resolve": ["conflicts", "--db", a, "--resolve", cid, "--yes"],
        "redact-journal": ["redact-journal", "--db", a, "--incident", "INC-1", "--sequence", "1"],
        "spill-purge": ["spill-purge", "--db", a, "--incident", "INC-1", "--entry", "doc", "shared",
                        "--evidence", tmp_path / "ev.json"],
        "tui": ["tui", "--db", a],
    }
    for name, argv in runs.items():
        run = _cli(monkeypatch, capsys, argv, tty=False, inputs=["yes", "INC-1"])
        assert run.rc == 3, (name, run.rc, run.err)
        assert run.err.startswith("refused:") and not run.leaks(), (name, run.err)
        assert run.questions == [], name
    assert (_files(a), _files(other)) == before
    assert not (tmp_path / "ev.json").exists()


# === Items 2 and 3: refusal text and exit codes ================================================================


def test_pass_item2_refusal_text_holds_no_passphrase_value_content_or_traceback(tmp_path, monkeypatch, capsys, env):
    """PASS check. Each refusal below ends with exit 2, one or two lines on stderr, nothing on stdout,
    and none of: a passphrase, the purged value, entry content, a traceback. The vault is unchanged."""
    K = _keys(tmp_path)
    a, b, gone = tmp_path / "a.sqlite", tmp_path / "b.sqlite", tmp_path / "nowhere" / "v.sqlite"
    _make(a)
    _make(b, key="other", content="other " + CONTENT)
    # A vault whose journal has a row the chain check needs (vault_merge), and a peer with an edited row.
    v = _open(a)
    peer = _open(b)
    v.merge_from(peer, author_id="op", origin="user")
    protected = int(v._conn.execute("SELECT MAX(sequence) FROM audit_journal WHERE action = 'vault_merge'").fetchone()[0])
    v.close()
    peer.close()
    edited = tmp_path / "edited.sqlite"
    _make(edited, key="third")
    e = _open(edited)
    e._conn.execute("UPDATE audit_journal SET key = 'rewritten' WHERE sequence = 1")
    e._conn.commit()
    e.close()
    locked = tmp_path / "locked.sqlite"
    _make(locked, PASS_B, key="fourth")
    ev = tmp_path / "ev.json"
    state = _snapshot(a)
    spill = ["spill-purge", "--db", a, "--incident", "INC-1", "--value", "1", "--evidence", ev]
    redact = ["redact-journal", "--db", a, "--incident", "INC-1", "--sequence", "1"]
    cases = [
        ("verify: no vault", ["verify", "--db", gone], {}),
        ("conflicts: no vault", ["conflicts", "--db", gone], {}),
        ("merge: no target", ["merge", "--target", gone, "--source", a, "--dry-run"], {}),
        ("merge: no source", ["merge", "--target", a, "--source", gone, "--dry-run"], {}),
        ("redact-journal: incident with a space", ["redact-journal", "--db", a, "--incident", "INC 1", "--sequence", "1"],
         {"inputs": ["INC 1"]}),
        ("spill-purge: incident with a space",
         ["spill-purge", "--db", a, "--incident", "INC 1", "--value", "1", "--evidence", ev],
         {"inputs": ["INC 1"], "secrets": [SECRET]}),
        ("redact-journal: typed id differs", redact, {"inputs": ["INC-2"]}),
        ("spill-purge: typed id differs", spill, {"inputs": ["INC-2"], "secrets": [SECRET]}),
        ("redact-journal: key file missing", redact + ["--redaction-key", K["missing"]], {"inputs": ["INC-1"]}),
        ("redact-journal: key file is a directory", redact + ["--redaction-key", K["dir"]], {"inputs": ["INC-1"]}),
        ("spill-purge: key file missing", spill + ["--redaction-key", K["missing"]],
         {"inputs": ["INC-1"], "secrets": [SECRET]}),
        ("merge: key file missing", ["merge", "--target", a, "--source", b, "--dry-run", "--redaction-key", K["missing"]], {}),
        ("verify: key file missing", ["verify", "--db", a, "--redaction-pubkey", K["missing"]], {}),
        ("verify: key file is a directory", ["verify", "--db", a, "--redaction-pubkey", K["dir"]], {}),
        ("merge: peer with an edited journal", ["merge", "--target", a, "--source", edited, "--dry-run"], {}),
        ("merge: peer with an edited journal, --yes", ["merge", "--target", a, "--source", edited, "--yes"], {}),
        ("merge: peer under another passphrase", ["merge", "--target", a, "--source", locked, "--dry-run"], {}),
        ("merge: peer under another passphrase, --yes", ["merge", "--target", a, "--source", locked, "--yes"], {}),
        ("redact-journal: protected row", ["redact-journal", "--db", a, "--incident", "INC-1", "--sequence", protected],
         {"inputs": ["INC-1"]}),
        ("redact-journal: edited journal", ["redact-journal", "--db", edited, "--incident", "INC-1", "--sequence", "1"],
         {"inputs": ["INC-1"]}),
        ("conflicts: unknown conflict id", ["conflicts", "--db", a, "--resolve", "no-such-conflict", "--yes"], {}),
        ("conflicts: answer no", ["conflicts", "--db", a, "--resolve", "no-such-conflict"], {"inputs": ["no"]}),
        ("merge: answer no", ["merge", "--target", a, "--source", edited], {"inputs": ["no"]}),
    ]
    for label, argv, kw in cases:
        run = _cli(monkeypatch, capsys, argv, **kw)
        assert run.rc == 2, (label, run.rc, run.err)
        assert not run.leaks(), (label, run.leaks())
        assert run.out == "", (label, run.out)
        assert 0 < len(run.err.strip().splitlines()) <= 4, (label, run.err)
        assert not gone.parent.exists() and not ev.exists(), label
    assert _snapshot(a) == state

    # Wrong passphrase, every subcommand: exit 2, no passphrase in the text, main file bytes as before.
    main_before = (_main(a), _main(edited))
    monkeypatch.setenv("KIBISIS_PASSPHRASE", PASS_B)
    wrong = [
        ("verify", ["verify", "--db", a], {}),
        ("conflicts", ["conflicts", "--db", a], {}),
        ("conflicts --resolve", ["conflicts", "--db", a, "--resolve", "x", "--yes"], {}),
        ("redact-journal", redact, {"inputs": ["INC-1"]}),
        ("spill-purge", spill, {"inputs": ["INC-1"], "secrets": [SECRET]}),
        ("merge (target)", ["merge", "--target", a, "--source", edited, "--dry-run"], {}),
    ]
    for label, argv, kw in wrong:
        run = _cli(monkeypatch, capsys, argv, **kw)
        assert run.rc == 2, (label, run.rc, run.err)
        assert not run.leaks() and run.out == "", (label, run.leaks(), run.out)
        assert not ev.exists(), label
    assert (_main(a), _main(edited)) == main_before


def test_pass_item3_exit_code_table(tmp_path, monkeypatch, capsys, env):
    """PASS check. One exit code per class of outcome across verify, conflicts, merge, redact-journal
    and spill-purge: 0 done, 1 the journal (or the after-check) does not verify, 2 refused or bad
    arguments, 3 no terminal. This test pins the cells that agree, and one that is recorded as measured:
    the conflicts listing on a vault whose journal does not verify ends with 0 (it reads the conflict
    table only). The cells that differ are findings E2-01, E2-02 and E2-12 below."""
    va, vb = _conflicted_pair(tmp_path)
    cid = va.list_merge_conflicts()[0]["conflict_id"]
    va.close()
    vb.close()
    a = tmp_path / "a.sqlite"
    c, d = tmp_path / "c.sqlite", tmp_path / "d.sqlite"
    _make(c, key="c-key")
    _make(d, key="d-key")
    edited = tmp_path / "edited.sqlite"
    _make(edited, key="third")
    e = _open(edited)
    e._conn.execute("UPDATE audit_journal SET key = 'rewritten' WHERE sequence = 1")
    e._conn.commit()
    e.close()
    table: Dict[str, Any] = {}

    def run(label, argv, **kw):
        result = _cli(monkeypatch, capsys, argv, **kw)
        # The listing of a conflict shows both texts; that is its purpose (see E2-13 for labelled entries).
        allowed = [CONTENT] if label == "conflicts list ok" else []
        assert [m for m in result.leaks() if m not in allowed] == [], (label, result.leaks())
        table[label] = result.rc

    # done
    run("verify ok", ["verify", "--db", c])
    run("conflicts list ok", ["conflicts", "--db", a], tty=False)
    run("merge dry-run ok", ["merge", "--target", c, "--source", d, "--dry-run"], tty=False)
    run("merge ok", ["merge", "--target", c, "--source", d, "--yes"])
    run("conflicts resolve ok", ["conflicts", "--db", a, "--resolve", cid, "--decision", "keep_local", "--yes"])
    run("redact-journal ok", ["redact-journal", "--db", c, "--incident", "INC-1", "--sequence", "1"], inputs=["INC-1"])
    run("spill-purge ok", ["spill-purge", "--db", d, "--incident", "INC-1", "--value", "1",
                           "--evidence", tmp_path / "ev.json"], inputs=["INC-1"], secrets=[SECRET])
    # does not verify
    run("verify edited", ["verify", "--db", edited])
    run("merge edited target", ["merge", "--target", edited, "--source", c, "--dry-run"], tty=False)
    run("merge edited source", ["merge", "--target", c, "--source", edited, "--dry-run"], tty=False)
    run("conflicts list edited", ["conflicts", "--db", edited], tty=False)
    run("redact-journal the edited row", ["redact-journal", "--db", edited, "--incident", "INC-1", "--sequence", "1"],
        inputs=["INC-1"])
    run("spill-purge edited", ["spill-purge", "--db", edited, "--incident", "INC-1", "--value", "1",
                               "--evidence", tmp_path / "ev-edited.json"], inputs=["INC-1"], secrets=[SECRET])
    # bad arguments (the argument parser)
    run("verify bad option", ["verify", "--db", c, "--no-such-option"])
    run("conflicts bad decision", ["conflicts", "--db", a, "--resolve", cid, "--decision", "bogus"])
    run("merge no source", ["merge", "--target", c])
    run("redact-journal sequence not a number", ["redact-journal", "--db", c, "--incident", "I", "--sequence", "abc"])
    run("redact-journal no sequence", ["redact-journal", "--db", c, "--incident", "I"])
    run("spill-purge no evidence", ["spill-purge", "--db", c, "--incident", "I", "--value", "1"])
    # refused by the command
    run("spill-purge nothing named", ["spill-purge", "--db", c, "--incident", "I", "--evidence", tmp_path / "e2.json"])
    run("conflicts resolve twice", ["conflicts", "--db", a, "--resolve", cid, "--yes"])
    assert table == {
        "verify ok": 0, "conflicts list ok": 0, "merge dry-run ok": 0, "merge ok": 0, "conflicts resolve ok": 0,
        "redact-journal ok": 0, "spill-purge ok": 0,
        "verify edited": 1, "merge edited target": 2, "merge edited source": 2, "conflicts list edited": 0,
        "redact-journal the edited row": 2, "spill-purge edited": 1,
        "verify bad option": "SystemExit(2)", "conflicts bad decision": "SystemExit(2)",
        "merge no source": "SystemExit(2)", "redact-journal sequence not a number": "SystemExit(2)",
        "redact-journal no sequence": "SystemExit(2)", "spill-purge no evidence": "SystemExit(2)",
        "spill-purge nothing named": 2, "conflicts resolve twice": 2,
    }


@pytest.mark.parametrize("command", ["redact-journal", "spill-purge"])
def test_e2_01_missing_vault_path_is_refused_and_nothing_is_created(command, tmp_path, monkeypatch, capsys, env):
    """Finding E2-01 (asserts the correct behaviour): a path that holds no vault is refused with exit 2
    and nothing is created, as verify, conflicts, merge and tui do."""
    gone = tmp_path / "nowhere" / "v.sqlite"
    argv = {
        "redact-journal": ["redact-journal", "--db", gone, "--incident", "INC-1", "--sequence", "1"],
        "spill-purge": ["spill-purge", "--db", gone, "--incident", "INC-1", "--value", "1",
                        "--evidence", tmp_path / "ev.json"],
    }[command]
    run = _cli(monkeypatch, capsys, argv, inputs=["INC-1"], secrets=[SECRET])
    assert not gone.exists() and not gone.parent.exists(), sorted(p.name for p in gone.parent.iterdir())
    assert run.rc == 2, (run.rc, run.err)


@pytest.mark.parametrize("command", ["verify", "conflicts", "merge"])
def test_control_e2_01_the_other_subcommands_refuse_a_missing_path(command, tmp_path, monkeypatch, capsys, env):
    """Control for E2-01: the same path given to verify, conflicts and merge is refused, nothing created."""
    gone = tmp_path / "nowhere" / "v.sqlite"
    here = tmp_path / "here.sqlite"
    _make(here)
    argv = {
        "verify": ["verify", "--db", gone],
        "conflicts": ["conflicts", "--db", gone],
        "merge": ["merge", "--target", gone, "--source", here, "--yes"],
    }[command]
    run = _cli(monkeypatch, capsys, argv)
    assert run.rc == 2 and "no vault at" in run.err
    assert not gone.parent.exists()


@pytest.mark.parametrize("sequence", ["999", "0", "-5"])
def test_e2_02_redact_journal_of_a_row_that_does_not_exist_is_not_a_success(sequence, tmp_path, monkeypatch, capsys, env):
    """Finding E2-02 (asserts the correct behaviour): naming a journal row that does not exist is
    refused; the command does not end with exit 0."""
    db = tmp_path / "a.sqlite"
    _make(db)
    run = _cli(monkeypatch, capsys, ["redact-journal", "--db", db, "--incident", "INC-1", f"--sequence={sequence}"],
               inputs=["INC-1"])
    assert run.rc == 2, (run.rc, run.err)


def test_e2_02_spill_purge_of_an_entry_that_does_not_exist_is_not_a_success(tmp_path, monkeypatch, capsys, env):
    """Finding E2-02 (asserts the correct behaviour): --entry naming no entry is refused; the command
    does not report "after-check passed" with exit 0 for a purge that matched nothing."""
    db = tmp_path / "a.sqlite"
    _make(db)
    run = _cli(monkeypatch, capsys, ["spill-purge", "--db", db, "--incident", "INC-1", "--entry", "note", "k1-spil",
                                     "--evidence", tmp_path / "ev.json"], inputs=["INC-1"])
    assert run.rc != 0, (run.rc, run.err)


def test_control_e2_02_rows_and_entries_that_exist_are_acted_on(tmp_path, monkeypatch, capsys, env):
    """Control for E2-02: the same commands with a row and an entry that exist do the work."""
    db = tmp_path / "a.sqlite"
    _make(db)
    run = _cli(monkeypatch, capsys, ["redact-journal", "--db", db, "--incident", "INC-1", "--sequence", "1"],
               inputs=["INC-1"])
    assert run.rc == 0 and "redacted 1 row(s)" in run.err
    run = _cli(monkeypatch, capsys, ["spill-purge", "--db", db, "--incident", "INC-2", "--entry", "note", "k1-spill",
                                     "--evidence", tmp_path / "ev.json"], inputs=["INC-2"])
    assert run.rc == 0 and "1 entr(ies)" in run.err, run.err
    assert _snapshot(db)["redacted"][:1] == [1]


@pytest.mark.parametrize("command", ["redact-journal", "spill-purge"])
def test_e2_03_end_of_input_at_the_incident_question_is_a_refusal(command, tmp_path, monkeypatch, capsys, env):
    """Finding E2-03 (asserts the correct behaviour): end of input at "Type the incident id" ends with
    the refusal line and exit 2, not with an exception."""
    db = tmp_path / "a.sqlite"
    _make(db)
    argv = {
        "redact-journal": ["redact-journal", "--db", db, "--incident", "INC-1", "--sequence", "1"],
        "spill-purge": ["spill-purge", "--db", db, "--incident", "INC-1", "--entry", "note", "k1-spill",
                        "--evidence", tmp_path / "ev.json"],
    }[command]
    run = _cli(monkeypatch, capsys, argv, inputs=[])
    assert run.clean, run.rc
    assert run.rc == 2


def test_control_e2_03_end_of_input_at_the_yes_question_is_a_refusal(tmp_path, monkeypatch, capsys, env):
    """Control for E2-03: merge and conflicts --resolve read end of input as "no" and exit 2."""
    va, vb = _conflicted_pair(tmp_path)
    cid = va.list_merge_conflicts()[0]["conflict_id"]
    va.close()
    vb.close()
    a, other = tmp_path / "a.sqlite", tmp_path / "other.sqlite"
    _make(other, key="other")
    state = _snapshot(a)
    for argv in (["conflicts", "--db", a, "--resolve", cid], ["merge", "--target", a, "--source", other]):
        run = _cli(monkeypatch, capsys, argv, inputs=[])
        assert run.rc == 2 and "not confirmed; nothing was changed" in run.err, (argv[0], run.rc, run.err)
    assert _snapshot(a) == state


def _vault_with_an_edited_row(tmp_path) -> Path:
    db = tmp_path / "edited.sqlite"
    v = _open(db)
    for k in ("one", "two", "three"):
        v.remember("note", k, f"text {k}", origin="user", author_id="op")
    v._conn.execute("UPDATE audit_journal SET key = 'rewritten' WHERE sequence = 1")
    v._conn.commit()
    v.close()
    return db


def test_e2_12_redact_journal_on_a_journal_that_does_not_verify_is_not_a_success(tmp_path, monkeypatch, capsys, env):
    """Finding E2-12 (asserts the correct behaviour): when the journal does not verify (row 1 was
    edited), redact-journal of another row does not end with exit 0 as if all were well: it refuses
    (2, as merge does) or reports the failed check (1, as verify and spill-purge do)."""
    db = _vault_with_an_edited_row(tmp_path)
    assert _cli(monkeypatch, capsys, ["verify", "--db", db]).rc == 1
    run = _cli(monkeypatch, capsys, ["redact-journal", "--db", db, "--incident", "INC-1", "--sequence", "2"],
               inputs=["INC-1"])
    assert run.rc in (1, 2), (run.rc, run.err)


def test_control_e2_12_the_other_commands_report_a_journal_that_does_not_verify(tmp_path, monkeypatch, capsys, env):
    """Control for E2-12: on the same vault verify ends with 1, merge --dry-run with 2, spill-purge
    with 1 ("after-check DID NOT PASS"); on a good vault redact-journal ends with 0."""
    db = _vault_with_an_edited_row(tmp_path)
    good = tmp_path / "good.sqlite"
    _make(good)
    assert _cli(monkeypatch, capsys, ["verify", "--db", db]).rc == 1
    assert _cli(monkeypatch, capsys, ["merge", "--target", db, "--source", good, "--dry-run"], tty=False).rc == 2
    run = _cli(monkeypatch, capsys, ["spill-purge", "--db", db, "--incident", "INC-1", "--entry", "note", "three",
                                     "--evidence", tmp_path / "ev.json"], inputs=["INC-1"])
    assert run.rc == 1 and "after-check DID NOT PASS" in run.err, (run.rc, run.err)
    run = _cli(monkeypatch, capsys, ["redact-journal", "--db", good, "--incident", "INC-1", "--sequence", "2"],
               inputs=["INC-1"])
    assert run.rc == 0 and _cli(monkeypatch, capsys, ["verify", "--db", good]).rc == 0


# === Item 4: the incident id rule ================================================================================


def test_pass_item4_incident_rule_holds_at_cli_api_screen_and_merge(tmp_path, monkeypatch, capsys, env):
    """PASS check. An id with a trailing newline, a space, 65 characters, a leading dot or a non-ASCII
    digit is refused by validate_incident_id, both vault methods, both subcommands and the screen's
    redaction dialog, with nothing redacted; a merge that carries a purge records an id of the rule."""
    db = tmp_path / "a.sqlite"
    _make(db)
    v = _open(db)
    try:
        for bad in BAD_INCIDENTS + ("", None, 5):
            with pytest.raises(ValueError):
                validate_incident_id(bad)
            with pytest.raises(ValueError):
                v.redact_journal_rows(incident_id=bad, author_id="op", sequences=[1], origin="user")
            with pytest.raises(ValueError):
                v.spill_purge(incident_id=bad, author_id="op", values=[SECRET], origin="user")
        assert validate_incident_id("x" * 64) == "x" * 64
        for bad in BAD_INCIDENTS[1:]:  # a terminal line has no newline inside it
            n = _journal_len(v)
            screen = _screen(monkeypatch, v, ["3", "x"], answers=[bad])
            assert screen.prompts == 1 and "incident id must be 1 to 64 characters" in screen.text(), bad
            assert "Redacted seq" not in screen.text()
            assert _journal_len(v) == n and _redacted(v) == []
    finally:
        v.close()
    state = _snapshot(db)
    for bad in BAD_INCIDENTS:
        ev = tmp_path / "ev.json"
        run = _cli(monkeypatch, capsys, ["redact-journal", "--db", db, "--incident", bad, "--sequence", "1"],
                   inputs=[bad])
        assert run.rc == 2 and not run.leaks(), (bad, run.rc, run.err)
        run = _cli(monkeypatch, capsys, ["spill-purge", "--db", db, "--incident", bad, "--value", "1", "--evidence", ev],
                   inputs=[bad], secrets=[SECRET])
        assert run.rc == 2 and not run.leaks(), (bad, run.rc, run.err)
        assert not ev.exists()
    assert _snapshot(db) == state

    # merge that carries a purge onto rows of an older format: the incident id it writes follows the rule.
    monkeypatch.setenv("KIBISIS_PASSPHRASE", FIXTURE_PASS)
    src = _purging_source(tmp_path, _a21_draft_content(tmp_path))
    target = _a21(tmp_path, "target.sqlite")
    run = _cli(monkeypatch, capsys, ["merge", "--target", target, "--source", src, "--yes"])
    assert run.rc == 0, run.err
    t = SQLiteMemoryVault(str(target), passphrase=FIXTURE_PASS, auto_gate=False)
    try:
        incidents = [r[0] for r in t._conn.execute("SELECT incident_id FROM audit_redactions")]
        assert incidents and all(INCIDENT_RULE.fullmatch(i) for i in incidents), incidents
        assert t.verify_audit_chain(), t.last_chain_error
    finally:
        t.close()


def test_e2_05_incident_id_that_holds_the_purged_value_is_refused(tmp_path, monkeypatch, capsys, env):
    """Finding E2-05 (asserts the correct behaviour): spill-purge refuses an incident id that contains a
    value it is asked to purge; the value is then not written into the journal or the evidence record."""
    db, ev = tmp_path / "a.sqlite", tmp_path / "ev.json"
    _make(db)
    assert validate_incident_id(SECRET) == SECRET  # the id is well-formed; only its content is the problem
    run = _cli(monkeypatch, capsys, ["spill-purge", "--db", db, "--incident", SECRET, "--value", "1", "--evidence", ev],
               inputs=[SECRET], secrets=[SECRET])
    held_by_journal = SECRET in _journal_text(db)
    held_by_evidence = ev.exists() and SECRET in ev.read_text(encoding="utf-8")
    assert not held_by_journal and not held_by_evidence, (run.rc, held_by_journal, held_by_evidence)
    assert run.rc == 2


def test_e2_05_value_written_as_the_incident_id_can_be_removed_by_a_later_purge(tmp_path, monkeypatch, capsys, env):
    """Finding E2-05, the consequence (asserts the correct behaviour): after a purge whose incident id
    was the value, a second purge under an ordinary id leaves no copy in the journal and passes its
    after-check."""
    db = tmp_path / "a.sqlite"
    _make(db)
    _cli(monkeypatch, capsys, ["spill-purge", "--db", db, "--incident", SECRET, "--value", "1",
                               "--evidence", tmp_path / "ev.json"], inputs=[SECRET], secrets=[SECRET])
    again = _cli(monkeypatch, capsys, ["spill-purge", "--db", db, "--incident", "INC-2", "--value", "1",
                                       "--evidence", tmp_path / "ev2.json"], inputs=["INC-2"], secrets=[SECRET])
    assert SECRET not in _journal_text(db), again.rc
    assert again.rc == 0


def test_control_e2_05_purge_under_an_ordinary_incident_id_leaves_no_copy(tmp_path, monkeypatch, capsys, env):
    """Control for E2-05: the same purge under another id removes the value from the journal and the
    evidence record and ends with exit 0."""
    db, ev = tmp_path / "a.sqlite", tmp_path / "ev.json"
    _make(db)
    run = _cli(monkeypatch, capsys, ["spill-purge", "--db", db, "--incident", "INC-7", "--value", "1", "--evidence", ev],
               inputs=["INC-7"], secrets=[SECRET])
    assert run.rc == 0 and not run.leaks(), (run.rc, run.err, run.leaks())
    assert SECRET not in _journal_text(db) and SECRET not in ev.read_text(encoding="utf-8")
    assert SECRET.encode() not in b"".join(p.read_bytes() for p in tmp_path.iterdir() if p.name.startswith("a.sqlite"))


# === Item 5: dry runs and read-only commands write nothing =======================================================


def _read_only_runs(a, b):
    return [
        ("verify", ["verify", "--db", a]),
        ("conflicts", ["conflicts", "--db", a]),
        ("conflicts --all", ["conflicts", "--db", a, "--all"]),
        ("merge --dry-run", ["merge", "--target", a, "--source", b, "--dry-run"]),
        ("merge --dry-run --bidirectional", ["merge", "--target", a, "--source", b, "--dry-run", "--bidirectional"]),
    ]


def test_pass_item5_current_format_vault_files_are_not_rewritten(tmp_path, monkeypatch, capsys, env):
    """PASS check. verify, conflicts (listing) and merge --dry-run leave the main file of both vaults
    byte-identical, also when the dry run finds a conflict and when a conflict is already open."""
    va, vb = _conflicted_pair(tmp_path)
    va.close()
    vb.close()
    a, c = tmp_path / "a.sqlite", tmp_path / "c.sqlite"
    v = _open(c)
    v.remember("doc", "shared", "a third text", origin="user", author_id="op-c")
    v.close()
    before = (_main(a), _main(c))
    for label, argv in _read_only_runs(a, c):
        run = _cli(monkeypatch, capsys, argv, tty=False)
        assert run.rc == 0, (label, run.rc, run.err)
        assert (_main(a), _main(c)) == before, label
    dry = json.loads(_cli(monkeypatch, capsys, ["merge", "--target", a, "--source", c, "--dry-run"], tty=False).out)
    assert dry["dry_run"] is True


def test_pass_item5_verify_leaves_the_older_release_file_byte_identical(tmp_path, monkeypatch, capsys, env):
    """PASS check. verify on a copy of the 0.1.0a21 fixture reports a valid journal and the file (and
    every file beside it that starts with its name) is byte-identical afterwards."""
    monkeypatch.setenv("KIBISIS_PASSPHRASE", FIXTURE_PASS)
    f = _a21(tmp_path)
    before = _files(f)
    run = _cli(monkeypatch, capsys, ["verify", "--db", f])
    assert run.rc == 0 and json.loads(run.out) == {"error": None, "journal_valid": True}
    assert _files(f) == before
    assert _main(f) == _main(FIXTURE)


def test_e2_06_merge_dry_run_leaves_older_release_files_byte_identical(tmp_path, monkeypatch, capsys, env):
    """Finding E2-06 (asserts the correct behaviour): merge --dry-run ("without writing") leaves the
    target and the source byte-identical when they were written by release 0.1.0a21."""
    monkeypatch.setenv("KIBISIS_PASSPHRASE", FIXTURE_PASS)
    target, source = _a21(tmp_path, "t.sqlite"), _a21(tmp_path, "s.sqlite")
    run = _cli(monkeypatch, capsys, ["merge", "--target", target, "--source", source, "--dry-run"], tty=False)
    assert run.clean
    assert (_main(target), _main(source)) == (_main(FIXTURE), _main(FIXTURE)), run.rc


def test_e2_07_conflicts_listing_leaves_an_older_release_file_byte_identical(tmp_path, monkeypatch, capsys, env):
    """Finding E2-07 (asserts the correct behaviour): conflicts without --resolve only lists, so the
    0.1.0a21 file is byte-identical afterwards."""
    monkeypatch.setenv("KIBISIS_PASSPHRASE", FIXTURE_PASS)
    f = _a21(tmp_path)
    run = _cli(monkeypatch, capsys, ["conflicts", "--db", f], tty=False)
    assert run.rc == 0 and json.loads(run.out) == []
    assert _main(f) == _main(FIXTURE)


def test_control_e2_06_e2_07_a_read_only_open_lists_and_leaves_the_file(tmp_path, env):
    """Control for E2-06 and E2-07: the vault API with read_only=True reads the conflicts of the
    0.1.0a21 file as empty and leaves it byte-identical (binding decision 2)."""
    f = _a21(tmp_path)
    v = SQLiteMemoryVault(str(f), passphrase=FIXTURE_PASS, auto_gate=False, read_only=True)
    try:
        assert v.list_merge_conflicts() == []
        assert v.verify_audit_chain()
    finally:
        v.close()
    assert _main(f) == _main(FIXTURE)


def _verify_in_a_directory_without_write_permission(tmp_path, monkeypatch, capsys, name, passphrase, fixture):
    ro = tmp_path / ("ro-" + name)
    ro.mkdir()
    db = ro / "v.sqlite"
    if fixture:
        shutil.copyfile(FIXTURE, db)
    else:
        _make(db, passphrase)
    assert sorted(p.name for p in ro.iterdir()) == ["v.sqlite"]
    monkeypatch.setenv("KIBISIS_PASSPHRASE", passphrase)
    os.chmod(ro, 0o555)
    try:
        if os.access(ro, os.W_OK):
            pytest.skip("this account can write to a directory of mode 0555")
        return _cli(monkeypatch, capsys, ["verify", "--db", db])
    finally:
        os.chmod(ro, 0o755)


def test_e2_11_verify_adds_no_file_beside_the_vault(tmp_path, monkeypatch, capsys, env):
    """Finding E2-11, as decided (binding decision D4): verify is the read-only check. It leaves the
    vault's main file byte-identical, and the only files that may appear beside a vault in WAL mode
    are ``<name>-wal`` and ``<name>-shm``; the help text of ``verify`` says so."""
    db = tmp_path / "a.sqlite"
    _make(db)
    before = _files(db)
    assert sorted(before) == ["a.sqlite"]
    run = _cli(monkeypatch, capsys, ["verify", "--db", db])
    assert run.rc == 0
    after = _files(db)
    assert after["a.sqlite"] == before["a.sqlite"]
    assert set(after) - set(before) <= {"a.sqlite-wal", "a.sqlite-shm"}, sorted(after)
    helptext = " ".join(_cli(monkeypatch, capsys, ["verify", "--help"]).out.split())
    assert "-wal" in helptext and "-shm" in helptext


def test_e2_11_verify_of_a_vault_in_a_directory_it_cannot_write_does_not_blame_the_passphrase(
        tmp_path, monkeypatch, capsys, env):
    """Finding E2-11 (asserts the correct behaviour): with the right passphrase and a vault in a
    directory this account cannot write to, verify reports the journal, or refuses and names the real
    cause; it does not say the passphrase failed."""
    run = _verify_in_a_directory_without_write_permission(tmp_path, monkeypatch, capsys, "current", PASS_A, False)
    assert "passphrase" not in run.err, (run.rc, run.err)
    assert run.rc in (0, 2)


def test_control_e2_11_verify_reads_the_main_file_only_and_works_for_the_older_file(tmp_path, monkeypatch, capsys, env):
    """Control for E2-11: verify leaves the main file byte-identical; conflicts (listing) reads through
    a read-only handle since E2-07 was repaired, so it leaves the main file byte-identical and may add
    only the -wal and -shm files (binding decisions D3 and D4); merge --dry-run, which opens the vaults
    for writing, leaves no such file behind; the 0.1.0a21 file (not in WAL mode) verifies in a
    directory without write permission."""
    db, c = tmp_path / "a.sqlite", tmp_path / "c.sqlite"
    _make(db)
    _make(c, key="c-key")
    before = (_files(db), _files(c))
    assert _cli(monkeypatch, capsys, ["conflicts", "--db", db], tty=False).rc == 0
    listed = _files(db)
    assert listed["a.sqlite"] == before[0]["a.sqlite"]
    assert set(listed) - set(before[0]) <= {"a.sqlite-wal", "a.sqlite-shm"}, sorted(listed)
    assert _files(c) == before[1]
    assert _cli(monkeypatch, capsys, ["merge", "--target", db, "--source", c, "--dry-run"], tty=False).rc == 0
    assert (_files(db), _files(c)) == before, "merge"
    assert _cli(monkeypatch, capsys, ["verify", "--db", db]).rc == 0
    assert _main(db) == before[0]["a.sqlite"]
    run = _verify_in_a_directory_without_write_permission(tmp_path, monkeypatch, capsys, "a21", FIXTURE_PASS, True)
    assert run.rc == 0 and json.loads(run.out) == {"error": None, "journal_valid": True}, (run.rc, run.err)


# === Item 6: merge of two vaults under different passphrases =====================================================


def _two_passphrases(tmp_path):
    kf, wrong = tmp_path / "source.key", tmp_path / "wrong.key"
    keyfiles.generate_keyfile(str(kf))
    keyfiles.generate_keyfile(str(wrong))
    source_pass = keyfiles.resolve_passphrase(env={keyfiles.ENV_FILE: str(kf)})
    wrong_pass = keyfiles.resolve_passphrase(env={keyfiles.ENV_FILE: str(wrong)})
    t, s = tmp_path / "t.sqlite", tmp_path / "s.sqlite"
    _make(t)
    _make(s, source_pass, key="other", content="other text")
    return t, s, kf, wrong, source_pass, wrong_pass


def test_pass_item6_peer_passphrase_comes_from_a_key_file_and_is_never_printed(tmp_path, monkeypatch, capsys, env):
    """PASS check. The source vault's passphrase is read from a key file (--source-passphrase-file or
    KIBISIS_SOURCE_PASSPHRASE_FILE); no option takes the passphrase itself; neither passphrase is printed;
    a wrong or missing peer key ends with exit 2 and both files as they were."""
    t, s, kf, wrong, source_pass, wrong_pass = _two_passphrases(tmp_path)
    helptext = _cli(monkeypatch, capsys, ["merge", "--help"]).out
    options = set(re.findall(r"--[a-z][a-z-]*", helptext))
    assert "--source-passphrase-file" in options
    assert not [o for o in options if "passphrase" in o and not o.endswith("-file")], options
    before = (_files(t), _files(s))
    refused = [
        ("no peer key", ["merge", "--target", t, "--source", s, "--dry-run"], {}),
        ("no peer key, real merge", ["merge", "--target", t, "--source", s, "--yes"], {}),
        ("wrong peer key", ["merge", "--target", t, "--source", s, "--source-passphrase-file", wrong, "--yes"], {}),
        ("peer key file missing", ["merge", "--target", t, "--source", s, "--source-passphrase-file", tmp_path / "none.key",
                                   "--yes"], {}),
        ("peer key file is a directory", ["merge", "--target", t, "--source", s, "--source-passphrase-file", tmp_path,
                                          "--yes"], {}),
    ]
    for label, argv, kw in refused:
        run = _cli(monkeypatch, capsys, argv, **kw)
        assert run.rc == 2, (label, run.rc, run.err)
        assert run.err.startswith("refused (source):") and run.out == "", (label, run.err)
        assert not run.leaks(source_pass, wrong_pass), label
        assert (_files(t), _files(s)) == before, label
    hint = _cli(monkeypatch, capsys, ["merge", "--target", t, "--source", s, "--dry-run"]).err
    assert "--source-passphrase-file" in hint

    run = _cli(monkeypatch, capsys, ["merge", "--target", t, "--source", s, "--source-passphrase-file", kf, "--dry-run"],
               tty=False)
    assert run.rc == 0 and not run.leaks(source_pass), (run.rc, run.err)
    monkeypatch.setenv("KIBISIS_SOURCE_PASSPHRASE_FILE", str(kf))
    run = _cli(monkeypatch, capsys, ["merge", "--target", t, "--source", s, "--yes"])
    assert run.rc == 0 and not run.leaks(source_pass), (run.rc, run.err)
    assert json.loads(run.out)["dry_run"] is False
    v = _open(t)
    try:
        assert v.get("note", "other", scope="default").content == "other text"
    finally:
        v.close()


def test_e2_04_a_passphrase_given_as_an_option_value_is_not_repeated(tmp_path, monkeypatch, capsys, env):
    """Finding E2-04 (asserts the correct behaviour): when a person passes the peer passphrase itself
    after --source-passphrase, the refusal does not repeat it on stderr or stdout."""
    t, s, kf, wrong, source_pass, wrong_pass = _two_passphrases(tmp_path)
    run = _cli(monkeypatch, capsys, ["merge", "--target", t, "--source", s, "--dry-run",
                                     "--source-passphrase", source_pass], tty=False)
    assert run.rc != 0
    assert source_pass not in run.text, run.rc


def test_control_e2_04_the_key_file_option_prints_no_passphrase(tmp_path, monkeypatch, capsys, env):
    """Control for E2-04: the same merge with --source-passphrase-file runs and prints no passphrase."""
    t, s, kf, wrong, source_pass, wrong_pass = _two_passphrases(tmp_path)
    run = _cli(monkeypatch, capsys, ["merge", "--target", t, "--source", s, "--dry-run",
                                     "--source-passphrase-file", kf], tty=False)
    assert run.rc == 0 and source_pass not in run.text and PASS_A not in run.text


# === Item 7: the redaction key options ===========================================================================


def test_pass_item7_redact_journal_key_files_on_older_format_rows(tmp_path, monkeypatch, capsys, env):
    """PASS check. On rows of format 1-3 (0.1.0a21 file) a key file that is missing, a directory, empty,
    not a key, a public key, or an RSA key ends redact-journal with exit 2 and nothing redacted. After a
    first co-signed redaction, another key, another scheme and no key are refused the same way."""
    monkeypatch.setenv("KIBISIS_PASSPHRASE", FIXTURE_PASS)
    K = _keys(tmp_path)
    f = _a21(tmp_path)
    SQLiteMemoryVault(str(f), passphrase=FIXTURE_PASS, auto_gate=False).close()  # the upgrade, once
    state = _snapshot(f, FIXTURE_PASS)
    assert state["redacted"] == [] and state["chain"]
    base = ["redact-journal", "--db", f, "--incident", "INC-K"]
    for name in ("missing", "dir", "empty", "text", "ed.pub", "rsa.priv"):
        run = _cli(monkeypatch, capsys, base + ["--sequence", "2", "--redaction-key", K[name]], inputs=["INC-K"])
        assert run.rc == 2, (name, run.rc, run.err)
        assert run.err.strip().splitlines()[-1].startswith("refused:") and not run.leaks(), (name, run.err)
        assert _snapshot(f, FIXTURE_PASS) == state, name

    run = _cli(monkeypatch, capsys, base + ["--sequence", "2", "--redaction-key", K["ed.priv"]], inputs=["INC-K"])
    assert run.rc == 0 and "legacy=1" in run.err, run.err
    pinned = _snapshot(f, FIXTURE_PASS)
    assert pinned["redacted"] == [2] and pinned["chain"]
    for label, extra in (("another key", ["--redaction-key", K["ed2.priv"]]),
                         ("another scheme", ["--redaction-key", K["p384.priv"]]),
                         ("no key", [])):
        run = _cli(monkeypatch, capsys, base + ["--sequence", "3"] + extra, inputs=["INC-K"])
        assert run.rc == 2 and "othing was redacted" in run.err, (label, run.rc, run.err)
        assert _snapshot(f, FIXTURE_PASS) == pinned, label


def test_pass_item7_verify_public_key_files_on_a_vault_with_a_pinned_key(tmp_path, monkeypatch, capsys, env):
    """PASS check. With a co-signed redaction in the vault, verify reports a valid journal only without
    a key or with the pinned public key; another key, a private key, an RSA key, an empty file and text
    do not give journal_valid true; a missing file and a directory are refused with exit 2."""
    monkeypatch.setenv("KIBISIS_PASSPHRASE", FIXTURE_PASS)
    K = _keys(tmp_path)
    f = _a21(tmp_path)
    run = _cli(monkeypatch, capsys, ["redact-journal", "--db", f, "--incident", "INC-K", "--sequence", "2",
                                     "--redaction-key", K["ed.priv"]], inputs=["INC-K"])
    assert run.rc == 0, run.err
    main_before = _main(f)
    for name in ("ed.pub", None):
        argv = ["verify", "--db", f] + (["--redaction-pubkey", K[name]] if name else [])
        run = _cli(monkeypatch, capsys, argv)
        assert run.rc == 0 and json.loads(run.out) == {"error": None, "journal_valid": True}, (name, run.out)
    for name in ("ed2.pub", "ed.priv", "p384.pub", "rsa.pub", "empty", "text", "ed.encpriv"):
        run = _cli(monkeypatch, capsys, ["verify", "--db", f, "--redaction-pubkey", K[name]])
        assert run.rc in (1, 2), (name, run.rc, run.out, run.err)
        assert '"journal_valid": true' not in run.out, name
        assert not run.leaks(), name
    for name in ("missing", "dir"):
        run = _cli(monkeypatch, capsys, ["verify", "--db", f, "--redaction-pubkey", K[name]])
        assert run.rc == 2 and run.out == "" and not run.leaks(), (name, run.rc, run.err)
    assert _main(f) == main_before


@pytest.mark.parametrize("command", ["spill-purge", "merge"])
def test_pass_item7_spill_purge_and_merge_key_files_on_older_format_rows(command, tmp_path, monkeypatch, capsys, env):
    """PASS check. A spill-purge of an entry, and a merge that carries a purge, reach journal rows of
    format 1-3 in the 0.1.0a21 file. A key file that is missing, a directory, empty, not a key, a public
    key or an RSA key ends with exit 2: nothing redacted, the entry still there, no evidence file. With
    a key pinned in the vault, another key, another scheme and no key are refused the same way."""
    monkeypatch.setenv("KIBISIS_PASSPHRASE", FIXTURE_PASS)
    K = _keys(tmp_path)
    source = _purging_source(tmp_path, _a21_draft_content(tmp_path))

    def state(f):
        v = SQLiteMemoryVault(str(f), passphrase=FIXTURE_PASS, auto_gate=False)
        try:
            return (_redacted(v), v.get("notes", "draft", scope="default") is not None, bool(v.verify_audit_chain()))
        finally:
            v.close()

    def argv(f, ev):
        if command == "merge":
            return ["merge", "--target", f, "--source", source, "--yes"]
        return ["spill-purge", "--db", f, "--incident", "INC-K", "--scope", "default", "--entry", "notes", "draft",
                "--evidence", ev]

    for name in ("missing", "dir", "empty", "text", "ed.pub", "rsa.priv"):
        f, ev = _a21(tmp_path, f"{name}.sqlite"), tmp_path / f"ev-{name}.json"
        run = _cli(monkeypatch, capsys, argv(f, ev) + ["--redaction-key", K[name]], inputs=["INC-K"])
        assert run.rc == 2, (name, run.rc, run.err)
        assert run.err.strip().splitlines()[-1].startswith("refused") and not run.leaks(), (name, run.err)
        assert state(f) == ([], True, True) and not ev.exists(), name

    for name in ("ed2.priv", "p384.priv", None):
        f, ev = _a21(tmp_path, f"pinned-{name}.sqlite"), tmp_path / f"evp-{name}.json"
        first = _cli(monkeypatch, capsys, ["redact-journal", "--db", f, "--incident", "INC-K", "--sequence", "1",
                                           "--redaction-key", K["ed.priv"]], inputs=["INC-K"])
        assert first.rc == 0 and state(f) == ([1], True, True)
        run = _cli(monkeypatch, capsys, argv(f, ev) + (["--redaction-key", K[name]] if name else []), inputs=["INC-K"])
        assert run.rc == 2 and "othing was redacted" in run.err, (name, run.rc, run.err)
        assert state(f) == ([1], True, True) and not ev.exists(), name

    # The pinned key itself is accepted and the journal verifies afterwards.
    f, ev = _a21(tmp_path, "pinned-right.sqlite"), tmp_path / "ev-right.json"
    key = ["--redaction-key", K["ed.priv"]]
    assert _cli(monkeypatch, capsys, ["redact-journal", "--db", f, "--incident", "INC-K", "--sequence", "1"] + key,
                inputs=["INC-K"]).rc == 0
    run = _cli(monkeypatch, capsys, argv(f, ev) + key, inputs=["INC-K"])
    assert run.rc == 0, run.err
    redacted, entry_there, chain = state(f)
    assert len(redacted) > 1 and not entry_there and chain


@pytest.mark.parametrize("command", ["redact-journal", "merge", "spill-purge"])
def test_e2_08_passphrase_protected_key_file_is_a_clean_refusal(command, tmp_path, monkeypatch, capsys, env):
    """Finding E2-08 (asserts the correct behaviour): a --redaction-key file that holds a
    passphrase-protected private key ends with a refusal line and exit 2, not with an exception."""
    monkeypatch.setenv("KIBISIS_PASSPHRASE", FIXTURE_PASS)
    K = _keys(tmp_path)
    f = _a21(tmp_path)
    if command == "merge":
        argv = ["merge", "--target", f, "--source", _purging_source(tmp_path, _a21_draft_content(tmp_path)), "--yes"]
    elif command == "spill-purge":
        argv = ["spill-purge", "--db", f, "--incident", "INC-K", "--scope", "default", "--entry", "notes", "draft",
                "--evidence", tmp_path / "ev.json"]
    else:
        argv = ["redact-journal", "--db", f, "--incident", "INC-K", "--sequence", "2"]
    run = _cli(monkeypatch, capsys, argv + ["--redaction-key", K["ed.encpriv"]], inputs=["INC-K"])
    assert run.clean, run.rc
    assert run.rc == 2


@pytest.mark.parametrize("command", ["redact-journal", "merge", "spill-purge"])
def test_control_e2_08_a_file_that_is_not_a_key_is_a_clean_refusal(command, tmp_path, monkeypatch, capsys, env):
    """Control for E2-08: the same three commands refuse a text file given as the key with exit 2 and
    leave the journal as it was."""
    monkeypatch.setenv("KIBISIS_PASSPHRASE", FIXTURE_PASS)
    K = _keys(tmp_path)
    f = _a21(tmp_path)
    SQLiteMemoryVault(str(f), passphrase=FIXTURE_PASS, auto_gate=False).close()
    state = _snapshot(f, FIXTURE_PASS)
    if command == "merge":
        argv = ["merge", "--target", f, "--source", _purging_source(tmp_path, _a21_draft_content(tmp_path)), "--yes"]
    elif command == "spill-purge":
        argv = ["spill-purge", "--db", f, "--incident", "INC-K", "--scope", "default", "--entry", "notes", "draft",
                "--evidence", tmp_path / "ev.json"]
    else:
        argv = ["redact-journal", "--db", f, "--incident", "INC-K", "--sequence", "2"]
    run = _cli(monkeypatch, capsys, argv + ["--redaction-key", K["text"]], inputs=["INC-K"])
    assert run.rc == 2 and run.err.strip().splitlines()[-1].startswith("refused:"), (run.rc, run.err)
    assert _snapshot(f, FIXTURE_PASS)["redacted"] == state["redacted"]


def test_e2_09_redact_journal_checks_the_key_file_it_is_given(tmp_path, monkeypatch, capsys, env):
    """Finding E2-09 (asserts the correct behaviour): a --redaction-key file that is not a private key
    is refused with nothing redacted, whatever the format of the rows named."""
    K = _keys(tmp_path)
    db = tmp_path / "a.sqlite"
    _make(db)
    run = _cli(monkeypatch, capsys, ["redact-journal", "--db", db, "--incident", "INC-K", "--sequence", "1",
                                     "--redaction-key", K["text"]], inputs=["INC-K"])
    assert _snapshot(db)["redacted"] == [], run.err
    assert run.rc == 2


@pytest.mark.parametrize("name", ["text", "empty", "ed.priv", "rsa.pub"])
def test_e2_09_verify_checks_the_public_key_file_it_is_given(name, tmp_path, monkeypatch, capsys, env):
    """Finding E2-09 (asserts the correct behaviour): verify --redaction-pubkey with a file that is not
    a supported public key does not answer journal_valid true with exit 0."""
    K = _keys(tmp_path)
    db = tmp_path / "a.sqlite"
    _make(db)
    run = _cli(monkeypatch, capsys, ["verify", "--db", db, "--redaction-pubkey", K[name]])
    assert run.rc != 0, (run.rc, run.out)


def test_control_e2_09_real_keys_are_accepted(tmp_path, monkeypatch, capsys, env):
    """Control for E2-09: the same two commands with a real key pair end with exit 0."""
    K = _keys(tmp_path)
    db = tmp_path / "a.sqlite"
    _make(db)
    run = _cli(monkeypatch, capsys, ["redact-journal", "--db", db, "--incident", "INC-K", "--sequence", "1",
                                     "--redaction-key", K["ed.priv"]], inputs=["INC-K"])
    assert run.rc == 0 and _snapshot(db)["redacted"] == [1]
    run = _cli(monkeypatch, capsys, ["verify", "--db", db, "--redaction-pubkey", K["ed.pub"]])
    assert run.rc == 0 and json.loads(run.out)["journal_valid"] is True


def test_e2_10_co_signed_redaction_after_an_unsigned_one_keeps_the_journal_verifying(tmp_path, monkeypatch, capsys, env):
    """Finding E2-10 (asserts the correct behaviour): after redact-journal without a key and then
    redact-journal with a key on rows of format 1-3 (each accepted or refused by the command), verify
    still reports a valid journal."""
    monkeypatch.setenv("KIBISIS_PASSPHRASE", FIXTURE_PASS)
    K = _keys(tmp_path)
    f = _a21(tmp_path)
    base = ["redact-journal", "--db", f, "--incident", "INC-K"]
    first = _cli(monkeypatch, capsys, base + ["--sequence", "2"], inputs=["INC-K"])
    assert first.rc == 0, first.err
    assert _cli(monkeypatch, capsys, ["verify", "--db", f]).rc == 0
    second = _cli(monkeypatch, capsys, base + ["--sequence", "3", "--redaction-key", K["ed.priv"]], inputs=["INC-K"])
    assert second.rc in (0, 2), second.rc
    after = _cli(monkeypatch, capsys, ["verify", "--db", f])
    assert after.rc == 0, (second.rc, second.err, after.out)


def test_control_e2_10_each_kind_of_redaction_alone_verifies(tmp_path, monkeypatch, capsys, env):
    """Control for E2-10: two redactions without a key verify, and two co-signed ones verify."""
    monkeypatch.setenv("KIBISIS_PASSPHRASE", FIXTURE_PASS)
    K = _keys(tmp_path)
    for name, extra in (("plain.sqlite", []), ("signed.sqlite", ["--redaction-key", K["ed.priv"]])):
        f = _a21(tmp_path, name)
        for seq in ("2", "3"):
            run = _cli(monkeypatch, capsys, ["redact-journal", "--db", f, "--incident", "INC-K", "--sequence", seq] + extra,
                       inputs=["INC-K"])
            assert run.rc == 0, (name, seq, run.err)
        run = _cli(monkeypatch, capsys, ["verify", "--db", f])
        assert run.rc == 0 and json.loads(run.out)["journal_valid"] is True, (name, run.out)
        assert _snapshot(f, FIXTURE_PASS)["redacted"][:2] == [2, 3]


# === Item 8: the screen controller ===============================================================================


def test_pass_item8a_actions_stay_bound_to_the_item_that_was_drawn(tmp_path, monkeypatch, env):
    """PASS check. When another handle changes the list between the drawing and the key, the action is
    not applied to the neighbour: a conflict resolved elsewhere is reported as gone, and a journal row
    added elsewhere does not move the redaction to another row."""
    va, vb = _conflicted_pair(tmp_path, keys=("k1", "k2"))
    other = _open(tmp_path / "a.sqlite")
    try:
        shown = va.list_merge_conflicts()
        first = shown[0]["conflict_id"]

        def resolve_elsewhere(pos, key):
            if key == "p":
                other.resolve_merge_conflict(first, decision="keep_local", author_id="other", origin="user")

        screen = _screen(monkeypatch, va, ["2", "p"], answers=["yes"], before_key=resolve_elsewhere)
        assert "is no longer in this list; nothing was done." in screen.text()
        by_id = {c["conflict_id"]: c for c in va.list_merge_conflicts(status=None)}
        assert by_id[first]["status"] == "resolved"
        assert [c["status"] for cid, c in by_id.items() if cid != first] == ["open"]
        assert screen.prompts == 0
    finally:
        other.close()
        va.close()
        vb.close()

    db = tmp_path / "j.sqlite"
    v = _open(db)
    other = _open(db)
    try:
        for k in ("one", "two", "three"):
            v.remember("doc", k, f"text {k}", origin="user", author_id="op")

        def add_elsewhere(pos, key):
            if key == "x":
                other.remember("doc", "four", "text four", origin="user", author_id="other")

        screen = _screen(monkeypatch, v, ["3", "j", "x"], answers=["INC-BIND"], before_key=add_elsewhere)
        assert _redacted(v) == [2], screen.lines()[-3:]
        assert "Redacted seq 2 " in screen.text()
    finally:
        other.close()
        v.close()

    # The review queue: the entry that was drawn as selected leaves the queue through another handle.
    for key in ("a", "d", "r"):
        db = tmp_path / f"q-{key}.sqlite"
        v = _open(db)
        other = _open(db)
        try:
            v.remember("note", "q1", "first candidate", origin="model", author_id="agent")
            v.remember("note", "q2", "second candidate", origin="model", author_id="agent")

            def archive_elsewhere(pos, pressed, other=other):
                if pressed in ("a", "d", "r"):
                    other.archive("note", "q2", scope="default", author_id="other", origin="user")

            screen = _screen(monkeypatch, v, ["1", key], answers=["yes"], before_key=archive_elsewhere)
            assert "Entry: default/note:q2" in "\n".join(screen.frames[0])  # the newest entry is drawn as selected
            assert "is no longer in this list; nothing was done." in screen.lines()[-1], (key, screen.lines()[-1])
            assert screen.prompts == 0
            left = v.get("note", "q1", scope="default")
            assert left is not None and not (left.metadata or {}).get("human_reviews"), key
        finally:
            other.close()
            v.close()


def test_pass_item8b_stored_text_is_cleaned_on_every_tab(tmp_path, monkeypatch, capsys, env):
    """PASS check. Entry text, conflict snapshots, journal fields and the vault path reach the terminal
    without control or bidi characters and within the screen width on all four tabs, the key help and the
    prompts; a peer cannot carry a vault id that is not a UUID; the conflicts listing escapes them."""
    from kibisis import tui

    nasty = "\x1b[2J\u202eevil\u2066\uff21\u0007\u200b\x9b"
    va, vb = _open(tmp_path / "n\x1b[2J\u202e.sqlite"), _open(tmp_path / "nb.sqlite", PASS_B)
    try:
        va.remember("cat" + nasty, "key" + nasty, "content " + nasty, origin="user", author_id="op")
        vb.remember("cat" + nasty, "key" + nasty, "peer " + nasty, origin="user", author_id="op")
        va.remember("doc", "queued", "queued " + nasty, origin="model", author_id="agent" + nasty)
        va.merge_from(vb, author_id="op", origin="user")
        assert len(va.list_merge_conflicts()) == 1
        screen = _screen(monkeypatch, va, ["1", "s", "a", "2", "s", "l", "3", "x", "j", "x", "4", "c", "?", " ", "\t"])
        assert screen.prompts >= 4
        assert len(screen.frames) >= 12
        def columns(line: str) -> int:  # counted here, not with the screen's own function
            return sum(0 if unicodedata.combining(ch) else 2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1
                       for ch in line)

        for line in screen.lines():
            bad = [f"U+{ord(ch):04X}" for ch in line
                   if unicodedata.category(ch) in ("Cc", "Cf", "Zl", "Zp", "Co", "Cs")]
            assert not bad, (bad, line)
            assert columns(line) <= 100, line
            assert tui.text_width(line) == columns(line), line
        assert "evil" in screen.text()  # the text is shown, cleaned, not dropped
    finally:
        va.close()

    # A peer vault id is read only as a UUID: a vault whose id was replaced does not open, so it cannot be merged.
    cur = vb._conn.cursor()
    vb._set_meta(cur, "vault_id", "\x1b[2J\u202eEVIL id")
    vb._write_meta_mac(cur)
    vb._conn.commit()
    vb.close()
    with pytest.raises(Exception, match="not the text of a UUID"):
        _open(tmp_path / "nb.sqlite", PASS_B)

    # The subcommand's listing of the same conflict is JSON with the characters escaped.
    plain = tmp_path / "plain.sqlite"
    shutil.copyfile(tmp_path / "n\x1b[2J\u202e.sqlite", plain)
    run = _cli(monkeypatch, capsys, ["conflicts", "--db", plain], tty=False)
    assert run.rc == 0 and len(json.loads(run.out)) == 1
    assert not [ch for ch in run.out if ch != "\n" and unicodedata.category(ch) in ("Cc", "Cf")]


def test_pass_item8c_actions_ask_first_and_refusals_are_shown_as_refusals(tmp_path, monkeypatch, env):
    """PASS check. Each authority key asks a question; Enter alone and "y" change nothing; a refusal
    from the vault (entry changed since the conflict, protected journal row, read-only handle, pinned key
    missing) is shown as a refusal and never as "Resolved"/"Redacted"."""
    va, vb = _conflicted_pair(tmp_path, keys=("k1",))
    try:
        va.remember("note", "cand", "candidate text", origin="model", author_id="agent")
        for tab, key in (("1", "a"), ("1", "d"), ("1", "r"), ("2", "l"), ("2", "p"), ("3", "x"), ("4", "c")):
            # The redaction question asks for the incident id, and that typed id is the confirmation:
            # "y" and "no" are well-formed ids there, so only Enter alone is tried on the journal tab.
            for answer in (("",) if key == "x" else ("", "y", "no")):
                n = _journal_len(va)
                screen = _screen(monkeypatch, va, [tab, key], answers=[answer])
                assert screen.prompts == 1, (tab, key, answer, screen.prompts)
                assert _journal_len(va) == n, (tab, key, answer)
        assert len(va.list_merge_conflicts()) == 1 and _redacted(va) == []

        # protected row: the newest row is the merge record
        top = va._conn.execute("SELECT sequence, action FROM audit_journal ORDER BY sequence DESC LIMIT 1").fetchone()
        assert tuple(top)[1] == "put"
        merge_row_offset = _journal_len(va) - int(
            va._conn.execute("SELECT sequence FROM audit_journal WHERE action = 'vault_merge'").fetchone()[0])
        n = _journal_len(va)
        screen = _screen(monkeypatch, va, ["3"] + ["j"] * merge_row_offset + ["x"], answers=["INC-P"])
        assert "it cannot be redacted" in screen.text() and "Redacted seq" not in screen.text()
        assert _journal_len(va) == n

        # the local entry changed after the conflict was recorded
        va.remember("doc", "k1", "changed after the conflict", origin="user", author_id="op-a")
        for key in ("l", "p"):
            screen = _screen(monkeypatch, va, ["2", key], answers=["yes"])
            last = screen.lines()[-1]
            assert last.startswith("Error:") and "changed since merge conflict" in last, last
            assert "Resolved" not in screen.text()
        assert [c["status"] for c in va.list_merge_conflicts(status=None)] == ["open"]
    finally:
        va.close()
        vb.close()

    # read-only handle: the write is refused and shown as an error
    ro = _open(tmp_path / "a.sqlite", read_only=True)
    try:
        main_before = _main(tmp_path / "a.sqlite")
        screen = _screen(monkeypatch, ro, ["3", "x"], answers=["INC-RO"])
        assert "Redacted seq" not in screen.text() and screen.lines()[-1].startswith("Error:"), screen.lines()[-1]
        screen = _screen(monkeypatch, ro, ["2", "l"], answers=["yes"])
        assert "Resolved" not in screen.text() and screen.lines()[-1].startswith("Error:"), screen.lines()[-1]
    finally:
        ro.close()
    assert _main(tmp_path / "a.sqlite") == main_before

    # pinned redaction key: the screen has no key, so the vault refuses and the screen says so
    from cryptography.hazmat.primitives import serialization as s
    from cryptography.hazmat.primitives.asymmetric import ed25519

    pem = ed25519.Ed25519PrivateKey.generate().private_bytes(s.Encoding.PEM, s.PrivateFormat.PKCS8, s.NoEncryption())
    f = _a21(tmp_path)
    v = SQLiteMemoryVault(str(f), passphrase=FIXTURE_PASS, auto_gate=False)
    try:
        v.redact_journal_rows(incident_id="INC-K", author_id="op", sequences=[2], origin="user",
                              redaction_signing_key=pem)
        newest = _journal_len(v)
        screen = _screen(monkeypatch, v, ["3"] + ["j"] * (newest - 3) + ["x"], answers=["INC-TUI"])
        assert _redacted(v) == [2], screen.lines()[-1]
        assert "Redacted seq" not in screen.text()
        assert screen.lines()[-1].startswith("Redaction refused:"), screen.lines()[-1]
        assert v.verify_audit_chain()
    finally:
        v.close()


def test_e2_13_conflicts_listing_does_not_print_content_labelled_confidential(tmp_path, monkeypatch, capsys, env):
    """Finding E2-13 (asserts the correct behaviour): the conflicts listing, which needs no terminal,
    does not print the text of entries labelled sensitivity=confidential unless asked to."""
    va, vb = _open(tmp_path / "a.sqlite"), _open(tmp_path / "b.sqlite", PASS_B)
    label = {"sensitivity": "confidential"}
    va.remember("doc", "shared", "local " + CONTENT, origin="user", author_id="op-a", metadata=label)
    vb.remember("doc", "shared", "peer " + CONTENT, origin="user", author_id="op-b", metadata=label)
    va.merge_from(vb, author_id="op-a", origin="user")
    va.close()
    vb.close()
    run = _cli(monkeypatch, capsys, ["conflicts", "--db", tmp_path / "a.sqlite"], tty=False)
    assert run.rc == 0 and len(json.loads(run.out)) == 1
    assert CONTENT not in run.out


def test_control_e2_13_the_screen_hides_the_same_conflict_until_the_show_key(tmp_path, monkeypatch, env):
    """Control for E2-13: the operator screen hides both sides of that conflict until ``s`` is pressed."""
    va, vb = _open(tmp_path / "a.sqlite"), _open(tmp_path / "b.sqlite", PASS_B)
    try:
        label = {"sensitivity": "confidential"}
        va.remember("doc", "shared", "local " + CONTENT, origin="user", author_id="op-a", metadata=label)
        vb.remember("doc", "shared", "peer " + CONTENT, origin="user", author_id="op-b", metadata=label)
        va.merge_from(vb, author_id="op-a", origin="user")
        screen = _screen(monkeypatch, va, ["2", "s"])
        assert CONTENT not in "\n".join(screen.frames[1]) and "hidden: labelled confidential" in "\n".join(screen.frames[1])
        assert CONTENT in "\n".join(screen.frames[2])
    finally:
        va.close()
        vb.close()


def test_pass_item8d_screen_on_read_only_and_older_release_handles_does_not_raise(tmp_path, monkeypatch, env):
    """PASS check. Every tab and every key on a read-only handle of a current vault, on a read-only
    handle of the 0.1.0a21 file, and on a writable handle of it: the loop ends normally, the read-only
    files are byte-identical, and a redaction made from the screen on the older file verifies."""
    va, vb = _conflicted_pair(tmp_path)
    va.close()
    vb.close()
    every_key = ["1", "a", "d", "r", "s", "j", "k", "n", "b", "2", "l", "p", "x", "s", "3", "x", "j", "x", "s",
                 "4", "c", "v", "?", " ", "\t"]
    a = tmp_path / "a.sqlite"
    main_before = _main(a)
    ro = _open(a, read_only=True)
    try:
        _screen(monkeypatch, ro, every_key, answers=["yes"] * 5 + ["INC-RO", "INC-RO", "yes"])
    finally:
        ro.close()
    assert _main(a) == main_before

    f = _a21(tmp_path)
    ro = SQLiteMemoryVault(str(f), passphrase=FIXTURE_PASS, auto_gate=False, read_only=True)
    try:
        _screen(monkeypatch, ro, every_key, answers=["yes"] * 5 + ["INC-RO", "INC-RO", "yes"])
        for scope in ("team", "default", "no-such-scope"):
            _screen(monkeypatch, ro, ["1", "2", "3", "4"], scope=scope)
    finally:
        ro.close()
    assert _files(f) == {f.name: _main(FIXTURE)}

    rw = SQLiteMemoryVault(str(f), passphrase=FIXTURE_PASS, auto_gate=False)
    try:
        screen = _screen(monkeypatch, rw, ["1", "2", "3"] + ["j"] * 7 + ["x", "4"], answers=["INC-TUI"])
        assert "Redacted seq 1 " in screen.text()
        assert _redacted(rw) == [1] and rw.verify_audit_chain()
    finally:
        rw.close()


# === Item 9: the verify subcommand ===============================================================================


def test_pass_item9_verify_output_and_exit_codes(tmp_path, monkeypatch, capsys, env):
    """PASS check. verify prints one JSON object {"journal_valid", "error"}: exit 0 for a good vault;
    exit 1 with the reason for an edited journal row, for a redaction record that was removed, and for a
    co-signed record whose signature was changed, also when no public key is given: the pinned key is
    read from the vault, so the signature check is not skipped."""
    K = _keys(tmp_path)
    good = tmp_path / "good.sqlite"
    _make(good)
    run = _cli(monkeypatch, capsys, ["verify", "--db", good])
    assert (run.rc, json.loads(run.out), run.err) == (0, {"error": None, "journal_valid": True}, "")

    v = _open(good)
    v._conn.execute("UPDATE audit_journal SET key = 'rewritten' WHERE sequence = 1")
    v._conn.commit()
    v.close()
    run = _cli(monkeypatch, capsys, ["verify", "--db", good])
    report = json.loads(run.out)
    assert run.rc == 1 and report["journal_valid"] is False and "row 1" in report["error"], run.out
    assert sorted(report) == ["error", "journal_valid"] and not run.leaks()

    monkeypatch.setenv("KIBISIS_PASSPHRASE", FIXTURE_PASS)
    removed = _a21(tmp_path, "removed.sqlite")
    run = _cli(monkeypatch, capsys, ["redact-journal", "--db", removed, "--incident", "INC-K", "--sequence", "2"],
               inputs=["INC-K"])
    assert run.rc == 0 and _cli(monkeypatch, capsys, ["verify", "--db", removed]).rc == 0
    v = SQLiteMemoryVault(str(removed), passphrase=FIXTURE_PASS, auto_gate=False)
    v._conn.execute("DELETE FROM audit_redactions")
    v._conn.commit()
    v.close()
    run = _cli(monkeypatch, capsys, ["verify", "--db", removed])
    assert run.rc == 1 and json.loads(run.out)["journal_valid"] is False, (run.rc, run.out, run.err)
    assert "row 2" in json.loads(run.out)["error"], run.out

    signed = _a21(tmp_path, "signed.sqlite")
    run = _cli(monkeypatch, capsys, ["redact-journal", "--db", signed, "--incident", "INC-K", "--sequence", "2",
                                     "--redaction-key", K["ed.priv"]], inputs=["INC-K"])
    assert run.rc == 0
    run = _cli(monkeypatch, capsys, ["verify", "--db", signed])
    assert (run.rc, json.loads(run.out)) == (0, {"error": None, "journal_valid": True})
    v = SQLiteMemoryVault(str(signed), passphrase=FIXTURE_PASS, auto_gate=False)
    row = v._conn.execute("SELECT sig_scheme, signature FROM audit_redactions WHERE sequence = 2").fetchone()
    assert row[0] == "ed25519" and row[1]
    changed = bytes(row[1])[:-1] + bytes([bytes(row[1])[-1] ^ 0x01])
    v._conn.execute("UPDATE audit_redactions SET signature = ? WHERE sequence = 2", (changed,))
    v._conn.commit()
    v.close()
    for extra in ([], ["--redaction-pubkey", K["ed.pub"]]):
        run = _cli(monkeypatch, capsys, ["verify", "--db", signed] + extra)
        assert run.rc == 1 and json.loads(run.out)["journal_valid"] is False, (extra, run.rc, run.out, run.err)
        assert "signature" in json.loads(run.out)["error"], run.out
