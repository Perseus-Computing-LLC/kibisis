"""Tests for the repair of the operator subcommands (TUI-06, TUI-11 to TUI-15, TUI-17): the parts
the review tests do not reach.

``merge`` and ``conflicts --resolve`` ask before writing, ``--yes`` skips the question but not the
terminal check, a path that holds no vault is refused and nothing is created there, a source vault
with its own passphrase is opened from a key file, and ``tui`` refuses a redirected stdout before
it opens the vault. Subcommands run in-process; all vaults are throwaway files under ``tmp_path``.
"""

from __future__ import annotations

import builtins
import json
from pathlib import Path
from typing import Any, List, Sequence, Tuple

import pytest

from kibisis import __main__ as cli
from kibisis import tui
from kibisis.vault import SQLiteMemoryVault

PASS_A = "fix-tui-cli-throwaway-passphrase-A"
PASS_B = "fix-tui-cli-throwaway-passphrase-B"


def _make_vault(db: Path, *, passphrase: str = PASS_A, key: str = "k1", content: str = "some text") -> None:
    vault = SQLiteMemoryVault(str(db), passphrase=passphrase, auto_gate=False, verification_quorum=1)
    try:
        vault.remember("note", key, content, origin="user", author_id="op")
    finally:
        vault.close()


def _open(db: Path, passphrase: str = PASS_A) -> SQLiteMemoryVault:
    return SQLiteMemoryVault(str(db), passphrase=passphrase, auto_gate=False)


def _journal_len(db: Path, passphrase: str = PASS_A) -> int:
    vault = _open(db, passphrase)
    try:
        return int(vault._conn.execute("SELECT COUNT(*) FROM audit_journal").fetchone()[0])
    finally:
        vault.close()


def _has(db: Path, key: str, passphrase: str = PASS_A) -> bool:
    vault = _open(db, passphrase)
    try:
        return vault.get("note", key) is not None
    finally:
        vault.close()


class _Asked:
    """Answers ``input()`` from a list and keeps the questions. Asking for more fails the test."""

    def __init__(self, answers: Sequence[str]) -> None:
        self.answers, self.questions = list(answers), []

    def __call__(self, prompt: str = "") -> str:
        self.questions.append(prompt)
        return self.answers.pop(0)


def _cli(monkeypatch: pytest.MonkeyPatch, argv: Sequence[str], *, tty: bool, inputs: Sequence[str] = ()) -> Tuple[Any, _Asked]:
    asked = _Asked(inputs)
    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: tty)
    monkeypatch.setattr(builtins, "input", asked)
    return cli.main(list(argv)), asked


@pytest.fixture()
def keyed_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("KIBISIS_PASSPHRASE", PASS_A)
    monkeypatch.setenv("KIBISIS_VERIFICATION_QUORUM", "1")
    monkeypatch.delenv("KIBISIS_SOURCE_PASSPHRASE_FILE", raising=False)


def _two_vaults(tmp_path: Path, *, source_passphrase: str = PASS_A) -> Tuple[Path, Path]:
    target, source = tmp_path / "a.sqlite", tmp_path / "b.sqlite"
    _make_vault(target, key="only-a")
    _make_vault(source, key="only-b", passphrase=source_passphrase)
    return target, source


def _key_file(tmp_path: Path, passphrase: str) -> Path:
    keyfile = tmp_path / "peer.key"
    keyfile.write_text(passphrase + "\n")
    keyfile.chmod(0o600)
    return keyfile


# --------------------------------------------------------------------------------------------
# merge: the question (TUI-06)
# --------------------------------------------------------------------------------------------


@pytest.mark.parametrize("answer", ["", "y", "no", "yes please", "merge"])
def test_merge_writes_nothing_unless_the_answer_is_the_word(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, keyed_env: None, capsys: pytest.CaptureFixture, answer: str) -> None:
    target, source = _two_vaults(tmp_path)
    before = (_journal_len(target), _journal_len(source))
    rc, asked = _cli(monkeypatch, ["merge", "--target", str(target), "--source", str(source)], tty=True, inputs=[answer])
    captured = capsys.readouterr()
    assert rc == 2
    assert asked.questions == ["Type yes to merge (Enter alone cancels): "]
    assert captured.out == ""
    assert captured.err.strip().splitlines()[-1] == "refused: not confirmed; nothing was changed"
    assert (_journal_len(target), _journal_len(source)) == before
    assert not _has(target, "only-b")


def test_merge_names_both_vaults_before_the_question_and_merges_on_yes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, keyed_env: None, capsys: pytest.CaptureFixture) -> None:
    target, source = _two_vaults(tmp_path)
    rc, asked = _cli(monkeypatch, ["merge", "--target", str(target), "--source", str(source)], tty=True, inputs=[" Yes "])
    captured = capsys.readouterr()
    assert rc == 0
    assert f"target {target}  source {source}" in captured.err
    assert "This writes the source's entries into the target. --dry-run shows what would change." in captured.err
    assert json.loads(captured.out)["applied_count"] == 1
    assert _has(target, "only-b") and not _has(source, "only-a")


def test_bidirectional_merge_says_that_it_writes_both_vaults(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, keyed_env: None, capsys: pytest.CaptureFixture) -> None:
    target, source = _two_vaults(tmp_path)
    rc, _ = _cli(monkeypatch, ["merge", "--target", str(target), "--source", str(source), "--bidirectional"], tty=True, inputs=["yes"])
    captured = capsys.readouterr()
    assert rc == 0
    assert "into the target and from the target into the source." in captured.err
    assert _has(target, "only-b") and _has(source, "only-a")


def test_merge_yes_flag_skips_the_question(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, keyed_env: None, capsys: pytest.CaptureFixture) -> None:
    target, source = _two_vaults(tmp_path)
    rc, asked = _cli(monkeypatch, ["merge", "--target", str(target), "--source", str(source), "--yes"], tty=True)
    assert rc == 0
    assert asked.questions == []
    assert _has(target, "only-b")


def test_merge_yes_flag_does_not_lift_the_terminal_check(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, keyed_env: None, capsys: pytest.CaptureFixture) -> None:
    """``--yes`` answers the question. It does not let a process without a terminal merge."""
    target, source = _two_vaults(tmp_path)
    before = (_journal_len(target), _journal_len(source))
    rc, asked = _cli(monkeypatch, ["merge", "--target", str(target), "--source", str(source), "--yes"], tty=False)
    assert rc == 3
    assert "requires an interactive terminal" in capsys.readouterr().err
    assert (_journal_len(target), _journal_len(source)) == before


def test_merge_dry_run_asks_nothing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, keyed_env: None, capsys: pytest.CaptureFixture) -> None:
    target, source = _two_vaults(tmp_path)
    before = (_journal_len(target), _journal_len(source))
    for tty in (True, False):
        rc, asked = _cli(monkeypatch, ["merge", "--target", str(target), "--source", str(source), "--dry-run"], tty=tty)
        assert rc == 0 and asked.questions == []
        assert json.loads(capsys.readouterr().out)["dry_run"] is True
    assert (_journal_len(target), _journal_len(source)) == before


def test_end_of_input_at_the_question_means_no(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, keyed_env: None, capsys: pytest.CaptureFixture) -> None:
    target, source = _two_vaults(tmp_path)

    def closed(prompt: str = "") -> str:
        raise EOFError

    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(builtins, "input", closed)
    assert cli.main(["merge", "--target", str(target), "--source", str(source)]) == 2
    assert not _has(target, "only-b")


# --------------------------------------------------------------------------------------------
# merge: a path that holds no vault (TUI-14)
# --------------------------------------------------------------------------------------------


@pytest.mark.parametrize("missing_side", ["target", "source"])
@pytest.mark.parametrize("extra", [[], ["--dry-run"], ["--yes"], ["--bidirectional", "--yes"]])
def test_merge_refuses_a_path_that_holds_no_vault_and_creates_nothing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, keyed_env: None, capsys: pytest.CaptureFixture, missing_side: str, extra: List[str]) -> None:
    existing = tmp_path / "a.sqlite"
    _make_vault(existing)
    missing = tmp_path / "typo-dir" / "peer.sqlite"
    paths = {"target": existing, "source": existing}
    paths[missing_side] = missing
    before = _journal_len(existing)
    rc, asked = _cli(monkeypatch, ["merge", "--target", str(paths["target"]), "--source", str(paths["source"]), *extra], tty=True)
    captured = capsys.readouterr()
    assert rc == 2
    assert asked.questions == []
    assert captured.err.strip().splitlines() == [f"refused ({missing_side}): no vault at {missing}; nothing was created"]
    assert not missing.exists() and not missing.parent.exists()
    assert _journal_len(existing) == before


def test_refusal_escapes_control_characters_in_the_path_it_names(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, keyed_env: None, capsys: pytest.CaptureFixture) -> None:
    missing = tmp_path / "typo\x1b[2J\rdir.sqlite"
    rc, _ = _cli(monkeypatch, ["conflicts", "--db", str(missing)], tty=True)
    err = capsys.readouterr().err
    assert rc == 2
    assert "\x1b" not in err and "\r" not in err
    assert "typo\\x1b[2J\\rdir.sqlite; nothing was created" in err
    assert not missing.exists()


# --------------------------------------------------------------------------------------------
# merge: a source vault with its own passphrase (TUI-17)
# --------------------------------------------------------------------------------------------


def test_source_key_file_can_be_named_in_the_environment(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, keyed_env: None, capsys: pytest.CaptureFixture) -> None:
    target, source = _two_vaults(tmp_path, source_passphrase=PASS_B)
    monkeypatch.setenv("KIBISIS_SOURCE_PASSPHRASE_FILE", str(_key_file(tmp_path, PASS_B)))
    rc, _ = _cli(monkeypatch, ["merge", "--target", str(target), "--source", str(source), "--yes"], tty=True)
    captured = capsys.readouterr()
    assert rc == 0
    assert _has(target, "only-b")
    assert PASS_A not in captured.out + captured.err and PASS_B not in captured.out + captured.err


def test_source_key_file_option_wins_over_the_environment(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, keyed_env: None, capsys: pytest.CaptureFixture) -> None:
    target, source = _two_vaults(tmp_path, source_passphrase=PASS_B)
    wrong = tmp_path / "wrong.key"
    wrong.write_text("not-the-peer-passphrase\n")
    wrong.chmod(0o600)
    monkeypatch.setenv("KIBISIS_SOURCE_PASSPHRASE_FILE", str(wrong))
    argv = ["merge", "--target", str(target), "--source", str(source), "--yes",
            "--source-passphrase-file", str(_key_file(tmp_path, PASS_B))]
    rc, _ = _cli(monkeypatch, argv, tty=True)
    assert rc == 0
    assert _has(target, "only-b")


def test_bidirectional_merge_writes_a_source_vault_that_has_its_own_passphrase(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, keyed_env: None, capsys: pytest.CaptureFixture) -> None:
    target, source = _two_vaults(tmp_path, source_passphrase=PASS_B)
    argv = ["merge", "--target", str(target), "--source", str(source), "--bidirectional", "--yes",
            "--source-passphrase-file", str(_key_file(tmp_path, PASS_B))]
    rc, _ = _cli(monkeypatch, argv, tty=True)
    assert rc == 0
    assert _has(target, "only-b") and _has(source, "only-a", PASS_B)


def test_wrong_or_missing_source_key_is_refused_without_a_passphrase_in_the_message(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, keyed_env: None, capsys: pytest.CaptureFixture) -> None:
    target, source = _two_vaults(tmp_path, source_passphrase=PASS_B)
    before = _journal_len(target)
    base = ["merge", "--target", str(target), "--source", str(source), "--yes"]

    rc, _ = _cli(monkeypatch, base, tty=True)
    err = capsys.readouterr().err
    assert rc == 2
    assert "refused (source):" in err and "--source-passphrase-file or KIBISIS_SOURCE_PASSPHRASE_FILE" in err

    wrong = tmp_path / "wrong.key"
    wrong.write_text("not-the-peer-passphrase\n")
    wrong.chmod(0o600)
    rc, _ = _cli(monkeypatch, base + ["--source-passphrase-file", str(wrong)], tty=True)
    err_wrong = capsys.readouterr().err
    assert rc == 2 and "refused (source):" in err_wrong
    assert "--source-passphrase-file or" not in err_wrong  # the hint is for a key that was not given

    rc, _ = _cli(monkeypatch, base + ["--source-passphrase-file", str(tmp_path / "absent.key")], tty=True)
    err_absent = capsys.readouterr().err
    assert rc == 2 and "refused (source):" in err_absent

    for text in (err, err_wrong, err_absent):
        assert PASS_A not in text and PASS_B not in text and "not-the-peer-passphrase" not in text
        assert "Traceback" not in text
    assert _journal_len(target) == before


def test_merge_has_no_option_that_takes_a_passphrase_value(monkeypatch: pytest.MonkeyPatch, keyed_env: None, tmp_path: Path, capsys: pytest.CaptureFixture) -> None:
    """A prefix of ``--source-passphrase-file`` is not accepted as a short form of it."""
    target, source = _two_vaults(tmp_path)
    for option in ("--source-passphrase", "--source-pass", "--passphrase"):
        with pytest.raises(SystemExit) as stop:
            _cli(monkeypatch, ["merge", "--target", str(target), "--source", str(source), option, "x"], tty=True)
        assert stop.value.code == 2
    capsys.readouterr()


# --------------------------------------------------------------------------------------------
# conflicts (TUI-06, TUI-14)
# --------------------------------------------------------------------------------------------


def _conflict(tmp_path: Path) -> Tuple[Path, str]:
    db, peer = tmp_path / "a.sqlite", tmp_path / "b.sqlite"
    va = SQLiteMemoryVault(str(db), passphrase=PASS_A, auto_gate=False, verification_quorum=1)
    vb = SQLiteMemoryVault(str(peer), passphrase=PASS_B, auto_gate=False, verification_quorum=1)
    try:
        va.remember("doc", "shared", "local text", origin="user", author_id="op-a")
        vb.remember("doc", "shared", "peer text", origin="user", author_id="op-b")
        va.merge_from(vb, author_id="op-a", origin="user")
        return db, va.list_merge_conflicts(status="open")[0]["conflict_id"]
    finally:
        va.close()
        vb.close()


def _open_conflicts(db: Path) -> int:
    vault = _open(db)
    try:
        return len(vault.list_merge_conflicts(status="open"))
    finally:
        vault.close()


@pytest.mark.parametrize("answer", ["", "y", "keep_local"])
def test_conflict_resolution_names_the_conflict_and_needs_the_word(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, keyed_env: None, capsys: pytest.CaptureFixture, answer: str) -> None:
    db, conflict_id = _conflict(tmp_path)
    before = _journal_len(db)
    rc, asked = _cli(monkeypatch, ["conflicts", "--db", str(db), "--resolve", conflict_id, "--decision", "take_peer"], tty=True, inputs=[answer])
    captured = capsys.readouterr()
    assert rc == 2
    assert asked.questions == [
        f"Type yes to resolve conflict {conflict_id} on default/doc:shared with take_peer (Enter alone cancels): "
    ]
    assert captured.out == ""
    assert "refused: not confirmed; nothing was changed" in captured.err
    assert _open_conflicts(db) == 1 and _journal_len(db) == before


def test_conflict_resolution_runs_on_yes_and_with_the_yes_flag(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, keyed_env: None, capsys: pytest.CaptureFixture) -> None:
    db, conflict_id = _conflict(tmp_path)
    rc, asked = _cli(monkeypatch, ["conflicts", "--db", str(db), "--resolve", conflict_id, "--decision", "take_peer"], tty=True, inputs=["yes"])
    assert rc == 0 and len(asked.questions) == 1
    assert _open_conflicts(db) == 0
    vault = _open(db)
    try:
        assert vault.get("doc", "shared").content == "peer text"
    finally:
        vault.close()

    other = tmp_path / "second"
    other.mkdir()
    db2, conflict_id2 = _conflict(other)
    rc, asked = _cli(monkeypatch, ["conflicts", "--db", str(db2), "--resolve", conflict_id2, "--yes"], tty=True)
    assert rc == 0 and asked.questions == []
    assert _open_conflicts(db2) == 0


def test_conflict_resolution_yes_flag_does_not_lift_the_terminal_check(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, keyed_env: None, capsys: pytest.CaptureFixture) -> None:
    db, conflict_id = _conflict(tmp_path)
    rc, _ = _cli(monkeypatch, ["conflicts", "--db", str(db), "--resolve", conflict_id, "--yes"], tty=False)
    assert rc == 3
    assert _open_conflicts(db) == 1


def test_unknown_conflict_id_is_refused_after_the_question_with_one_line(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, keyed_env: None, capsys: pytest.CaptureFixture) -> None:
    db, _ = _conflict(tmp_path)
    before = _journal_len(db)
    rc, asked = _cli(monkeypatch, ["conflicts", "--db", str(db), "--resolve", "no-such\x1b-id"], tty=True, inputs=["yes"])
    captured = capsys.readouterr()
    assert rc == 2
    assert "\x1b" not in asked.questions[0] and "no-such\\x1b-id" in asked.questions[0]
    assert "Traceback" not in captured.err
    assert _open_conflicts(db) == 1 and _journal_len(db) == before


def test_conflict_listing_needs_no_terminal_and_asks_nothing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, keyed_env: None, capsys: pytest.CaptureFixture) -> None:
    db, conflict_id = _conflict(tmp_path)
    before = _journal_len(db)
    rc, asked = _cli(monkeypatch, ["conflicts", "--db", str(db)], tty=False)
    assert rc == 0 and asked.questions == []
    assert [c["conflict_id"] for c in json.loads(capsys.readouterr().out)] == [conflict_id]
    assert _journal_len(db) == before


@pytest.mark.parametrize("extra", [[], ["--all"], ["--resolve", "some-id", "--yes"]])
def test_conflicts_refuses_a_path_that_holds_no_vault(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, keyed_env: None, capsys: pytest.CaptureFixture, extra: List[str]) -> None:
    missing = tmp_path / "typo-dir" / "vault.sqlite"
    rc, _ = _cli(monkeypatch, ["conflicts", "--db", str(missing), *extra], tty=True)
    assert rc == 2
    assert capsys.readouterr().err.strip().splitlines() == [f"refused: no vault at {missing}; nothing was created"]
    assert not missing.parent.exists()


# --------------------------------------------------------------------------------------------
# redact-journal and the key file (TUI-11, TUI-15)
# --------------------------------------------------------------------------------------------


@pytest.mark.parametrize("incident", ["has space", "bang!", ".leading", "x" * 65, "esc\x1b"])
def test_redact_journal_refuses_an_incident_id_outside_the_rule_before_it_asks(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, keyed_env: None, capsys: pytest.CaptureFixture, incident: str) -> None:
    db = tmp_path / "v.sqlite"
    _make_vault(db)
    before = _journal_len(db)
    rc, asked = _cli(monkeypatch, ["redact-journal", "--db", str(db), "--incident", incident, "--sequence", "1"], tty=True, inputs=[incident])
    err = capsys.readouterr().err
    assert rc == 2
    assert asked.questions == []
    assert err.startswith("refused: --incident must be 1 to 64 characters")
    assert "\x1b" not in err
    assert _journal_len(db) == before


@pytest.mark.parametrize("command", ["redact-journal", "merge"])
def test_key_file_that_cannot_be_read_is_refused_before_any_question(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, keyed_env: None, capsys: pytest.CaptureFixture, command: str) -> None:
    target, source = _two_vaults(tmp_path)
    absent = tmp_path / "absent-signing.key"
    before = (_journal_len(target), _journal_len(source))
    if command == "merge":
        argv = ["merge", "--target", str(target), "--source", str(source), "--redaction-key", str(absent)]
    else:
        argv = ["redact-journal", "--db", str(target), "--incident", "INC-1", "--sequence", "1", "--redaction-key", str(absent)]
    rc, asked = _cli(monkeypatch, argv, tty=True, inputs=["yes"])
    err = capsys.readouterr().err
    assert rc == 2
    assert asked.questions == []
    assert err.startswith("refused: cannot read --redaction-key:") and "Traceback" not in err
    assert (_journal_len(target), _journal_len(source)) == before


# --------------------------------------------------------------------------------------------
# tui: the checks before the vault is opened (TUI-09, TUI-12, TUI-13, TUI-14)
# --------------------------------------------------------------------------------------------


def test_tui_refuses_a_redirected_stdout_before_it_opens_the_vault(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, keyed_env: None, capsys: pytest.CaptureFixture) -> None:
    db = tmp_path / "v.sqlite"
    _make_vault(db, content="STDOUT-MARKER-1 text")
    opened: List[Any] = []
    monkeypatch.setattr(cli, "open_vault", lambda *args, **kwargs: opened.append(args))
    monkeypatch.setattr(cli.sys.stdout, "isatty", lambda: False)
    rc, _ = _cli(monkeypatch, ["tui", "--db", str(db)], tty=True)
    captured = capsys.readouterr()
    assert rc == 2
    assert opened == []
    assert captured.out == ""
    assert captured.err.strip().splitlines() == [
        "refused: tui requires an interactive terminal (stdout is not a TTY); "
        "it draws a screen and writes nothing to a file or pipe"
    ]


def test_tui_refuses_a_path_that_holds_no_vault(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, keyed_env: None, capsys: pytest.CaptureFixture) -> None:
    missing = tmp_path / "typo-dir" / "vault.sqlite"
    monkeypatch.setattr(tui, "require_terminal", lambda name: None)
    rc, _ = _cli(monkeypatch, ["tui", "--db", str(missing)], tty=True)
    assert rc == 2
    assert capsys.readouterr().err.strip().splitlines() == [f"refused: no vault at {missing}; nothing was created"]
    assert not missing.parent.exists()


def test_tui_opens_the_vault_with_the_quorum_pinned_and_closes_it(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, keyed_env: None) -> None:
    db = tmp_path / "v.sqlite"
    _make_vault(db)
    seen: List[Any] = []
    real_open = cli.open_vault

    def spying_open(*args: Any, **kwargs: Any) -> Any:
        vault = real_open(*args, **kwargs)
        seen.append((kwargs, vault))
        return vault

    monkeypatch.setattr(cli, "open_vault", spying_open)
    monkeypatch.setattr(tui, "require_terminal", lambda name: None)
    monkeypatch.setattr(tui, "run_tui", lambda vault, scope=None: 0)
    rc, _ = _cli(monkeypatch, ["tui", "--db", str(db)], tty=True)
    assert rc == 0
    (kwargs, vault), = seen
    assert kwargs.get("pin_quorum") is True
    with pytest.raises(Exception):
        vault._conn.execute("SELECT 1")  # closed by the subcommand


def test_tui_reports_a_screen_that_cannot_start_in_one_line_and_closes_the_vault(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, keyed_env: None, capsys: pytest.CaptureFixture) -> None:
    db = tmp_path / "v.sqlite"
    _make_vault(db)

    def no_screen(fn: Any) -> Any:
        raise tui.curses.error("setupterm: could not find terminal")

    monkeypatch.setattr(tui, "require_terminal", lambda name: None)
    monkeypatch.setattr(tui.curses, "wrapper", no_screen)
    rc, _ = _cli(monkeypatch, ["tui", "--db", str(db)], tty=True)
    assert rc == 2
    assert capsys.readouterr().err.strip().splitlines() == [
        "refused: tui could not start the screen on this terminal: setupterm: could not find terminal"
    ]
    assert _journal_len(db) >= 1  # the vault opens again: it was closed, not left locked


def test_printable_escapes_what_a_terminal_would_obey() -> None:
    assert cli._printable("plain/path.sqlite") == "plain/path.sqlite"
    assert cli._printable("a\x1b[2Jb\rc\nd") == "a\\x1b[2Jb\\rc\\nd"
    assert cli._printable("a\u202eb") == "a\\u202eb"
    assert cli._printable(Path("/tmp/x")) == "/tmp/x"
