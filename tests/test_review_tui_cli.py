"""Review tests (TUI area): the `tui` subcommand headless and under signals, and the operator CLI
entry points (`merge`, `conflicts`, `redact-journal`, `spill-purge`).

TEST CONVENTION (applies to every test in this file)
- A finding test ASSERTS THE CORRECT/SECURE BEHAVIOUR and is marked
  ``@pytest.mark.xfail(strict=True, reason="<finding id>")`` while the defect exists, so this file is
  green today and goes red the day the defect is fixed.
- Beside each finding test is a positive control: a plain passing test showing the fixture works
  and the neighbouring correct behaviour holds.
- Checks that hold are plain tests named ``test_pass_*``.

Subprocess tests run ``python -m kibisis tui`` with a pseudo-terminal (``pty.openpty``) or with
stdin from DEVNULL/PIPE. All vaults are throwaway files under ``tmp_path``; the passphrases are
throwaway test strings and reach the child only through its own environment.
"""

from __future__ import annotations

import builtins
import fcntl
import getpass
import json
import os
import pty
import select
import signal
import struct
import subprocess
import sys
import termios
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

import pytest

from kibisis import __main__ as cli
from kibisis.vault import SQLiteMemoryVault

PASS_A = "review-tui-throwaway-passphrase-A"
PASS_B = "review-tui-throwaway-passphrase-B"
MARKER = "ENTRY-CONTENT-MARKER-7731"
BANNER = b"KIBISIS OPERATOR TUI"


def _make_vault(db: Path, *, passphrase: str = PASS_A, content: str = MARKER, key: str = "k1") -> None:
    vault = SQLiteMemoryVault(str(db), passphrase=passphrase, auto_gate=False, verification_quorum=1)
    try:
        vault.remember("note", key, content, origin="model", author_id="agent")
    finally:
        vault.close()


def _child_env(term: Optional[str]) -> Dict[str, str]:
    env = dict(os.environ, KIBISIS_PASSPHRASE=PASS_A, LANG="C.UTF-8", LC_ALL="C.UTF-8")
    # The child imports kibisis the way this process does: CI runs from src/ without installing.
    env["PYTHONPATH"] = os.pathsep.join(p for p in sys.path if p)
    # Python 3.13 and later colour a traceback written to a terminal; the tests look for its plain text.
    env["PYTHON_COLORS"] = "0"
    env.pop("TERM", None)
    if term is not None:
        env["TERM"] = term
    return env


_TERMIOS_FIELDS = ("iflag", "oflag", "cflag", "lflag", "ispeed", "ospeed", "cc")


def _terminal_modes(fd: int) -> List[Any]:
    """The terminal attributes, with PENDIN left out of the local flags. PENDIN is not a mode a program
    sets: a BSD kernel (macOS) raises it itself when a terminal goes back to canonical mode and clears it
    at the next read, and nothing reads the slave side of this pty after the child has gone."""
    attrs = termios.tcgetattr(fd)
    attrs[3] &= ~getattr(termios, "PENDIN", 0)
    return attrs


def _tui_argv(db: Path) -> List[str]:
    return [sys.executable, "-m", "kibisis", "tui", "--db", str(db)]


def _run_tui_on_pty(
    db: Path,
    *,
    term: Optional[str] = "xterm",
    keys: bytes = b"q",
    send_signal: Optional[int] = None,
    stdout_to_pipe: bool = False,
    argv: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Run the `tui` subcommand with stdin (and stderr) on a 24x80 pseudo-terminal. Once the banner
    has been drawn, send ``keys`` or ``send_signal``. Returns exit status, the bytes written to the
    pty, the bytes written to the stdout pipe (if any) and whether the terminal modes were put back."""
    master, slave = pty.openpty()
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))
    before = _terminal_modes(slave)
    proc = subprocess.Popen(
        argv or _tui_argv(db), stdin=slave, stderr=slave,
        stdout=subprocess.PIPE if stdout_to_pipe else slave,
        env=_child_env(term), close_fds=True, start_new_session=True,
    )
    fds = [master] + ([proc.stdout.fileno()] if stdout_to_pipe else [])
    seen = {fd: b"" for fd in fds}
    acted = False
    deadline = time.time() + 60
    while time.time() < deadline and fds:
        ready, _, _ = select.select(fds, [], [], 0.2)
        for fd in ready:
            try:
                chunk = os.read(fd, 65536)
            except OSError:
                chunk = b""
            if not chunk and fd != master:
                fds.remove(fd)
            seen[fd] += chunk
        if not acted and any(BANNER in data for data in seen.values()):
            time.sleep(0.3)
            if send_signal is not None:
                os.kill(proc.pid, send_signal)
            else:
                os.write(master, keys)
            acted = True
        if proc.poll() is not None and not ready:
            break
    try:
        proc.wait(timeout=20)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
    after = _terminal_modes(slave)
    for name, was, now in zip(_TERMIOS_FIELDS, before, after):
        if was != now:  # shown by pytest when a test on "restored" fails
            print(f"terminal attribute {name} was {was!r} and is {now!r}")
    os.close(slave)
    os.close(master)
    piped = seen[proc.stdout.fileno()] if stdout_to_pipe else b""
    if stdout_to_pipe:
        proc.stdout.close()
    return {
        "rc": proc.returncode, "pty": seen[master], "pipe": piped,
        "restored": before == after, "banner_seen": acted,
    }


def _cli(
    monkeypatch: pytest.MonkeyPatch,
    argv: Sequence[str],
    *,
    tty: bool,
    inputs: Sequence[str] = (),
    secrets: Sequence[str] = (),
) -> Any:
    """Run a subcommand in-process. ``inputs`` answer ``input()``, ``secrets`` answer
    ``getpass.getpass()``; asking for more than was supplied fails the test."""
    answers, hidden = list(inputs), list(secrets)
    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: tty)
    monkeypatch.setattr(builtins, "input", lambda prompt="": answers.pop(0))
    monkeypatch.setattr(getpass, "getpass", lambda prompt="": hidden.pop(0))
    return cli.main(list(argv))


def _journal_len(db: Path, passphrase: str = PASS_A) -> int:
    vault = SQLiteMemoryVault(str(db), passphrase=passphrase, auto_gate=False)
    try:
        return int(vault._conn.execute("SELECT COUNT(*) FROM audit_journal").fetchone()[0])
    finally:
        vault.close()


@pytest.fixture()
def keyed_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("KIBISIS_PASSPHRASE", PASS_A)
    monkeypatch.setenv("KIBISIS_VERIFICATION_QUORUM", "1")


# --------------------------------------------------------------------------------------------
# Checklist 5: headless behaviour of the `tui` subcommand
# --------------------------------------------------------------------------------------------


@pytest.mark.parametrize("stdin", [subprocess.DEVNULL, subprocess.PIPE], ids=["devnull", "pipe"])
def test_pass_tui_refuses_when_stdin_is_not_a_terminal(tmp_path: Path, stdin: int) -> None:
    """PASS (checklist 5). stdin from DEVNULL or a pipe: exit code 3, a one-line refusal on stderr,
    nothing on stdout, no traceback, and no vault file is created at a new path. (Convention:
    module docstring.)"""
    new_db = tmp_path / "not-created.sqlite"
    done = subprocess.run(_tui_argv(new_db), stdin=stdin, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          env=_child_env("xterm"), timeout=120)
    assert done.returncode == 3
    assert done.stdout == b""
    assert done.stderr.strip().splitlines() == [
        b"refused: tui requires an interactive terminal (stdin is not a TTY); run it yourself in a shell "
        b"(tui is run by a person at a terminal)"
    ]
    assert not new_db.exists()


def test_control_tui_runs_on_a_pty_and_quits_with_q(tmp_path: Path) -> None:
    """Positive control for every pty test in this file: on a pseudo-terminal with TERM=xterm the
    TUI draws its banner and the selected entry, ``q`` ends it with exit code 0, and the terminal
    modes are put back. (Convention: module docstring.)"""
    db = tmp_path / "v.sqlite"
    _make_vault(db)
    result = _run_tui_on_pty(db)
    assert result["banner_seen"] is True
    assert result["rc"] == 0
    assert result["restored"] is True
    assert MARKER.encode() in result["pty"]
    assert b"Traceback" not in result["pty"]


def test_tui12_dumb_terminal_gets_a_clear_refusal_not_a_traceback(tmp_path: Path) -> None:
    """Finding TUI-12. Correct behaviour: a terminal that cannot run the screen gets a one-line
    message and a documented exit code. Today ``curses.curs_set`` raises ``curses.error`` and a
    Python traceback is printed (exit code 1). (Convention: module docstring.)"""
    db = tmp_path / "v.sqlite"
    _make_vault(db)
    result = _run_tui_on_pty(db, term="dumb")
    assert b"Traceback" not in result["pty"]
    assert result["rc"] in (2, 3)


def test_tui12_unset_term_gets_a_clear_refusal_not_a_traceback(tmp_path: Path) -> None:
    """Finding TUI-12, TERM unset (``setupterm: could not find terminal``). (Convention: module
    docstring.)"""
    db = tmp_path / "v.sqlite"
    _make_vault(db)
    result = _run_tui_on_pty(db, term=None)
    assert b"Traceback" not in result["pty"]
    assert result["rc"] in (2, 3)


def test_pass_traceback_on_unusable_terminal_holds_no_entry_content(tmp_path: Path) -> None:
    """PASS (checklist 5, "no traceback that prints entry content"). The traceback of TUI-12 names
    source lines only: the stored content does not appear, and the terminal modes are put back.
    (Convention: module docstring.)"""
    db = tmp_path / "v.sqlite"
    _make_vault(db)
    for term in ("dumb", None):
        result = _run_tui_on_pty(db, term=term)
        assert MARKER.encode() not in result["pty"]
        assert result["restored"] is True


def test_tui13_stdout_not_a_terminal_does_not_receive_entry_content(tmp_path: Path) -> None:
    """Finding TUI-13. ``require_terminal`` checks stdin only. Correct behaviour: with stdout not a
    terminal the subcommand refuses, and in any case writes no entry content to the pipe or file.
    Today the whole screen, content included, is written to the redirected stdout. (Convention:
    module docstring.)"""
    db = tmp_path / "v.sqlite"
    _make_vault(db)
    result = _run_tui_on_pty(db, stdout_to_pipe=True)
    assert MARKER.encode() not in result["pipe"]


# --------------------------------------------------------------------------------------------
# TUI-14: operator commands create a new empty vault at a mistyped path
# --------------------------------------------------------------------------------------------


def test_tui14_tui_on_a_missing_path_does_not_create_a_vault(tmp_path: Path) -> None:
    """Finding TUI-14. Correct behaviour: a path that holds no vault is refused. Today a new vault
    (and its parent directory) is created and the operator sees ``(no items)`` and ``Audit chain
    VALID.``, which reads as "nothing to review". (Convention: module docstring.)"""
    missing = tmp_path / "typo-dir" / "vault.sqlite"
    result = _run_tui_on_pty(missing)
    # The fix refuses the path (exit code 2, one line) before anything is drawn. The review test
    # asserted ``banner_seen is True`` here; a refused path shows no screen, so that is reversed.
    assert result["banner_seen"] is False
    assert result["rc"] == 2
    assert b"no vault at" in result["pty"] and b"Traceback" not in result["pty"]
    assert not missing.exists()
    assert not missing.parent.exists()


def test_tui14_merge_dry_run_does_not_create_a_missing_source_vault(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, keyed_env: None) -> None:
    """Finding TUI-14, merge variant: ``--dry-run`` ("preview ... without writing") needs no
    terminal and creates the missing source vault. (Convention: module docstring.)"""
    target = tmp_path / "a.sqlite"
    _make_vault(target)
    missing = tmp_path / "typo-dir" / "peer.sqlite"
    _cli(monkeypatch, ["merge", "--target", str(target), "--source", str(missing), "--dry-run"], tty=False)
    assert not missing.exists()


def test_tui14_conflicts_listing_does_not_create_a_missing_vault(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, keyed_env: None) -> None:
    """Finding TUI-14, conflicts variant. (Convention: module docstring.)"""
    missing = tmp_path / "typo-dir" / "vault.sqlite"
    _cli(monkeypatch, ["conflicts", "--db", str(missing)], tty=False)
    assert not missing.exists()


def test_pass_merge_dry_run_without_a_terminal_writes_no_journal_rows(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, keyed_env: None, capsys: pytest.CaptureFixture) -> None:
    """PASS and positive control for TUI-14: on two existing vaults ``merge --dry-run`` runs without
    a terminal, reports ``dry_run: true`` and leaves both journals the same length; the same merge
    without ``--dry-run`` is refused with exit code 3. (Convention: module docstring.)"""
    target, source = tmp_path / "a.sqlite", tmp_path / "b.sqlite"
    _make_vault(target, key="only-a")
    _make_vault(source, key="only-b")
    before = (_journal_len(target), _journal_len(source))
    assert _cli(monkeypatch, ["merge", "--target", str(target), "--source", str(source), "--dry-run"], tty=False) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["dry_run"] is True and report["applied_count"] == 1
    assert (_journal_len(target), _journal_len(source)) == before
    assert _cli(monkeypatch, ["merge", "--target", str(target), "--source", str(source)], tty=False) == 3
    assert "requires an interactive terminal" in capsys.readouterr().err
    assert (_journal_len(target), _journal_len(source)) == before


# --------------------------------------------------------------------------------------------
# TUI-15: --redaction-key raises NameError (pathlib.Path is not imported in __main__)
# --------------------------------------------------------------------------------------------


def test_tui15_redact_journal_with_redaction_key_does_not_raise_nameerror(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, keyed_env: None) -> None:
    """Finding TUI-15. Correct behaviour: the option is read and the file is parsed; this file holds
    text that is not a key, so the command is refused with a message (exit 2; T2-05). Before the
    TUI-15 repair the handler raised NameError after the operator confirmed. (Convention: module
    docstring.)"""
    db = tmp_path / "v.sqlite"
    _make_vault(db)
    keyfile = tmp_path / "k.pem"
    keyfile.write_text("not a real key\n")
    rc = _cli(monkeypatch, ["redact-journal", "--db", str(db), "--incident", "INC-1", "--sequence", "1",
                            "--redaction-key", str(keyfile)], tty=True, inputs=["INC-1"])
    assert rc == 2


def test_tui15_merge_with_redaction_key_does_not_raise_nameerror(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, keyed_env: None) -> None:
    """Finding TUI-15, merge variant (reachable with ``--dry-run``, so without a terminal).
    (Convention: module docstring.)"""
    target, source = tmp_path / "a.sqlite", tmp_path / "b.sqlite"
    _make_vault(target, key="only-a")
    _make_vault(source, key="only-b")
    keyfile = tmp_path / "k.pem"
    keyfile.write_text("not a real key\n")
    rc = _cli(monkeypatch, ["merge", "--target", str(target), "--source", str(source), "--dry-run",
                            "--redaction-key", str(keyfile)], tty=False)
    assert rc == 2


def test_tui15_spill_purge_with_redaction_key_does_not_raise_nameerror(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, keyed_env: None) -> None:
    """Finding TUI-15, spill-purge variant: the purge an operator asked for during an incident does
    not happen. (Convention: module docstring.)"""
    db = tmp_path / "v.sqlite"
    _make_vault(db, content="SPILLED-0001 token")
    keyfile = tmp_path / "k.pem"
    keyfile.write_text("not a real key\n")
    rc = _cli(monkeypatch, ["spill-purge", "--db", str(db), "--incident", "INC-9", "--value", "1",
                            "--evidence", str(tmp_path / "evidence.json"), "--redaction-key", str(keyfile)],
              tty=True, inputs=["INC-9"], secrets=["SPILLED-0001 token"])
    assert rc == 2


def test_control_redact_journal_without_redaction_key_works_and_wrong_confirmation_changes_nothing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, keyed_env: None, capsys: pytest.CaptureFixture) -> None:
    """Positive control for TUI-15 and PASS (checklist 3, redact-journal): without the option the
    command asks for the incident id; a wrong answer exits 2 and changes nothing, the right answer
    redacts the row; without a terminal it exits 3. (Convention: module docstring.)"""
    db = tmp_path / "v.sqlite"
    _make_vault(db)
    argv = ["redact-journal", "--db", str(db), "--incident", "INC-1", "--sequence", "1"]
    assert _cli(monkeypatch, argv, tty=False) == 3
    before = _journal_len(db)
    assert _cli(monkeypatch, argv, tty=True, inputs=["something else"]) == 2
    assert "nothing was changed" in capsys.readouterr().err
    assert _journal_len(db) == before
    assert _cli(monkeypatch, argv, tty=True, inputs=["INC-1"]) == 0
    assert _journal_len(db) == before + 1


# --------------------------------------------------------------------------------------------
# Checklist 2 and 6: spill-purge values and merge passphrases
# --------------------------------------------------------------------------------------------


def test_pass_spill_purge_reads_the_value_unechoed_and_stores_it_nowhere(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, keyed_env: None, capsys: pytest.CaptureFixture) -> None:
    """PASS (checklist 2, purge part; checklist 6). The value to purge is read with ``getpass``
    (the test supplies it only through the ``getpass`` stand-in; ``input`` gets only the incident
    id), it is not in stdout, stderr or the evidence record, no other file appears, and the entry
    is gone afterwards. Without a terminal the command exits 3. (Convention: module docstring.)"""
    db = tmp_path / "v.sqlite"
    secret = "SPILLED-0002 token"
    _make_vault(db, content=secret)
    evidence = tmp_path / "evidence.json"
    argv = ["spill-purge", "--db", str(db), "--incident", "INC-9", "--value", "1", "--evidence", str(evidence)]
    assert _cli(monkeypatch, argv, tty=False) == 3
    assert _cli(monkeypatch, argv, tty=True, inputs=["INC-9"], secrets=[secret]) == 0
    captured = capsys.readouterr()
    assert secret not in captured.out and secret not in captured.err
    assert b"SPILLED-0002" not in evidence.read_bytes()
    assert sorted(p.name for p in tmp_path.iterdir() if not p.name.startswith("v.sqlite")) == ["evidence.json"]
    vault = SQLiteMemoryVault(str(db), passphrase=PASS_A, auto_gate=False)
    try:
        assert vault.get("note", "k1") is None
    finally:
        vault.close()


def test_pass_merge_has_no_passphrase_argument_and_refusals_hold_no_passphrase(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, keyed_env: None, capsys: pytest.CaptureFixture) -> None:
    """PASS (checklist 6, merge passphrases). Both vaults are opened with the passphrase from the
    environment (``open_vault``); there is no command-line option that takes one, so none can sit in
    a process listing. A source vault under another passphrase is refused with exit code 2 and a
    message that holds neither passphrase. (Convention: module docstring.)"""
    target, source = tmp_path / "a.sqlite", tmp_path / "b.sqlite"
    _make_vault(target, key="only-a")
    _make_vault(source, key="only-b", passphrase=PASS_B)
    with pytest.raises(SystemExit):
        _cli(monkeypatch, ["merge", "--target", str(target), "--source", str(source), "--source-passphrase", "x"], tty=True)
    capsys.readouterr()
    assert _cli(monkeypatch, ["merge", "--target", str(target), "--source", str(source)], tty=True) == 2
    err = capsys.readouterr().err
    assert "refused (source):" in err
    assert PASS_A not in err and PASS_B not in err


def test_tui17_merge_subcommand_can_merge_vaults_with_different_passphrases(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, keyed_env: None) -> None:
    """Finding TUI-17. Design section 6 (R8) requires merging vaults with different passphrases;
    the library does it (tests/test_r8_symmetric_merge.py). Correct behaviour: the subcommand has an
    unechoed way to give the peer's passphrase. Today it opens both with one environment
    passphrase and refuses. The fix takes the peer's passphrase from a key file
    (``--source-passphrase-file``), not from a prompt, and asks before writing (TUI-06), so this
    test gives a key file and answers the question. (Convention: module docstring.)"""
    target, source = tmp_path / "a.sqlite", tmp_path / "b.sqlite"
    _make_vault(target, key="only-a")
    _make_vault(source, key="only-b", passphrase=PASS_B)
    keyfile = tmp_path / "peer.key"
    keyfile.write_text(PASS_B + "\n")
    keyfile.chmod(0o600)
    rc = _cli(monkeypatch, ["merge", "--target", str(target), "--source", str(source),
                            "--source-passphrase-file", str(keyfile)], tty=True, inputs=["yes"])
    assert rc == 0
    vault = SQLiteMemoryVault(str(target), passphrase=PASS_A, auto_gate=False)
    try:
        assert vault.get("note", "only-b") is not None
    finally:
        vault.close()


# --------------------------------------------------------------------------------------------
# TUI-06 (CLI part): merge and conflict resolution proceed with no confirmation
# --------------------------------------------------------------------------------------------


def test_tui06_merge_asks_before_writing_and_an_empty_answer_means_no(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, keyed_env: None) -> None:
    """Finding TUI-06, CLI part. ``spill-purge`` and ``redact-journal`` ask the operator to type the
    incident id; ``merge`` asks nothing. Correct behaviour: a prompt whose empty answer changes
    nothing. Today the merge is applied at once. (Convention: module docstring.)"""
    target, source = tmp_path / "a.sqlite", tmp_path / "b.sqlite"
    _make_vault(target, key="only-a")
    _make_vault(source, key="only-b")
    before = _journal_len(target)
    _cli(monkeypatch, ["merge", "--target", str(target), "--source", str(source)], tty=True, inputs=[""])
    assert _journal_len(target) == before


def _conflict_id(tmp_path: Path) -> Tuple[Path, str]:
    target, source = tmp_path / "a.sqlite", tmp_path / "b.sqlite"
    va = SQLiteMemoryVault(str(target), passphrase=PASS_A, auto_gate=False, verification_quorum=1)
    vb = SQLiteMemoryVault(str(source), passphrase=PASS_B, auto_gate=False, verification_quorum=1)
    try:
        va.remember("doc", "shared", "local text", origin="user", author_id="op-a")
        vb.remember("doc", "shared", "peer text", origin="user", author_id="op-b")
        va.merge_from(vb, author_id="op-a", origin="user")
        return target, va.list_merge_conflicts(status="open")[0]["conflict_id"]
    finally:
        va.close()
        vb.close()


def _open_conflicts(db: Path) -> int:
    vault = SQLiteMemoryVault(str(db), passphrase=PASS_A, auto_gate=False)
    try:
        return len(vault.list_merge_conflicts(status="open"))
    finally:
        vault.close()


def test_tui06_conflict_resolution_asks_before_writing_and_an_empty_answer_means_no(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, keyed_env: None) -> None:
    """Finding TUI-06, CLI part: ``conflicts --resolve ID`` with no ``--decision`` closes the
    conflict as ``keep_local`` without asking. (Convention: module docstring.)"""
    db, conflict_id = _conflict_id(tmp_path)
    _cli(monkeypatch, ["conflicts", "--db", str(db), "--resolve", conflict_id], tty=True, inputs=[""])
    assert _open_conflicts(db) == 1


def test_pass_conflict_resolution_is_refused_without_a_terminal(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, keyed_env: None, capsys: pytest.CaptureFixture) -> None:
    """PASS (checklist 4) and positive control for the CLI part of TUI-06: without a terminal
    ``conflicts --resolve`` exits 3 and the conflict stays open; listing works and names the
    conflict. (Convention: module docstring.)"""
    db, conflict_id = _conflict_id(tmp_path)
    assert _cli(monkeypatch, ["conflicts", "--db", str(db), "--resolve", conflict_id, "--decision", "take_peer"], tty=False) == 3
    assert "requires an interactive terminal" in capsys.readouterr().err
    assert _open_conflicts(db) == 1
    assert _cli(monkeypatch, ["conflicts", "--db", str(db)], tty=False) == 0
    listed = json.loads(capsys.readouterr().out)
    assert [item["conflict_id"] for item in listed] == [conflict_id]


# --------------------------------------------------------------------------------------------
# Checklist 6: signals
# --------------------------------------------------------------------------------------------


def test_pass_sigterm_puts_the_terminal_back_and_leaves_a_valid_vault(tmp_path: Path) -> None:
    """PASS (checklist 6). SIGTERM while the screen is up: the terminal modes are put back, no
    traceback is printed, and the vault opens with a valid audit chain afterwards. (Convention:
    module docstring.)"""
    db = tmp_path / "v.sqlite"
    _make_vault(db)
    result = _run_tui_on_pty(db, send_signal=signal.SIGTERM)
    assert result["banner_seen"] is True
    assert result["rc"] != 0
    assert result["restored"] is True
    assert b"Traceback" not in result["pty"]
    vault = SQLiteMemoryVault(str(db), passphrase=PASS_A, auto_gate=False)
    try:
        assert vault.verify_audit_chain() is True
    finally:
        vault.close()


def test_pass_sigint_puts_the_terminal_back_and_its_traceback_holds_no_entry_content(tmp_path: Path) -> None:
    """PASS (checklist 6; TUI-12 Ctrl-C half, repaired as T2-04). SIGINT while the screen is up:
    ``curses.wrapper`` puts the terminal back, ``_tui`` closes the vault, prints no traceback and
    ends with exit status 130; nothing printed after the screen is taken down holds entry content.
    (Convention: module docstring.)"""
    db = tmp_path / "v.sqlite"
    _make_vault(db)
    result = _run_tui_on_pty(db, send_signal=signal.SIGINT)
    assert result["banner_seen"] is True
    assert result["restored"] is True
    assert result["rc"] == 130
    assert b"Traceback" not in result["pty"]
    assert b"KeyboardInterrupt" not in result["pty"]
    # xterm's "leave the alternate screen" sequence, which curses writes when it takes the screen down.
    assert b"\x1b[?1049l" in result["pty"]
    after_screen = result["pty"].rsplit(b"\x1b[?1049l", 1)[1]
    assert MARKER.encode() not in after_screen


def test_tui02_tui_subcommand_starts_when_a_stored_key_holds_a_nul(tmp_path: Path) -> None:
    """Finding TUI-02, end to end. ``_draw_screen`` is called outside any ``try`` in the key loop, so
    the ``ValueError`` from ``addnstr`` leaves ``curses.wrapper`` and the process. Correct behaviour:
    the screen comes up and ``q`` ends it with exit code 0. Today nothing is drawn and the exit
    code is 1, every time, while that entry is in the visible part of the queue. (Convention:
    module docstring.)"""
    db = tmp_path / "v.sqlite"
    _make_vault(db, key="k\x00x")
    result = _run_tui_on_pty(db)
    assert result["banner_seen"] is True
    assert result["rc"] == 0


def test_pass_exception_inside_the_loop_puts_the_terminal_back_and_prints_no_entry_content(tmp_path: Path) -> None:
    """PASS (checklist 6, "an exception inside the loop"). When the loop dies of an exception,
    ``curses.wrapper`` puts the terminal modes back, the traceback holds no stored content, and the
    vault opens with a valid chain afterwards. At the review base the TUI-02 ``ValueError`` (a
    stored NUL) ended the loop; since that fix a stored value cannot, so the child replaces the
    frame drawing with a function that raises. (Convention: module docstring.)"""
    db = tmp_path / "v.sqlite"
    _make_vault(db, key="k\x00x")
    child = (
        "import sys\n"
        "from kibisis import tui\n"
        "from kibisis import __main__ as cli\n"
        "def broken(stdscr, ctrl):\n"
        "    ctrl.current_items()\n"
        "    raise RuntimeError('drawing failed')\n"
        "tui._draw_frame = broken\n"
        "sys.exit(cli.main(['tui', '--db', sys.argv[1]]))\n"
    )
    result = _run_tui_on_pty(db, argv=[sys.executable, "-c", child, str(db)])
    assert result["rc"] == 1
    assert b"RuntimeError: drawing failed" in result["pty"]
    assert result["restored"] is True
    assert MARKER.encode() not in result["pty"]
    vault = SQLiteMemoryVault(str(db), passphrase=PASS_A, auto_gate=False)
    try:
        assert vault.verify_audit_chain() is True
    finally:
        vault.close()


def test_tui18_sighup_puts_the_terminal_back(tmp_path: Path) -> None:
    """Finding TUI-18 (Low). Correct behaviour: on SIGHUP the screen is torn down like on SIGTERM.
    Today the default action kills the process and the terminal is left with echo and line mode
    off. (Convention: module docstring.)"""
    db = tmp_path / "v.sqlite"
    _make_vault(db)
    result = _run_tui_on_pty(db, send_signal=signal.SIGHUP)
    assert result["banner_seen"] is True
    assert result["restored"] is True
