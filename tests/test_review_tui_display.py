"""Review tests (TUI area): what stored text does to the operator's screen.

TEST CONVENTION (applies to every test in this file)
- A finding test ASSERTS THE CORRECT/SECURE BEHAVIOUR and is marked
  ``@pytest.mark.xfail(strict=True, reason="<finding id>")`` while the defect exists, so this file is
  green today and goes red the day the defect is fixed.
- Beside each finding test is a positive control: a plain passing test showing the fixture works
  and the neighbouring correct behaviour holds.
- Checks that hold are plain tests named ``test_pass_*``.

The screen tests draw with the real stdlib ``curses`` in a child process whose stdin/stdout/stderr
are a pseudo-terminal, and read the curses screen model back with ``instr``. All vaults are
throwaway files under ``tmp_path``; the passphrase is a throwaway test string.
"""

from __future__ import annotations

import fcntl
import json
import os
import pty
import select
import struct
import subprocess
import sys
import termios
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import pytest

from kibisis import KibisisMCPServer
from kibisis import tui
from kibisis.tui import TuiController
from kibisis.vault import SQLiteMemoryVault

PASS_A = "review-tui-throwaway-passphrase-A"

_CHILD = r'''
import curses, json, os, sys
from kibisis.vault import SQLiteMemoryVault
from kibisis import tui

spec = json.load(open(sys.argv[1]))
v = SQLiteMemoryVault(spec["db"], passphrase=spec["passphrase"], auto_gate=False, verification_quorum=1)
for e in spec["entries"]:
    v.remember(e.get("category", "note"), e["key"], e["content"], origin="model", author_id="agent")
peer = None
if spec.get("conflict"):
    peer = SQLiteMemoryVault(spec["db"] + ".peer", passphrase=spec["passphrase"] + "-peer", auto_gate=False, verification_quorum=1)
    v.remember("doc", "shared", spec["conflict"]["local"], origin="user", author_id="op-a")
    peer.remember("doc", "shared", spec["conflict"]["peer"], origin="user", author_id="op-b")
    v.merge_from(peer, author_id="op-a", origin="user")
ctrl = tui.TuiController(v, author_id="op")
ctrl.switch_tab(int(spec.get("tab", 0)))
res = {"open_conflicts": len(ctrl.open_conflicts())}

def loop(stdscr):
    try:
        tui._draw_screen(stdscr, ctrl)
        res["draw"] = "ok"
    except BaseException as exc:
        res["draw"] = "%s: %s" % (type(exc).__name__, exc)
    if spec.get("admit"):
        res["admit"] = bool(ctrl.admit_selected_candidate())
        try:
            tui._draw_screen(stdscr, ctrl)
            res["draw_after_admit"] = "ok"
        except BaseException as exc:
            res["draw_after_admit"] = "%s: %s" % (type(exc).__name__, exc)
    h, w = stdscr.getmaxyx()
    lines = []
    for y in range(h):
        try:
            lines.append(stdscr.instr(y, 0, w - 1).decode("utf-8", "replace").rstrip())
        except Exception as exc:
            lines.append("<instr error %s>" % exc)
    res["screen"] = lines

curses.wrapper(loop)
v.close()
if peer is not None:
    peer.close()
json.dump(res, open(spec["out"], "w"))
'''


def _draw_under_pty(
    tmp_path: Path,
    entries: List[Dict[str, str]],
    *,
    admit: bool = False,
    conflict: Optional[Dict[str, str]] = None,
    tab: int = 0,
) -> Tuple[Dict[str, Any], bytes]:
    """Store ``entries`` as model-written candidates (and, with ``conflict``, merge a peer vault
    that holds a different text for ``doc/shared``), draw tab ``tab`` with real curses on a 24x80
    pseudo-terminal, and return (result dict, raw bytes the terminal received)."""
    spec = {
        "db": str(tmp_path / "v.sqlite"), "passphrase": PASS_A, "entries": entries,
        "admit": admit, "out": str(tmp_path / "out.json"), "conflict": conflict, "tab": tab,
    }
    (tmp_path / "spec.json").write_text(json.dumps(spec))
    (tmp_path / "child.py").write_text(_CHILD)
    master, slave = pty.openpty()
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))
    env = dict(os.environ, TERM="xterm", LANG="C.UTF-8", LC_ALL="C.UTF-8")
    proc = subprocess.Popen(
        [sys.executable, str(tmp_path / "child.py"), str(tmp_path / "spec.json")],
        stdin=slave, stdout=slave, stderr=slave, env=env, close_fds=True,
    )
    os.close(slave)
    raw = b""
    deadline = time.time() + 60
    while time.time() < deadline:
        ready, _, _ = select.select([master], [], [], 0.2)
        if ready:
            try:
                chunk = os.read(master, 65536)
            except OSError:
                break
            if not chunk:
                break
            raw += chunk
        elif proc.poll() is not None:
            break
    proc.wait(timeout=30)
    os.close(master)
    out = tmp_path / "out.json"
    assert out.exists(), "child produced no result: " + raw[-400:].decode("utf-8", "replace")
    return json.loads(out.read_text()), raw


def _rows(res: Dict[str, Any]) -> List[str]:
    return list(res["screen"])


# --------------------------------------------------------------------------------------------
# Fixture control
# --------------------------------------------------------------------------------------------


def test_control_plain_entry_draws_one_row_and_its_content(tmp_path: Path) -> None:
    """Positive control for every pty test below: an ordinary candidate draws as exactly one list
    row plus a detail pane holding its content. (Convention: see module docstring.)"""
    res, raw = _draw_under_pty(tmp_path, [{"key": "k1", "content": "plain content"}])
    rows = _rows(res)
    assert res["draw"] == "ok"
    assert rows[2].startswith(" default/note:k1  [model]")
    assert rows[3] == ""
    assert any(r.strip() == "Content: plain content" for r in rows)
    assert any(r.strip() == "Entry: default/note:k1  (origin=model)" for r in rows)
    assert rows[23] == "Audit chain VALID."
    assert b"plain content" in raw


def test_control_model_caller_can_store_control_characters_through_the_mcp_tool(tmp_path: Path) -> None:
    """Positive control / precondition for TUI-01 and TUI-02: the party the design excludes from
    review (a model, through the MCP ``kibisis_remember`` tool) can store keys and content that
    contain NUL, CR, LF, backspace and a bidirectional override. (Convention: module docstring.)"""
    vault = SQLiteMemoryVault(str(tmp_path / "v.sqlite"), passphrase=PASS_A, auto_gate=False)
    try:
        server = KibisisMCPServer(vault=vault, scope="default")
        for n, key in enumerate(["k\x00x", "k\nFAKE", "k\rX", "k\x08x", "k\u202ex"]):
            resp = server.handle_request({
                "jsonrpc": "2.0", "id": n, "method": "tools/call",
                "params": {"name": "kibisis_remember",
                           "arguments": {"category": "note", "key": key, "content": "c\x00\x08\n"}},
            })
            assert resp["result"]["isError"] is False
        keys = {item["key"] for item in TuiController(vault, author_id="op").candidate_entries()}
        assert {"k\x00x", "k\nFAKE", "k\rX", "k\x08x", "k\u202ex"} <= keys
    finally:
        vault.close()


# --------------------------------------------------------------------------------------------
# TUI-01: stored text is drawn unsanitised (CR / LF / BS / bidi rewrite what the reviewer sees)
# --------------------------------------------------------------------------------------------


@pytest.mark.xfail(strict=True, reason="TUI-01: backspace in stored content erases text from the reviewer's screen")
def test_tui01_backspace_in_content_cannot_hide_text_from_the_reviewer(tmp_path: Path) -> None:
    """Finding TUI-01. Correct behaviour: every character of the stored content is visible (control
    characters shown in a visible form), so the reviewer admits what they read. Today the content
    ``evil<BS><BS><BS><BS>good`` is drawn as ``Content: good``. (Convention: module docstring.)"""
    res, _ = _draw_under_pty(tmp_path, [{"key": "k1", "content": "evil\x08\x08\x08\x08good"}])
    assert res["draw"] == "ok"
    content_rows = [r for r in _rows(res) if "Content:" in r]
    assert content_rows and "evil" in content_rows[0]


@pytest.mark.xfail(strict=True, reason="TUI-01: carriage return in a stored key overwrites the scope/category/key shown")
def test_tui01_carriage_return_in_key_cannot_overwrite_the_row_identity(tmp_path: Path) -> None:
    """Finding TUI-01. Correct behaviour: the list row and the detail line start with the real
    ``scope/category:`` prefix followed by the real key. Today a key of 39 ``A`` characters, a CR and
    ``note:benign`` is drawn with the row starting ``note:benign  [model]``. (Convention: module
    docstring.)"""
    key = "A" * 39 + "\rnote:benign"
    res, _ = _draw_under_pty(tmp_path, [{"key": key, "content": "c"}])
    rows = _rows(res)
    assert res["draw"] == "ok"
    assert rows[2].startswith(" default/note:AAAA")
    assert not rows[2].startswith("note:benign")


@pytest.mark.xfail(strict=True, reason="TUI-01: newline in a stored key forges an extra list row and overwrites the detail pane")
def test_tui01_newline_in_key_cannot_forge_a_second_list_row(tmp_path: Path) -> None:
    """Finding TUI-01. Correct behaviour: one stored entry occupies one list row. Today the key
    ``k1<LF>FAKE ROW`` draws a second row ``FAKE ROW  [model]  <date>`` that is not an entry.
    (Convention: module docstring.)"""
    res, _ = _draw_under_pty(tmp_path, [{"key": "k1\nFAKE ROW", "content": "c"}])
    rows = _rows(res)
    assert res["draw"] == "ok"
    assert rows[3] == ""
    assert not any(r.startswith("FAKE ROW") for r in rows)


@pytest.mark.xfail(strict=True, reason="TUI-01: bidirectional override characters from stored keys reach the terminal")
def test_tui01_bidi_override_in_key_does_not_reach_the_terminal(tmp_path: Path) -> None:
    """Finding TUI-01. Correct behaviour: U+202E (right-to-left override) and its relatives are
    replaced before drawing. Today the raw character is sent to the terminal. (Convention: module
    docstring.)"""
    res, raw = _draw_under_pty(tmp_path, [{"key": "k\u202egnp.exe", "content": "c"}])
    assert res["draw"] == "ok"
    assert "\u202e".encode("utf-8") not in raw


def test_pass_escape_sequences_in_key_are_made_inert_by_curses(tmp_path: Path) -> None:
    """PASS (checklist 1, ESC/CSI/OSC part). The TUI has no sanitiser of its own, but stdlib curses
    draws ESC as the two visible characters ``^[`` and BEL as ``^G``, so a CSI ``ESC [ 2 J`` or an OSC
    title sequence stored in a key is not delivered to the terminal as a sequence. (Convention:
    module docstring.)"""
    res, raw = _draw_under_pty(tmp_path, [{"key": "k\x1b[2J\x1b]0;PWNED\x07x", "content": "c"}])
    rows = _rows(res)
    assert res["draw"] == "ok"
    assert "k^[[2J^[]0;PWNED^Gx" in rows[2]
    assert b"\x1b]0;PWNED" not in raw
    assert b"\x1b[2J\x1b]" not in raw


def test_pass_c1_control_bytes_in_key_do_not_reach_the_terminal(tmp_path: Path) -> None:
    """PASS (checklist 1, C1 part). U+009B (CSI) and U+009D (OSC) stored in a key or in content are
    not written to the terminal as the bytes C2 9B / C2 9D / C2 9C. (Convention: module docstring.)"""
    res, raw = _draw_under_pty(tmp_path, [{"key": "k\x9b31mRED", "content": "c\x9b2Jd\x9d0;T\x9c"}])
    assert res["draw"] == "ok"
    for seq in (b"\xc2\x9b", b"\xc2\x9d", b"\xc2\x9c"):
        assert seq not in raw
    assert b"\x9b31m" not in raw


def test_pass_very_long_and_combining_keys_are_clipped_without_error(tmp_path: Path) -> None:
    """PASS (checklist 1, long/combining part). A 5000-character key and a key with 300 combining
    marks draw without ``curses.error`` and leave the footer intact. (Convention: module docstring.)"""
    res, _ = _draw_under_pty(tmp_path, [{"key": "K" * 5000, "content": "c"}, {"key": "k" + "\u0301" * 300, "content": "c"}])
    rows = _rows(res)
    assert res["draw"] == "ok"
    assert rows[23] == "Audit chain VALID."
    assert rows[22].startswith("Keys: [j/k] move")


# --------------------------------------------------------------------------------------------
# TUI-02: one stored entry makes the whole screen fail to draw
# --------------------------------------------------------------------------------------------


@pytest.mark.xfail(strict=True, reason="TUI-02: a NUL in a stored key makes _draw_screen raise ValueError")
def test_tui02_nul_in_key_does_not_break_the_screen(tmp_path: Path) -> None:
    """Finding TUI-02. Correct behaviour: the screen draws whatever the entries contain. Today
    ``addnstr`` raises ``ValueError: embedded null character`` and nothing is drawn. (Convention:
    module docstring.)"""
    res, _ = _draw_under_pty(tmp_path, [{"key": "ordinary", "content": "c"}, {"key": "k\x00x", "content": "c"}])
    assert res["draw"] == "ok"


@pytest.mark.xfail(strict=True, reason="TUI-02: a NUL in stored content makes _draw_screen raise ValueError")
def test_tui02_nul_in_content_does_not_break_the_screen(tmp_path: Path) -> None:
    """Finding TUI-02, content variant. (Convention: module docstring.)"""
    res, _ = _draw_under_pty(tmp_path, [{"key": "k1", "content": "c\x00d"}])
    assert res["draw"] == "ok"


@pytest.mark.xfail(strict=True, reason="TUI-02: multi-line stored content runs off the screen and raises curses.error")
def test_tui02_many_newlines_in_content_do_not_break_the_screen(tmp_path: Path) -> None:
    """Finding TUI-02, newline variant. Correct behaviour: content is clipped to the detail pane.
    Today 60 short lines scroll past the bottom row, ``addnstr`` returns ERR and the help and
    status rows are overwritten by entry text. (Convention: module docstring.)"""
    content = "\n".join("line%d" % i for i in range(60))
    res, _ = _draw_under_pty(tmp_path, [{"key": "k1", "content": content}])
    rows = _rows(res)
    assert res["draw"] == "ok"
    assert rows[22].startswith("Keys: [j/k] move")


@pytest.mark.xfail(strict=True, reason="TUI-02: the status line built from a stored key raises curses.error after the action committed")
def test_tui02_status_line_after_admitting_a_newline_key_does_not_break_the_screen(tmp_path: Path) -> None:
    """Finding TUI-02, status-line variant. The admission commits, then the status message
    ``Admitted default/note:k1<LF>FAKE ROW.`` is written on the last screen row and ``addnstr``
    returns ERR. Correct behaviour: the redraw after a committed action succeeds. (Convention:
    module docstring.)"""
    res, _ = _draw_under_pty(tmp_path, [{"key": "k1\nFAKE ROW", "content": "c"}], admit=True)
    assert res["admit"] is True
    assert res["draw_after_admit"] == "ok"


def test_control_status_line_after_admitting_a_plain_key_redraws(tmp_path: Path) -> None:
    """Positive control for the status-line variant of TUI-02. (Convention: module docstring.)"""
    res, _ = _draw_under_pty(tmp_path, [{"key": "k1", "content": "c"}], admit=True)
    assert res["admit"] is True
    assert res["draw_after_admit"] == "ok"
    assert _rows(res)[23] == "Admitted default/note:k1."


# --------------------------------------------------------------------------------------------
# TUI-03: no hide-by-default for entries labelled confidential
# --------------------------------------------------------------------------------------------


class _RecordingScreen:
    """Stands in for a curses window: records every string handed to ``addnstr``."""

    def __init__(self, height: int = 24, width: int = 80) -> None:
        self.height, self.width = height, width
        self.drawn: List[str] = []

    def getmaxyx(self) -> Tuple[int, int]:
        return self.height, self.width

    def erase(self) -> None:
        self.drawn = []

    def addnstr(self, y: int, x: int, text: str, n: int, attr: int = 0) -> None:
        self.drawn.append(str(text))

    def hline(self, *args: Any) -> None:
        pass

    def refresh(self) -> None:
        pass


def _draw_recorded(monkeypatch: pytest.MonkeyPatch, ctrl: TuiController) -> str:
    monkeypatch.setattr(tui.curses, "ACS_HLINE", ord("-"), raising=False)
    screen = _RecordingScreen()
    tui._draw_screen(screen, ctrl)
    return "\n".join(screen.drawn)


@pytest.mark.xfail(strict=True, reason="TUI-03: content of an entry labelled sensitivity=confidential is drawn by default")
def test_tui03_confidential_candidate_content_is_hidden_until_toggled(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Finding TUI-03. Correct behaviour: an entry whose metadata says ``sensitivity: confidential``
    is listed, but its content is not drawn until the operator asks for it. Today the package has
    no handling of that label at all and the detail pane always shows full content. (Convention:
    module docstring.)"""
    vault = SQLiteMemoryVault(str(tmp_path / "v.sqlite"), passphrase=PASS_A, auto_gate=False, verification_quorum=1)
    try:
        vault.remember("note", "labelled", "CONF-MARKER-1 text", origin="model", author_id="agent",
                       metadata={"sensitivity": "confidential"})
        drawn = _draw_recorded(monkeypatch, TuiController(vault, author_id="op"))
        assert "default/note:labelled" in drawn
        assert "CONF-MARKER-1" not in drawn
    finally:
        vault.close()


@pytest.mark.xfail(strict=True, reason="TUI-03: conflict snapshots of entries labelled confidential are drawn by default")
def test_tui03_confidential_conflict_snapshots_are_hidden_until_toggled(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Finding TUI-03, Merge Conflicts tab. (Convention: module docstring.)"""
    va = SQLiteMemoryVault(str(tmp_path / "a.sqlite"), passphrase=PASS_A, auto_gate=False, verification_quorum=1)
    vb = SQLiteMemoryVault(str(tmp_path / "b.sqlite"), passphrase=PASS_A + "-b", auto_gate=False, verification_quorum=1)
    try:
        va.remember("doc", "shared", "CONF-LOCAL-1", origin="user", author_id="op-a", metadata={"sensitivity": "confidential"})
        vb.remember("doc", "shared", "CONF-PEER-1", origin="user", author_id="op-b", metadata={"sensitivity": "confidential"})
        va.merge_from(vb, author_id="op-a", origin="user")
        ctrl = TuiController(va, author_id="op")
        ctrl.switch_tab(1)
        drawn = _draw_recorded(monkeypatch, ctrl)
        assert "default/doc:shared" in drawn
        assert "CONF-LOCAL-1" not in drawn and "CONF-PEER-1" not in drawn
    finally:
        va.close()
        vb.close()


def test_control_unlabelled_content_is_drawn_and_recorded_by_the_fixture(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Positive control for TUI-03: the recording screen sees content of an ordinary entry, and the
    list and status rows. (Convention: module docstring.)"""
    vault = SQLiteMemoryVault(str(tmp_path / "v.sqlite"), passphrase=PASS_A, auto_gate=False, verification_quorum=1)
    try:
        vault.remember("note", "plain", "ORDINARY-MARKER-1 text", origin="model", author_id="agent")
        drawn = _draw_recorded(monkeypatch, TuiController(vault, author_id="op"))
        assert "default/note:plain" in drawn
        assert "Content: ORDINARY-MARKER-1 text" in drawn
        assert "Audit chain VALID." in drawn
    finally:
        vault.close()


def test_pass_audit_and_health_tabs_do_not_draw_entry_content(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """PASS (checklist 2, audit/health/status views). The Audit and Health tabs and the status line
    draw keys, categories and counts but no entry content. (Convention: module docstring.)"""
    vault = SQLiteMemoryVault(str(tmp_path / "v.sqlite"), passphrase=PASS_A, auto_gate=False, verification_quorum=1)
    try:
        vault.remember("note", "plain", "ORDINARY-MARKER-2 text", origin="model", author_id="agent")
        ctrl = TuiController(vault, author_id="op")
        for tab in (2, 3):
            ctrl.switch_tab(tab)
            assert "ORDINARY-MARKER-2" not in _draw_recorded(monkeypatch, ctrl)
    finally:
        vault.close()


# --------------------------------------------------------------------------------------------
# More TUI-01 / TUI-02 variants: wide characters, the Merge Conflicts tab
# --------------------------------------------------------------------------------------------


@pytest.mark.xfail(strict=True, reason="TUI-01: a key of double-width characters spills over the next entry's row")
def test_tui01_wide_characters_in_one_key_do_not_overwrite_the_next_row(tmp_path: Path) -> None:
    """Finding TUI-01, width variant. ``addnstr`` is given a character count, not a column count,
    so 60 double-width characters wrap onto the following row. Correct behaviour: the row of the
    next entry starts with its own ``scope/category:key``. (Convention: module docstring.)"""
    res, _ = _draw_under_pty(tmp_path, [{"key": "plain", "content": "c"}, {"key": "\u6f22" * 60, "content": "c"}])
    rows = _rows(res)
    assert res["draw"] == "ok"
    assert rows[3].startswith(" default/note:plain")


def test_control_two_plain_entries_occupy_two_clean_rows(tmp_path: Path) -> None:
    """Positive control for the width variant: newest entry first, one clean row each.
    (Convention: module docstring.)"""
    res, _ = _draw_under_pty(tmp_path, [{"key": "plain", "content": "c"}, {"key": "second", "content": "c"}])
    rows = _rows(res)
    assert res["draw"] == "ok"
    assert rows[2].startswith(" default/note:second")
    assert rows[3].startswith(" default/note:plain")


@pytest.mark.xfail(strict=True, reason="TUI-02: the status line built from a double-width key raises curses.error after the action committed")
def test_tui02_status_line_after_admitting_a_wide_key_does_not_break_the_screen(tmp_path: Path) -> None:
    """Finding TUI-02, width variant of the status line. (Convention: module docstring.)"""
    res, _ = _draw_under_pty(tmp_path, [{"key": "\u6f22" * 60, "content": "c"}], admit=True)
    assert res["admit"] is True
    assert res["draw_after_admit"] == "ok"


def test_control_plain_conflict_draws_local_and_peer_rows(tmp_path: Path) -> None:
    """Positive control for the Merge Conflicts variants: the fixture opens one conflict and the tab
    draws one ``LOCAL:`` and one ``PEER:`` row with the two texts. (Convention: module docstring.)"""
    res, _ = _draw_under_pty(tmp_path, [], conflict={"local": "local text", "peer": "peer text"}, tab=1)
    rows = [r.strip() for r in _rows(res)]
    assert res["open_conflicts"] == 1
    assert res["draw"] == "ok"
    assert "LOCAL: local text" in rows
    assert "PEER:  peer text" in rows


@pytest.mark.xfail(strict=True, reason="TUI-01: a carriage return in the peer's text overwrites the PEER label in the conflict view")
def test_tui01_carriage_return_in_peer_text_cannot_relabel_the_conflict_rows(tmp_path: Path) -> None:
    """Finding TUI-01, Merge Conflicts tab. Text from the other vault is drawn the same way.
    Correct behaviour: the view has exactly one row starting ``LOCAL:`` and one starting ``PEER:``.
    Today the peer text ``x<CR> LOCAL: forged local text`` replaces the ``PEER:`` label, so the
    operator sees two ``LOCAL:`` rows. (Convention: module docstring.)"""
    res, _ = _draw_under_pty(tmp_path, [], conflict={"local": "local text", "peer": "x\r LOCAL: forged local text"}, tab=1)
    rows = [r.strip() for r in _rows(res)]
    assert res["open_conflicts"] == 1
    assert res["draw"] == "ok"
    assert len([r for r in rows if r.startswith("LOCAL:")]) == 1
    assert len([r for r in rows if r.startswith("PEER:")]) == 1


@pytest.mark.xfail(strict=True, reason="TUI-02: a NUL in the peer's text makes the Merge Conflicts tab fail to draw")
def test_tui02_nul_in_peer_text_does_not_break_the_conflict_view(tmp_path: Path) -> None:
    """Finding TUI-02, Merge Conflicts tab: the conflict cannot be looked at, so it cannot be
    resolved from the TUI. (Convention: module docstring.)"""
    res, _ = _draw_under_pty(tmp_path, [], conflict={"local": "local text", "peer": "peer\x00text"}, tab=1)
    assert res["open_conflicts"] == 1
    assert res["draw"] == "ok"


# --------------------------------------------------------------------------------------------
# TUI-19: content is cut at the right edge with no marker and no way to scroll
# --------------------------------------------------------------------------------------------


@pytest.mark.xfail(strict=True, reason="TUI-19: content past the right edge is cut with no marker and cannot be scrolled")
def test_tui19_reviewer_can_tell_that_content_continues_past_the_screen_edge(tmp_path: Path) -> None:
    """Finding TUI-19. Design 5.1 item 1: "view full content". Correct behaviour: the tail of a
    long content is on screen, or the screen says that more follows. Today a 140-character
    content shows its first ~69 characters and nothing else; the tail is admitted unseen.
    (Convention: module docstring.)"""
    content = "The office printer is on floor 2." + " " * 80 + "HIDDEN-TAIL: and the reviewer never saw this part"
    res, _ = _draw_under_pty(tmp_path, [{"key": "k1", "content": content}])
    rows = _rows(res)
    screen = "\n".join(rows)
    detail = "\n".join(rows[12:22])  # detail pane only; the help row holds "reject+tombstone"
    assert res["draw"] == "ok"
    assert "The office printer is on floor 2." in detail
    assert "HIDDEN-TAIL" in screen or any(mark in detail for mark in ("\u2026", "...", "more", "truncated", ">", "+"))


def test_control_short_content_is_shown_whole_in_the_detail_pane(tmp_path: Path) -> None:
    """Positive control for TUI-19: a content that fits is on screen from first to last character,
    in the rows the finding test reads. (Convention: module docstring.)"""
    content = "The office printer is on floor 2. SHORT-TAIL"
    res, _ = _draw_under_pty(tmp_path, [{"key": "k1", "content": content}])
    detail = "\n".join(_rows(res)[12:22])
    assert res["draw"] == "ok"
    assert "Content: " + content in detail


# --------------------------------------------------------------------------------------------
# TUI-20: design workflows that the TUI does not have; provenance the Review Queue does not show
# --------------------------------------------------------------------------------------------


def _all_tabs_text(monkeypatch: pytest.MonkeyPatch, ctrl: TuiController) -> str:
    drawn = []
    for tab in range(len(tui.TABS)):
        ctrl.switch_tab(tab)
        drawn.append(_draw_recorded(monkeypatch, ctrl))
    return "\n".join(drawn)


@pytest.mark.xfail(strict=True, reason="TUI-20: no tombstone browser/lift and no spill-purge wizard in the TUI (design 5.1 items 4 and 5)")
def test_tui20_tui_offers_tombstone_lift_and_spill_purge(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Finding TUI-20 (Informational). Design 5.1 lists six workflows, among them "Tombstone Browser
    & Selective Lift" and "Spill Purge & Journal Redaction Wizard", and design 6 item 4 asks for
    smoke tests of tombstone lift and spill-purge dry-run. Correct behaviour per the design: some
    tab offers a lift and a purge action. Today the four tabs offer neither; tombstones appear
    only as a count on the Health tab. (Convention: module docstring.)"""
    vault = SQLiteMemoryVault(str(tmp_path / "v.sqlite"), passphrase=PASS_A, auto_gate=False, verification_quorum=1)
    try:
        vault.remember("note", "plain", "text", origin="model", author_id="agent")
        text = _all_tabs_text(monkeypatch, TuiController(vault, author_id="op")).lower()
        assert "lift" in text
        assert "purge" in text
    finally:
        vault.close()


@pytest.mark.xfail(strict=True, reason="TUI-20: the Review Queue shows neither the author nor the quorum progress of a candidate")
def test_tui20_review_queue_shows_author_and_quorum_progress(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Finding TUI-20, provenance part. Design 5.1 item 1: "view full content + provenance (origin,
    author_id, proposed supersession, quorum progress 1/2)". Correct behaviour: after one of two
    attestations the Review Queue shows the author ``agent-7`` and ``1/2``. Today it shows the
    origin only. (Convention: module docstring.)"""
    vault = SQLiteMemoryVault(str(tmp_path / "v.sqlite"), passphrase=PASS_A, auto_gate=False, verification_quorum=2)
    try:
        vault.remember("note", "plain", "text", origin="model", author_id="agent-7")
        ctrl = TuiController(vault, author_id="op")
        ctrl.admit_selected_candidate()
        assert vault.get("note", "plain").metadata.get("verification_pending") == {"have": 1, "need": 2}
        drawn = _draw_recorded(monkeypatch, ctrl)
        assert "agent-7" in drawn
        assert "1/2" in drawn
    finally:
        vault.close()


def test_control_all_four_tabs_draw_and_health_counts_tombstones(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Positive control for TUI-20: the four tabs draw through the recording screen; the Review
    Queue shows the origin, and the Health tab shows a tombstone count. (Convention: module
    docstring.)"""
    vault = SQLiteMemoryVault(str(tmp_path / "v.sqlite"), passphrase=PASS_A, auto_gate=False, verification_quorum=1)
    try:
        vault.remember("note", "plain", "text", origin="model", author_id="agent-7")
        text = _all_tabs_text(monkeypatch, TuiController(vault, author_id="op"))
        assert len(tui.TABS) == 4
        assert "(origin=model)" in text
        assert "Tombstones:           0" in text
        assert "[x] redact row (N2)" in text
    finally:
        vault.close()
