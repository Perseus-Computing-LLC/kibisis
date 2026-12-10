"""Tests for the repair of the operator screen (TUI-01 to TUI-11, TUI-19): the parts the review
tests do not reach.

The review tests (``tests/test_review_tui_*.py``) show each defect once. These add the neighbouring
cases: every action key refuses without the typed word, an action on an item that changed after it
was drawn does nothing, a long value can be paged to its end, and content labelled confidential is
hidden until asked for. The loop tests run the real ``run_tui`` key loop against a stand-in screen;
nothing here needs a terminal. All vaults are throwaway files under ``tmp_path``.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Callable, List, Optional, Sequence, Tuple

import pytest

from kibisis import tui
from kibisis.models import EpistemicState
from kibisis.tui import TuiController
from kibisis.vault import SQLiteMemoryVault

PASS_A = "fix-tui-throwaway-passphrase-A"
PASS_B = "fix-tui-throwaway-passphrase-B"


def _vault(tmp_path: Path, name: str = "a.sqlite", *, quorum: int = 1, passphrase: str = PASS_A) -> SQLiteMemoryVault:
    return SQLiteMemoryVault(str(tmp_path / name), passphrase=passphrase, auto_gate=False, verification_quorum=quorum)


def _journal_len(vault: SQLiteMemoryVault) -> int:
    return int(vault._conn.execute("SELECT COUNT(*) FROM audit_journal").fetchone()[0])


class _Screen:
    """Stands in for a curses window: feeds key codes and prompt answers, records what is drawn."""

    def __init__(
        self,
        keys: Sequence[str] = (),
        *,
        answers: Sequence[str] = (),
        before_key: Optional[Callable[[int, str], None]] = None,
        size: Tuple[int, int] = (24, 100),
    ) -> None:
        self._keys, self._pos = list(keys), 0
        self._answers = list(answers)
        self._before_key = before_key
        self._size = size
        self.frames: List[List[str]] = []
        self.prompts = 0

    def getmaxyx(self) -> Tuple[int, int]:
        return self._size

    def erase(self) -> None:
        self.frames.append([])

    def addnstr(self, y: int, x: int, text: str, n: int, attr: int = 0) -> None:
        if not self.frames:
            self.frames.append([])
        self.frames[-1].append(str(text))

    def hline(self, *args: Any) -> None:
        pass

    def refresh(self) -> None:
        pass

    def keypad(self, flag: bool) -> None:
        pass

    def move(self, y: int, x: int) -> None:
        pass

    def clrtoeol(self) -> None:
        pass

    def getch(self) -> int:
        if self._pos >= len(self._keys):
            return ord("q")
        key = self._keys[self._pos]
        if self._before_key is not None:
            self._before_key(self._pos, key)
        self._pos += 1
        return ord(key)

    def getstr(self, y: int, x: int, n: int) -> bytes:
        self.prompts += 1
        return (self._answers.pop(0) if self._answers else "").encode("utf-8")

    def last_frame(self) -> str:
        return "\n".join(self.frames[-1])

    def everything(self) -> str:
        return "\n".join("\n".join(frame) for frame in self.frames)


def _run_loop(monkeypatch: pytest.MonkeyPatch, vault: SQLiteMemoryVault, screen: _Screen) -> int:
    monkeypatch.setattr(tui, "require_terminal", lambda name: None)
    monkeypatch.setattr(tui.curses, "wrapper", lambda fn: fn(screen))
    monkeypatch.setattr(tui.curses, "curs_set", lambda n: None)
    monkeypatch.setattr(tui.curses, "echo", lambda: None)
    monkeypatch.setattr(tui.curses, "noecho", lambda: None)
    monkeypatch.setattr(tui.curses, "ACS_HLINE", ord("-"), raising=False)
    return tui.run_tui(vault)


def _draw(monkeypatch: pytest.MonkeyPatch, ctrl: TuiController, size: Tuple[int, int] = (24, 100)) -> _Screen:
    monkeypatch.setattr(tui.curses, "ACS_HLINE", ord("-"), raising=False)
    screen = _Screen(size=size)
    tui._draw_screen(screen, ctrl)
    return screen


def _conflict_pair(tmp_path: Path, **metadata: Any) -> Tuple[SQLiteMemoryVault, SQLiteMemoryVault]:
    va, vb = _vault(tmp_path, "a.sqlite"), _vault(tmp_path, "b.sqlite", passphrase=PASS_B)
    extra = {"metadata": metadata} if metadata else {}
    va.remember("doc", "shared", "local text", origin="user", author_id="op-a", **extra)
    vb.remember("doc", "shared", "peer text", origin="user", author_id="op-b", **extra)
    va.merge_from(vb, author_id="op-a", origin="user")
    return va, vb


# --------------------------------------------------------------------------------------------
# The text preparation step (TUI-01, TUI-02)
# --------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "stored, shown",
    [
        ("a\nb", "a\\nb"),
        ("a\rb", "a\\rb"),
        ("a\tb", "a\\tb"),
        ("a\x00b", "a\\x00b"),
        ("a\x08b", "a\\x08b"),
        ("a\x1b[2Jb", "a\\x1b[2Jb"),
        ("a\x7fb", "a\\x7fb"),
        ("a\x9bb", "a\\x9bb"),
        ("a\u202eb", "a\\u202eb"),
        ("a\u2066b", "a\\u2066b"),
        ("a\u200bb", "a\\u200bb"),
        ("a\u2028b", "a\\u2028b"),
        ("a\U000e0001b", "a\\U000e0001b"),
        ("plain text", "plain text"),
        ("\u6f22\u5b57", "\u6f22\u5b57"),
    ],
)
def test_display_text_shows_control_and_format_characters_as_escapes(stored: str, shown: str) -> None:
    assert tui.display_text(stored) == shown


def test_display_text_doubles_a_stored_backslash_so_an_escape_cannot_be_imitated() -> None:
    """Stored text that spells an escape and stored text that holds the character differ on screen."""
    assert tui.display_text("a\\nb") == "a\\\\nb"
    assert tui.display_text("a\nb") == "a\\nb"
    assert tui.display_text("a\\nb") != tui.display_text("a\nb")


def test_display_text_escapes_a_leading_combining_mark() -> None:
    """A combining mark at the start of a value would attach to the label drawn before it."""
    assert tui.display_text("\u0301x") == "\\u0301x"
    assert tui.display_text("e\u0301x") == "e\u0301x"


def test_display_text_accepts_values_that_are_not_strings() -> None:
    assert tui.display_text(None) == "None"
    assert tui.display_text(12) == "12"


def test_clip_counts_display_columns_and_marks_the_cut() -> None:
    assert tui.clip("abcdef", 6) == "abcdef"
    assert tui.clip("abcdefg", 6) == "abcde" + tui.CUT_MARK
    wide = "\u6f22" * 10  # 20 columns
    assert tui.text_width(wide) == 20
    cut = tui.clip(wide, 9)
    assert tui.text_width(cut) <= 9
    assert cut.endswith(tui.CUT_MARK)
    assert tui.clip("abc", 0) == ""


def test_wrap_columns_keeps_every_character_and_indents_continuation_rows() -> None:
    text = "".join(chr(ord("a") + i % 26) for i in range(95)) + "\u6f22" * 7
    rows = tui.wrap_columns(text, 30)
    assert all(tui.text_width(row) <= 30 for row in rows)
    assert all(row.startswith("  ") for row in rows[1:])
    assert rows[0] + "".join(row[2:] for row in rows[1:]) == text


def test_a_string_the_screen_refuses_is_drawn_in_ascii_and_a_second_refusal_is_dropped() -> None:
    """One row that cannot be drawn does not end the frame."""

    class Picky:
        def __init__(self, refuse_all: bool) -> None:
            self.refuse_all, self.drawn = refuse_all, []

        def addnstr(self, y: int, x: int, text: str, n: int, attr: int = 0) -> None:
            if self.refuse_all or not text.isascii():
                raise tui.curses.error("addnwstr() returned ERR")
            self.drawn.append(text)

    picky = Picky(refuse_all=False)
    tui._put(picky, 0, 0, "caf\u00e9", 20)
    assert picky.drawn == ["caf\\xe9"]
    tui._put(Picky(refuse_all=True), 0, 0, "text", 20)  # must not raise


def test_status_line_is_prepared_like_stored_text(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    vault = _vault(tmp_path)
    try:
        ctrl = TuiController(vault, author_id="op")
        ctrl.status_message = "done\r\x1b[2Jforged"
        frame = _draw(monkeypatch, ctrl).frames[-1]
        assert frame[-1] == "done\\r\\x1b[2Jforged"
    finally:
        vault.close()


# --------------------------------------------------------------------------------------------
# TUI-19: a long value can be read to its end
# --------------------------------------------------------------------------------------------


def test_long_content_is_paged_and_every_part_of_it_can_be_shown(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    vault = _vault(tmp_path)
    try:
        words = [f"w{i:04d}" for i in range(400)]
        vault.remember("note", "long", " ".join(words), origin="model", author_id="agent")
        screen = _Screen(["n"] * 12 + ["b"] * 12)
        assert _run_loop(monkeypatch, vault, screen) == 0
        first = screen.frames[0]
        assert any("-- more: rows 1-" in row and "[n] next page" in row for row in first)
        # Every row of the wrapped value was on screen in some frame.
        drawn = {row for frame in screen.frames for row in frame}
        expected = tui.wrap_columns("Content: " + " ".join(words), 98)
        assert len(expected) > 20
        assert [row for row in expected if row not in drawn] == []
        # Paging back ends on the first page again.
        assert any("-- more: rows 1-" in row for row in screen.frames[-1])
    finally:
        vault.close()


def test_paging_stops_at_both_ends_and_is_reset_by_moving_to_another_entry(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    vault = _vault(tmp_path)
    try:
        vault.remember("note", "long", "x" * 3000, origin="model", author_id="agent")
        vault.remember("note", "short", "short text", origin="model", author_id="agent")
        ctrl = TuiController(vault, author_id="op")
        ctrl.selected_index = 1  # newest first: index 1 is "long"
        _draw(monkeypatch, ctrl)
        ctrl.page_detail(-1)
        assert ctrl.detail_offset == 0
        for _ in range(100):
            ctrl.page_detail(1)
            _draw(monkeypatch, ctrl)
        assert ctrl.detail_offset == ctrl._detail_total - ctrl._detail_page
        ctrl.move_selection(-1)
        assert ctrl.detail_offset == 0
    finally:
        vault.close()


def test_short_content_shows_no_paging_row(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    vault = _vault(tmp_path)
    try:
        vault.remember("note", "short", "short text", origin="model", author_id="agent")
        frame = _draw(monkeypatch, TuiController(vault, author_id="op")).last_frame()
        assert "Content: short text" in frame
        assert "-- more" not in frame
    finally:
        vault.close()


def test_small_terminal_still_shows_the_status_line(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    vault = _vault(tmp_path)
    try:
        ctrl = TuiController(vault, author_id="op")
        ctrl.status_message = "Admitted default/note:k."
        frame = _draw(monkeypatch, ctrl, size=(6, 60)).frames[-1]
        assert frame[0].startswith("Terminal too small")
        assert frame[-1] == "Admitted default/note:k."
    finally:
        vault.close()


def test_key_list_is_shown_by_the_question_mark_and_left_by_any_key(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """While the key list is up a key only closes it: ``a`` does not admit, ``q`` does not quit."""
    vault = _vault(tmp_path)
    try:
        vault.remember("note", "c1", "text one", origin="model", author_id="agent")
        before = _journal_len(vault)
        screen = _Screen(["?", "a", "?", "q"])
        assert _run_loop(monkeypatch, vault, screen) == 0
        assert "Every action asks first." in "\n".join(screen.frames[1])
        assert screen.prompts == 0
        assert _journal_len(vault) == before
        assert len(screen.frames) == 5  # the q after the second ? closed the list; the loop went on
    finally:
        vault.close()


# --------------------------------------------------------------------------------------------
# TUI-06: every action asks first, and only the typed word confirms
# --------------------------------------------------------------------------------------------


@pytest.mark.parametrize("key", ["a", "d", "r"])
@pytest.mark.parametrize("answer", ["", "y", "a", "no", "ye", "yes please"])
def test_candidate_keys_do_nothing_without_the_typed_word(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, key: str, answer: str) -> None:
    vault = _vault(tmp_path)
    try:
        vault.remember("note", "c1", "text one", origin="model", author_id="agent")
        before = _journal_len(vault)
        screen = _Screen([key], answers=[answer])
        assert _run_loop(monkeypatch, vault, screen) == 0
        assert screen.prompts == 1
        assert _journal_len(vault) == before
        assert vault.get("note", "c1").epistemic_state == EpistemicState.CANDIDATE
        assert screen.frames[-1][-1] == "Not confirmed; nothing was done to default/note:c1."
    finally:
        vault.close()


@pytest.mark.parametrize(
    "key, question",
    [
        ("a", "Admit default/note:c1 (origin=model) as verified?"),
        ("d", "Mark default/note:c1 disputed?"),
        ("r", "Reject default/note:c1 and block its value?"),
    ],
)
def test_candidate_question_names_the_entry_and_the_action(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, key: str, question: str) -> None:
    vault = _vault(tmp_path)
    try:
        vault.remember("note", "c1", "text one", origin="model", author_id="agent")
        screen = _Screen([key])
        assert _run_loop(monkeypatch, vault, screen) == 0
        assert question in screen.frames[0]
        assert "Type yes and Enter to confirm (Enter alone cancels): " in screen.frames[0]
    finally:
        vault.close()


def test_confirmation_accepts_the_word_in_any_case_and_with_spaces_around_it(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    vault = _vault(tmp_path)
    try:
        vault.remember("note", "c1", "text one", origin="model", author_id="agent")
        screen = _Screen(["a"], answers=["  YES "])
        assert _run_loop(monkeypatch, vault, screen) == 0
        assert vault.get("note", "c1").epistemic_state == EpistemicState.VERIFIED
        assert screen.frames[-1][-1] == "Admitted default/note:c1."
    finally:
        vault.close()


def test_question_escapes_control_characters_in_the_key_it_names(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    vault = _vault(tmp_path)
    try:
        vault.remember("note", "k\rforged", "text", origin="model", author_id="agent")
        screen = _Screen(["a"])
        assert _run_loop(monkeypatch, vault, screen) == 0
        assert "Admit default/note:k\\rforged (origin=model) as verified?" in screen.frames[0]
        assert "\r" not in screen.everything()
    finally:
        vault.close()


@pytest.mark.parametrize("key, decision", [("l", "keep_local"), ("p", "take_peer"), ("x", "reject_both")])
def test_conflict_keys_ask_and_an_empty_answer_leaves_the_conflict_open(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, key: str, decision: str) -> None:
    va, vb = _conflict_pair(tmp_path)
    try:
        before = _journal_len(va)
        conflict_id = va.list_merge_conflicts(status="open")[0]["conflict_id"]
        screen = _Screen(["2", key])
        assert _run_loop(monkeypatch, va, screen) == 0
        assert screen.prompts == 1
        question = f"Resolve conflict {conflict_id[:12]} on default/doc:shared with {decision}?"
        assert any(question in frame for frame in screen.frames)
        assert len(va.list_merge_conflicts(status="open")) == 1
        assert _journal_len(va) == before
    finally:
        va.close()
        vb.close()


@pytest.mark.parametrize("key, decision, content", [("l", "keep_local", "local text"), ("p", "take_peer", "peer text")])
def test_conflict_keys_resolve_after_the_typed_word(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, key: str, decision: str, content: str) -> None:
    va, vb = _conflict_pair(tmp_path)
    try:
        screen = _Screen(["2", key], answers=["yes"])
        assert _run_loop(monkeypatch, va, screen) == 0
        assert va.list_merge_conflicts(status="open") == []
        assert va.get("doc", "shared").content == content
        assert screen.frames[-1][-1] == f"Resolved default/doc:shared with '{decision}'."
    finally:
        va.close()
        vb.close()


def test_redaction_prompt_names_the_row_and_an_empty_answer_redacts_nothing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    vault = _vault(tmp_path)
    try:
        vault.remember("note", "k1", "text", origin="user", author_id="op")
        before = _journal_len(vault)
        top = vault._conn.execute("SELECT sequence, action FROM audit_journal ORDER BY sequence DESC LIMIT 1").fetchone()
        screen = _Screen(["3", "x"])
        assert _run_loop(monkeypatch, vault, screen) == 0
        assert screen.prompts == 1
        assert any(f"Redact journal row #{top['sequence']} ({top['action']})?" in frame for frame in screen.frames)
        assert _journal_len(vault) == before
        assert vault._conn.execute("SELECT COUNT(*) FROM audit_journal WHERE COALESCE(redacted, 0) = 1").fetchone()[0] == 0
    finally:
        vault.close()


def test_scrub_runs_after_the_typed_word(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    vault = _vault(tmp_path)
    try:
        calls: List[int] = []
        monkeypatch.setattr(vault, "scrub", lambda: calls.append(1))
        screen = _Screen(["4", "c", "c"], answers=["", "yes"])
        assert _run_loop(monkeypatch, vault, screen) == 0
        assert calls == [1]
        assert any(row.startswith("Scrub the vault at ") for frame in screen.frames for row in frame)
    finally:
        vault.close()


# --------------------------------------------------------------------------------------------
# TUI-05: an action applies to the item that was drawn, unchanged, or to nothing
# --------------------------------------------------------------------------------------------


@pytest.mark.parametrize("key", ["a", "d", "r"])
def test_entry_rewritten_while_the_question_is_open_is_left_alone(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, key: str) -> None:
    """The operator read one text; the entry holds another when the answer arrives."""
    vault = _vault(tmp_path)
    try:
        vault.remember("note", "c1", "text the operator read", origin="model", author_id="agent")

        class Rewriting(_Screen):
            def getstr(self, y: int, x: int, n: int) -> bytes:
                vault.remember("note", "c1", "text written afterwards", origin="model", author_id="agent")
                return super().getstr(y, x, n)

        screen = Rewriting([key], answers=["yes"])
        assert _run_loop(monkeypatch, vault, screen) == 0
        entity = vault.get("note", "c1")
        assert entity.epistemic_state == EpistemicState.CANDIDATE
        assert entity.content == "text written afterwards"
        assert screen.frames[-1][-1] == "default/note:c1 changed after it was drawn; nothing was done. Read it again."
    finally:
        vault.close()


def test_entry_rewritten_before_the_key_press_gets_no_question(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    vault = _vault(tmp_path)
    try:
        vault.remember("note", "c1", "text the operator read", origin="model", author_id="agent")

        def rewrite(pos: int, key: str) -> None:
            vault.remember("note", "c1", "text written afterwards", origin="model", author_id="agent")

        screen = _Screen(["a"], answers=["yes"], before_key=rewrite)
        assert _run_loop(monkeypatch, vault, screen) == 0
        assert screen.prompts == 0
        assert vault.get("note", "c1").epistemic_state == EpistemicState.CANDIDATE
    finally:
        vault.close()


def test_selection_stays_on_the_drawn_entry_when_a_newer_one_arrives(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A new candidate takes the top row; the highlight and the detail pane stay on the entry read."""
    vault = _vault(tmp_path)
    try:
        vault.remember("note", "reviewed", "text the operator read", origin="model", author_id="agent")
        ctrl = TuiController(vault, author_id="op")
        _draw(monkeypatch, ctrl)
        vault.remember("note", "newer", "text nobody read", origin="model", author_id="agent")
        frame = _draw(monkeypatch, ctrl).last_frame()
        assert ctrl.selected_index == 1
        assert "Entry: default/note:reviewed  (origin=model)" in frame
        assert ctrl.admit_selected_candidate() is True
        assert vault.get("note", "reviewed").epistemic_state == EpistemicState.VERIFIED
        assert vault.get("note", "newer").epistemic_state == EpistemicState.CANDIDATE
    finally:
        vault.close()


def test_entry_that_left_the_queue_is_reported_and_nothing_is_done(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    vault = _vault(tmp_path)
    try:
        vault.remember("note", "c1", "text one", origin="model", author_id="agent")
        vault.remember("note", "c2", "text two", origin="model", author_id="agent")
        ctrl = TuiController(vault, author_id="op")
        _draw(monkeypatch, ctrl)  # c2 is drawn as selected
        vault.admit("note", "c2", reviewer="someone-else", reviewer_origin="user")
        before = _journal_len(vault)
        assert ctrl.admit_selected_candidate() is False
        assert ctrl.status_message == "default/note:c2 is no longer in this list; nothing was done."
        assert _journal_len(vault) == before
        assert vault.get("note", "c1").epistemic_state == EpistemicState.CANDIDATE
    finally:
        vault.close()


def test_conflict_closed_elsewhere_is_reported_and_nothing_is_done(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    va, vb = _conflict_pair(tmp_path)
    try:
        ctrl = TuiController(va, author_id="op")
        ctrl.switch_tab(1)
        _draw(monkeypatch, ctrl)
        conflict_id = va.list_merge_conflicts(status="open")[0]["conflict_id"]
        va.resolve_merge_conflict(conflict_id, decision="keep_local", author_id="other", origin="user")
        before = _journal_len(va)
        assert ctrl.resolve_selected_conflict("take_peer") is False
        assert "is no longer in this list; nothing was done." in ctrl.status_message
        assert _journal_len(va) == before
        assert va.get("doc", "shared").content == "local text"
    finally:
        va.close()
        vb.close()


def test_moving_the_selection_binds_the_next_action_to_the_newly_drawn_entry(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    vault = _vault(tmp_path)
    try:
        vault.remember("note", "c1", "text one", origin="model", author_id="agent")
        vault.remember("note", "c2", "text two", origin="model", author_id="agent")
        screen = _Screen(["j", "a"], answers=["yes"])
        assert _run_loop(monkeypatch, vault, screen) == 0
        assert vault.get("note", "c1").epistemic_state == EpistemicState.VERIFIED
        assert vault.get("note", "c2").epistemic_state == EpistemicState.CANDIDATE
    finally:
        vault.close()


# --------------------------------------------------------------------------------------------
# TUI-04, TUI-07, TUI-08: what the verdict keys record
# --------------------------------------------------------------------------------------------


def test_reject_records_a_review_by_the_operator_and_reports_a_scrub_that_did_not_finish(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    vault = _vault(tmp_path)
    try:
        vault.remember("note", "bad", "a wrong fact", origin="model", author_id="agent")

        def no_scrub() -> None:
            raise RuntimeError("database is locked")

        monkeypatch.setattr(vault, "scrub", no_scrub)
        ctrl = TuiController(vault, author_id="op")
        assert ctrl.reject_selected_candidate() is True
        assert ctrl.candidate_entries() == []
        assert ctrl.status_message == (
            "Rejected default/note:bad: its value is blocked. The scrub after it did not finish "
            "(RuntimeError); run scrub on the Health tab."
        )
    finally:
        vault.close()


def test_unreadable_entry_can_be_neither_admitted_nor_rejected_from_the_screen(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    vault = _vault(tmp_path)
    try:
        vault.remember("note", "c1", "text one", origin="model", author_id="agent")
        monkeypatch.setattr(vault, "_open_entry", lambda row: (_ for _ in ()).throw(ValueError("envelope does not open")))
        ctrl = TuiController(vault, author_id="op")
        before = _journal_len(vault)
        for action in (ctrl.admit_selected_candidate, ctrl.dispute_selected_candidate, ctrl.reject_selected_candidate):
            assert action() is False
            assert ctrl.status_message == "default/note:c1 cannot be read; nothing was done."
        assert _journal_len(vault) == before
    finally:
        vault.close()


def test_status_after_one_review_of_two_names_the_progress_and_the_state(tmp_path: Path) -> None:
    vault = _vault(tmp_path, quorum=2)
    try:
        vault.remember("note", "c1", "text one", origin="model", author_id="agent")
        ctrl = TuiController(vault, author_id="op")
        assert ctrl.admit_selected_candidate() is True
        assert ctrl.status_message == "Review recorded for default/note:c1: 1 of 2, still candidate."
        assert vault.get("note", "c1").epistemic_state == EpistemicState.CANDIDATE
    finally:
        vault.close()


# --------------------------------------------------------------------------------------------
# TUI-10, TUI-11: what the Audit tab offers and accepts
# --------------------------------------------------------------------------------------------


@pytest.mark.parametrize("action", sorted(tui.PROTECTED_JOURNAL_ACTIONS))
def test_protected_journal_rows_are_not_offered_for_redaction(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, action: str) -> None:
    vault = _vault(tmp_path)
    try:
        ctrl = TuiController(vault, author_id="op")
        ctrl.switch_tab(2)
        row = {"sequence": 7, "action": action, "redacted": 0, "event_hash": "h", "category": "c", "key": "k",
               "format": 2, "author_id": "op", "scope": "default", "timestamp": 0.0}
        monkeypatch.setattr(ctrl, "recent_audit_rows", lambda limit=50: [row])
        called: List[Any] = []
        monkeypatch.setattr(vault, "redact_journal_rows", lambda **kwargs: called.append(kwargs))
        frame = _draw(monkeypatch, ctrl).last_frame()
        assert "(this row cannot be redacted)" in frame and "[x] redact row" not in frame
        assert ctrl.redact_selected_journal_row("INC-1") is False
        assert called == []
        assert ctrl.status_message == (
            f"Journal row #7 ({action}) is a record the chain check needs; it cannot be redacted."
        )
    finally:
        vault.close()


def test_the_protected_list_holds_the_seven_actions_of_the_packet() -> None:
    assert tui.PROTECTED_JOURNAL_ACTIONS >= {
        "tombstone", "tombstone_lifted", "journal_redaction", "migrate", "vault_merge",
        "merge_peer_reset", "vault_id_rotated",
    }


def test_ordinary_journal_row_is_offered_for_redaction(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    vault = _vault(tmp_path)
    try:
        vault.remember("note", "k1", "text", origin="user", author_id="op")
        ctrl = TuiController(vault, author_id="op")
        ctrl.switch_tab(2)
        assert "[x] redact row (N2)" in _draw(monkeypatch, ctrl).last_frame()
    finally:
        vault.close()


def test_a_refusal_of_the_vault_becomes_a_status_line(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    vault = _vault(tmp_path)
    try:
        vault.remember("note", "k1", "text", origin="user", author_id="op")

        def refuse(**kwargs: Any) -> None:
            raise ValueError("journal row 2 records a tombstone and cannot be redacted")

        monkeypatch.setattr(vault, "redact_journal_rows", refuse)
        screen = _Screen(["3", "x"], answers=["INC-1"])
        assert _run_loop(monkeypatch, vault, screen) == 0
        assert screen.frames[-1][-1] == "Redaction refused: journal row 2 records a tombstone and cannot be redacted"
    finally:
        vault.close()


@pytest.mark.parametrize("incident", ["", " ", "has space", "bang!", "-leading", ".leading", "x" * 65, "esc\x1b", "a/b"])
def test_incident_ids_outside_the_rule_are_refused_before_the_vault_is_asked(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, incident: str) -> None:
    vault = _vault(tmp_path)
    try:
        vault.remember("note", "k1", "text", origin="user", author_id="op")
        ctrl = TuiController(vault, author_id="op")
        ctrl.switch_tab(2)
        called: List[Any] = []
        monkeypatch.setattr(vault, "redact_journal_rows", lambda **kwargs: called.append(kwargs))
        with pytest.raises(ValueError, match="incident id must be 1 to 64 characters"):
            ctrl.redact_selected_journal_row(incident)
        assert called == []
    finally:
        vault.close()


@pytest.mark.parametrize("incident", ["INC-1", "a", "2026.12.10_spill-3", "x" * 64])
def test_incident_ids_inside_the_rule_are_accepted(tmp_path: Path, incident: str) -> None:
    vault = _vault(tmp_path)
    try:
        vault.remember("note", "k1", "text", origin="user", author_id="op")
        ctrl = TuiController(vault, author_id="op")
        ctrl.switch_tab(2)
        assert ctrl.redact_selected_journal_row(incident) is True
        assert vault.verify_audit_chain() is True
    finally:
        vault.close()


# --------------------------------------------------------------------------------------------
# TUI-03: content labelled confidential is hidden until asked for
# --------------------------------------------------------------------------------------------


def test_reveal_key_shows_confidential_content_and_moving_away_hides_it_again(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    vault = _vault(tmp_path)
    try:
        vault.remember("note", "labelled", "CONF-MARKER-9 text", origin="model", author_id="agent",
                       metadata={"sensitivity": "confidential"})
        vault.remember("note", "plain", "ordinary text", origin="model", author_id="agent")
        # plain is the top row. j: labelled (hidden). s: shown. s: hidden. s: shown. k: plain. j: labelled.
        screen = _Screen(["j", "s", "s", "s", "k", "j"])
        assert _run_loop(monkeypatch, vault, screen) == 0
        frames = ["\n".join(frame) for frame in screen.frames]
        assert "CONF-MARKER-9" not in frames[0] and "Content: ordinary text" in frames[0]
        assert "CONF-MARKER-9" not in frames[1] and "(hidden: labelled confidential; press s to show)" in frames[1]
        assert "Content: CONF-MARKER-9 text" in frames[2]
        assert "CONF-MARKER-9" not in frames[3]
        assert "Content: CONF-MARKER-9 text" in frames[4]
        assert "CONF-MARKER-9" not in frames[5]
        assert "CONF-MARKER-9" not in frames[6] and "(hidden: labelled confidential; press s to show)" in frames[6]
    finally:
        vault.close()


def test_reveal_key_on_an_unlabelled_entry_says_so(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    vault = _vault(tmp_path)
    try:
        vault.remember("note", "plain", "ordinary text", origin="model", author_id="agent")
        screen = _Screen(["s"])
        assert _run_loop(monkeypatch, vault, screen) == 0
        assert screen.frames[-1][-1] == "This entry is not labelled confidential; its content is shown."
    finally:
        vault.close()


def test_conflict_with_a_confidential_side_is_hidden_until_the_reveal_key(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    va, vb = _conflict_pair(tmp_path, sensitivity="confidential")
    try:
        screen = _Screen(["2", "s"])
        assert _run_loop(monkeypatch, va, screen) == 0
        hidden, shown = "\n".join(screen.frames[1]), "\n".join(screen.frames[2])
        assert "local text" not in hidden and "peer text" not in hidden
        assert "LOCAL: local text" in shown and "PEER:  peer text" in shown
    finally:
        va.close()
        vb.close()


def test_label_is_read_whatever_its_case_and_an_unreadable_label_hides_the_content(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    vault = _vault(tmp_path)
    try:
        vault.remember("note", "upper", "CONF-MARKER-7 text", origin="model", author_id="agent",
                       metadata={"sensitivity": " Confidential "})
        ctrl = TuiController(vault, author_id="op")
        assert "CONF-MARKER-7" not in _draw(monkeypatch, ctrl).last_frame()
        assert tui._is_confidential({"sensitivity": "public"}) is False
        assert tui._is_confidential(None) is False
    finally:
        vault.close()


def test_question_status_and_error_lines_hold_no_confidential_content(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The reject question, its status line and an error that quotes the entry: none shows the text."""
    vault = _vault(tmp_path)
    try:
        vault.remember("note", "labelled", "CONF-MARKER-8 text", origin="model", author_id="agent",
                       metadata={"sensitivity": "confidential"})

        def quoting(*args: Any, **kwargs: Any) -> None:
            raise RuntimeError("could not store 'CONF-MARKER-8 text'")

        monkeypatch.setattr(vault, "review_entity", quoting)
        screen = _Screen(["d", "r"], answers=["no", "yes"])
        assert _run_loop(monkeypatch, vault, screen) == 0
        assert "CONF-MARKER-8" not in screen.everything()
        assert screen.frames[-1][-1] == "Error: RuntimeError"
    finally:
        vault.close()


# --------------------------------------------------------------------------------------------
# The frame survives what it cannot draw or read
# --------------------------------------------------------------------------------------------


def test_drawing_error_leaves_a_frame_with_the_status_line(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """An admission is committed, then the frame cannot be drawn: the operator still reads what it did."""
    vault = _vault(tmp_path)
    try:
        vault.remember("note", "c1", "text one", origin="model", author_id="agent")
        ctrl = TuiController(vault, author_id="op")
        assert ctrl.admit_selected_candidate() is True

        def broken(stdscr: Any, controller: TuiController) -> None:
            raise tui.curses.error("addwstr() returned ERR")

        monkeypatch.setattr(tui, "_draw_frame", broken)
        screen = _Screen()
        tui._draw_screen(screen, ctrl)
        assert screen.frames[-1][-1] == "Admitted default/note:c1."
        assert "this view could not be drawn (error)" in screen.frames[-1][0]
    finally:
        vault.close()


def test_list_that_cannot_be_read_draws_a_notice_without_the_error_text(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    vault = _vault(tmp_path)
    try:
        ctrl = TuiController(vault, author_id="op")

        def unreadable() -> List[Any]:
            raise RuntimeError("row holds 'some stored text'")

        monkeypatch.setattr(ctrl, "current_items", unreadable)
        frame = _draw(monkeypatch, ctrl).last_frame()
        assert "(this list could not be read: RuntimeError; q quits)" in frame
        assert "some stored text" not in frame
    finally:
        vault.close()


def test_loop_ends_when_the_terminal_stops_delivering_keys(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A terminal that is gone returns -1 for every read; the loop gives up and does not spin."""
    vault = _vault(tmp_path)
    try:
        class Dead(_Screen):
            reads = 0

            def getch(self) -> int:
                Dead.reads += 1
                return -1

        assert _run_loop(monkeypatch, vault, Dead()) == 1
        assert Dead.reads == 100
    finally:
        vault.close()
