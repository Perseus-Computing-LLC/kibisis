"""Review tests (TUI area): operator actions, their gates, and what they are bound to.

TEST CONVENTION (applies to every test in this file)
- A finding test ASSERTS THE CORRECT/SECURE BEHAVIOUR and is marked
  ``@pytest.mark.xfail(strict=True, reason="<finding id>")`` while the defect exists, so this file is
  green today and goes red the day the defect is fixed.
- Beside each finding test is a positive control: a plain passing test showing the fixture works
  and the neighbouring correct behaviour holds.
- Checks that hold are plain tests named ``test_pass_*``.

Loop tests run the real ``kibisis.tui.run_tui`` key loop against a stand-in screen that feeds key
codes; nothing here needs a terminal. All vaults are throwaway files under ``tmp_path``.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Callable, List, Optional, Sequence, Tuple

import pytest

from kibisis import TombstonedValueError
from kibisis import __main__ as cli
from kibisis import tui
from kibisis._operator import NotInteractive, account_identity
from kibisis.config import ConfigError, open_vault
from kibisis.models import EpistemicState
from kibisis.tui import TuiController
from kibisis.vault import AdmissionRefused, SQLiteMemoryVault

PASS_A = "review-tui-throwaway-passphrase-A"
PASS_B = "review-tui-throwaway-passphrase-B"


def _vault(tmp_path: Path, name: str = "a.sqlite", *, quorum: int = 1, passphrase: str = PASS_A) -> SQLiteMemoryVault:
    return SQLiteMemoryVault(str(tmp_path / name), passphrase=passphrase, auto_gate=False, verification_quorum=quorum)


def _state(vault: SQLiteMemoryVault, category: str, key: str) -> EpistemicState:
    return vault.get(category, key).epistemic_state


def _journal_len(vault: SQLiteMemoryVault) -> int:
    return int(vault._conn.execute("SELECT COUNT(*) FROM audit_journal").fetchone()[0])


class _KeyScreen:
    """Stands in for a curses window: feeds key codes to the loop and records each drawn frame."""

    def __init__(
        self,
        keys: Sequence[str],
        *,
        before_key: Optional[Callable[[int, str], None]] = None,
        prompt_answers: Sequence[str] = (),
        before_prompt_answer: Optional[Callable[[], None]] = None,
    ) -> None:
        self._keys = list(keys)
        self._pos = 0
        self._before_key = before_key
        self._answers = list(prompt_answers)
        self._before_prompt_answer = before_prompt_answer
        self.frames: List[List[str]] = []
        self.prompts = 0

    def getmaxyx(self) -> Tuple[int, int]:
        return 24, 100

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
        if self._before_prompt_answer is not None:
            self._before_prompt_answer()
        return (self._answers.pop(0) if self._answers else "").encode("utf-8")

    def last_frame(self) -> str:
        return "\n".join(self.frames[-1])


def _run_loop(monkeypatch: pytest.MonkeyPatch, vault: SQLiteMemoryVault, screen: _KeyScreen) -> int:
    """Run the real ``run_tui`` loop with the terminal check and curses start-up stubbed out."""
    monkeypatch.setattr(tui, "require_terminal", lambda name: None)
    monkeypatch.setattr(tui.curses, "wrapper", lambda fn: fn(screen))
    monkeypatch.setattr(tui.curses, "curs_set", lambda n: None)
    monkeypatch.setattr(tui.curses, "echo", lambda: None)
    monkeypatch.setattr(tui.curses, "noecho", lambda: None)
    monkeypatch.setattr(tui.curses, "ACS_HLINE", ord("-"), raising=False)
    return tui.run_tui(vault)


# --------------------------------------------------------------------------------------------
# Controls for the loop driver
# --------------------------------------------------------------------------------------------


def test_pass_navigation_keys_change_nothing_in_the_vault(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """PASS (checklist 3, navigation part) and positive control for the loop driver: movement, tab
    and verify keys draw frames and write nothing. (Convention: module docstring.)"""
    vault = _vault(tmp_path)
    try:
        vault.remember("note", "c1", "text one", origin="model", author_id="agent")
        before = _journal_len(vault)
        screen = _KeyScreen(["j", "k", "\t", "1", "2", "3", "4", "v", "1"])
        assert _run_loop(monkeypatch, vault, screen) == 0
        assert _journal_len(vault) == before
        assert _state(vault, "note", "c1") == EpistemicState.CANDIDATE
        assert "Entry: default/note:c1  (origin=model)" in screen.last_frame()
    finally:
        vault.close()


# --------------------------------------------------------------------------------------------
# TUI-04: the reject key calls a vault method that does not exist
# --------------------------------------------------------------------------------------------


def test_tui04_reject_key_removes_the_candidate_and_blocks_its_value(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Finding TUI-04. Correct behaviour (help line: ``[r] reject+tombstone``): after ``r`` the
    candidate is gone from the queue and the same value is refused when a model writes it again.
    Today ``r`` raises AttributeError inside the loop and nothing changes. (Convention: module
    docstring.)"""
    vault = _vault(tmp_path)
    try:
        vault.remember("note", "bad", "a wrong fact", origin="model", author_id="agent")
        screen = _KeyScreen(["r"], prompt_answers=["yes"])  # the answer to the question TUI-06 added
        assert _run_loop(monkeypatch, vault, screen) == 0
        assert [c["key"] for c in TuiController(vault, author_id="op").candidate_entries()] == []
        with pytest.raises(TombstonedValueError):
            vault.remember("note", "again", "a wrong fact", origin="model", author_id="agent")
    finally:
        vault.close()


def test_pass_failed_action_shows_an_error_and_claims_no_success(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """PASS (checklist 7) and positive control for TUI-04: when an action raises inside the loop the
    status row starts ``Error:``, does not say ``Rejected``, the entry stays a candidate, the loop
    keeps running, and the error text holds no entry content. At the review base the reject key
    raised by itself (TUI-04); since that fix the vault call is made to raise here, and the
    question TUI-06 added is answered. (Convention: module docstring.)"""
    vault = _vault(tmp_path)
    try:
        vault.remember("note", "bad", "a wrong fact", origin="model", author_id="agent")

        def refuse(*args: Any, **kwargs: Any) -> None:
            raise RuntimeError("the vault refused the verdict")

        monkeypatch.setattr(vault, "review_entity", refuse)
        screen = _KeyScreen(["r", "j"], prompt_answers=["yes"])
        assert _run_loop(monkeypatch, vault, screen) == 0
        status = screen.frames[-1][-1]
        assert status.startswith("Error: ")
        assert "Rejected" not in status and "a wrong fact" not in status
        assert _state(vault, "note", "bad") == EpistemicState.CANDIDATE
        assert not hasattr(vault, "tombstone_value")
    finally:
        vault.close()


# --------------------------------------------------------------------------------------------
# TUI-05: actions are bound to a list index that is re-queried at the keypress
# --------------------------------------------------------------------------------------------


def test_tui05_admit_applies_to_the_entry_that_was_displayed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Finding TUI-05. The screen shows ``reviewed`` selected. A model write lands after that frame
    and before the ``a`` keypress. Correct behaviour: ``a`` admits ``reviewed`` (or refuses because
    the list changed). Today it admits the entry the model just wrote. (Convention: module
    docstring.)"""
    vault = _vault(tmp_path)
    try:
        vault.remember("note", "reviewed", "text the operator read", origin="model", author_id="agent")
        shown: List[str] = []

        def model_writes_before_the_keypress(pos: int, key: str) -> None:
            shown.append(screen.last_frame())
            vault.remember("note", "injected", "text the operator never saw", origin="model", author_id="agent")

        screen = _KeyScreen(["a"], prompt_answers=["yes"], before_key=model_writes_before_the_keypress)
        assert _run_loop(monkeypatch, vault, screen) == 0
        assert "Entry: default/note:reviewed  (origin=model)" in shown[0]
        assert "injected" not in shown[0]
        assert _state(vault, "note", "injected") == EpistemicState.CANDIDATE
        assert _state(vault, "note", "reviewed") == EpistemicState.VERIFIED
    finally:
        vault.close()


def test_control_admit_applies_to_the_displayed_entry_when_nothing_changes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Positive control for TUI-05: with no write between the frame and the keypress, ``a`` admits
    the entry on screen. (Convention: module docstring.)"""
    vault = _vault(tmp_path)
    try:
        vault.remember("note", "reviewed", "text the operator read", origin="model", author_id="agent")
        screen = _KeyScreen(["a"], prompt_answers=["yes"])  # the answer to the question TUI-06 added
        assert _run_loop(monkeypatch, vault, screen) == 0
        assert _state(vault, "note", "reviewed") == EpistemicState.VERIFIED
    finally:
        vault.close()


def _redacted_sequences(vault: SQLiteMemoryVault) -> List[int]:
    rows = vault._conn.execute("SELECT sequence FROM audit_journal WHERE COALESCE(redacted, 0) = 1 ORDER BY sequence").fetchall()
    return [int(r[0]) for r in rows]


def test_tui05_redaction_applies_to_the_journal_row_that_was_selected(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Finding TUI-05, Audit tab. The operator selects journal row #2 and presses ``x``; while the
    incident-id prompt is open a model write appends a journal row. Correct behaviour: row #2 is
    redacted. Today the row now at that list position (#3) is redacted instead. (Convention: module
    docstring.)"""
    vault = _vault(tmp_path)
    try:
        for n in (1, 2, 3):
            vault.remember("note", "c%d" % n, "text %d" % n, origin="model", author_id="agent")

        def model_writes_during_the_prompt() -> None:
            vault.remember("note", "late", "written while the prompt was open", origin="model", author_id="agent")

        screen = _KeyScreen(["3", "j", "x"], prompt_answers=["INC-1"], before_prompt_answer=model_writes_during_the_prompt)
        assert _run_loop(monkeypatch, vault, screen) == 0
        assert screen.prompts == 1
        assert _redacted_sequences(vault) == [2]
    finally:
        vault.close()


def test_control_redaction_applies_to_the_selected_row_when_nothing_changes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Positive control for the Audit-tab variant of TUI-05. (Convention: module docstring.)"""
    vault = _vault(tmp_path)
    try:
        for n in (1, 2, 3):
            vault.remember("note", "c%d" % n, "text %d" % n, origin="model", author_id="agent")
        screen = _KeyScreen(["3", "j", "x"], prompt_answers=["INC-1"])
        assert _run_loop(monkeypatch, vault, screen) == 0
        assert _redacted_sequences(vault) == [2]
        assert vault.verify_audit_chain() is True
    finally:
        vault.close()


# --------------------------------------------------------------------------------------------
# TUI-06: no confirmation before authority-bearing or destructive actions
# --------------------------------------------------------------------------------------------


def test_tui06_key_repeat_on_admit_cannot_admit_entries_nobody_looked_at(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Finding TUI-06. Correct behaviour: an admission needs a confirmation that names the entry,
    so three ``a`` key codes in a row (auto-repeat, or pasted text) admit at most one entry. Today
    each repeat admits whatever moved to the top of the queue. (Convention: module docstring.)"""
    vault = _vault(tmp_path)
    try:
        for n in (1, 2, 3):
            vault.remember("note", "c%d" % n, "text %d" % n, origin="model", author_id="agent")
        screen = _KeyScreen(["a", "a", "a"])
        assert _run_loop(monkeypatch, vault, screen) == 0
        verified = [n for n in (1, 2, 3) if _state(vault, "note", "c%d" % n) == EpistemicState.VERIFIED]
        assert len(verified) <= 1
    finally:
        vault.close()


def _conflicted_pair(tmp_path: Path) -> Tuple[SQLiteMemoryVault, SQLiteMemoryVault]:
    va = _vault(tmp_path, "a.sqlite")
    vb = _vault(tmp_path, "b.sqlite", passphrase=PASS_B)
    va.remember("doc", "shared", "local text", origin="user", author_id="op-a")
    vb.remember("doc", "shared", "peer text", origin="user", author_id="op-b")
    va.merge_from(vb, author_id="op-a", origin="user")
    return va, vb


def test_tui06_single_key_cannot_reject_both_sides_of_a_conflict(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Finding TUI-06, Merge Conflicts tab. ``x`` means "redact row" on the Audit tab and
    "reject_both" here. Correct behaviour: the conflict stays open until a confirmation naming it
    is answered. Today one ``x`` closes it. (Convention: module docstring.)"""
    va, vb = _conflicted_pair(tmp_path)
    try:
        screen = _KeyScreen(["2", "x"])
        assert _run_loop(monkeypatch, va, screen) == 0
        assert len(va.list_merge_conflicts(status="open")) == 1
    finally:
        va.close()
        vb.close()


def test_tui06_single_key_cannot_start_a_vault_scrub(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Finding TUI-06, Health tab. (Convention: module docstring.)"""
    vault = _vault(tmp_path)
    try:
        calls: List[int] = []
        monkeypatch.setattr(vault, "scrub", lambda: calls.append(1))
        screen = _KeyScreen(["4", "c"])
        assert _run_loop(monkeypatch, vault, screen) == 0
        assert calls == []
    finally:
        vault.close()


def test_control_conflict_fixture_opens_one_conflict_and_take_peer_resolves_it(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Positive control for the conflict tests: the pair has one open conflict, the loop shows both
    sides, and ``p`` applies the peer text. (Convention: module docstring.)"""
    va, vb = _conflicted_pair(tmp_path)
    try:
        assert len(va.list_merge_conflicts(status="open")) == 1
        screen = _KeyScreen(["2", "p"], prompt_answers=["yes"])  # the answer to the question TUI-06 added
        assert _run_loop(monkeypatch, va, screen) == 0
        assert va.list_merge_conflicts(status="open") == []
        assert va.get("doc", "shared").content == "peer text"
    finally:
        va.close()
        vb.close()


# --------------------------------------------------------------------------------------------
# TUI-07: "dispute" is a principal-origin rewrite of the entry, not a review verdict
# --------------------------------------------------------------------------------------------


def test_tui07_dispute_keeps_the_entry_origin_author_and_metadata(tmp_path: Path) -> None:
    """Finding TUI-07. Correct behaviour (what ``review_entity(..., 'disputed')`` does): the entry
    stays model-written, keeps its author and metadata, and gains a ``human_reviews`` record. Today
    the TUI re-writes it with ``remember(origin='user')``: origin and origin_class become the
    principal's, the author becomes the operator, custom metadata is dropped and no review record
    exists. (Convention: module docstring.)"""
    vault = _vault(tmp_path)
    try:
        vault.remember("note", "c1", "model text", origin="model", author_id="agent",
                       metadata={"sensitivity": "confidential", "ticket": "T-1"})
        ctrl = TuiController(vault, author_id="op")
        assert ctrl.dispute_selected_candidate() is True
        entry = vault.get("note", "c1")
        assert entry.epistemic_state == EpistemicState.DISPUTED
        assert entry.origin == "model"
        assert entry.metadata.get("origin_class") == "agent"
        assert entry.metadata.get("author_id") == "agent"
        assert entry.metadata.get("ticket") == "T-1"
        assert entry.metadata.get("sensitivity") == "confidential"
        assert entry.metadata.get("human_reviews")
    finally:
        vault.close()


def test_control_review_entity_dispute_keeps_origin_author_and_metadata(tmp_path: Path) -> None:
    """Positive control for TUI-07: the review API's own dispute verdict keeps provenance and
    metadata and records the review. (Convention: module docstring.)"""
    vault = _vault(tmp_path)
    try:
        vault.remember("note", "c1", "model text", origin="model", author_id="agent",
                       metadata={"sensitivity": "confidential", "ticket": "T-1"})
        vault.review_entity("note", "c1", "disputed", reviewer_id="op")
        entry = vault.get("note", "c1")
        assert entry.epistemic_state == EpistemicState.DISPUTED
        assert entry.origin == "model"
        assert entry.metadata.get("origin_class") == "agent"
        assert entry.metadata.get("author_id") == "agent"
        assert entry.metadata.get("ticket") == "T-1"
        assert entry.metadata.get("sensitivity") == "confidential"
        assert entry.metadata["human_reviews"][0]["verdict"] == "disputed"
    finally:
        vault.close()


def _damage_envelope(vault: SQLiteMemoryVault) -> None:
    vault._conn.execute("UPDATE entities SET encrypted_envelope_json = ?", ('{"damaged": 1}',))
    vault._conn.commit()


def test_tui07_dispute_of_an_unreadable_entry_does_not_overwrite_it(tmp_path: Path) -> None:
    """Finding TUI-07, unreadable variant. An entry whose sealed envelope does not open is listed
    with content ``<unreadable: ...>``. Correct behaviour: disputing it leaves the stored row alone
    (or refuses), so the integrity failure is still reported. Today the placeholder string is
    written back as the entry's content with origin=user, and the entry then reads cleanly.
    (Convention: module docstring.)"""
    vault = _vault(tmp_path)
    try:
        vault.remember("note", "c1", "real content", origin="model", author_id="agent")
        _damage_envelope(vault)
        ctrl = TuiController(vault, author_id="op")
        assert ctrl.candidate_entries()[0]["content"].startswith("<unreadable: ")
        try:
            ctrl.dispute_selected_candidate()
        except Exception:
            pass  # a refusal is a correct outcome
        with pytest.raises(Exception, match="Integrity check failed"):
            vault.get("note", "c1")
    finally:
        vault.close()


def test_control_damaged_envelope_is_reported_by_get_and_listed_as_unreadable(tmp_path: Path) -> None:
    """Positive control for the unreadable variant: the damage fixture makes ``get`` raise an
    integrity error and the TUI list shows the placeholder without raising. (Convention: module
    docstring.)"""
    vault = _vault(tmp_path)
    try:
        vault.remember("note", "c1", "real content", origin="model", author_id="agent")
        _damage_envelope(vault)
        with pytest.raises(Exception, match="Integrity check failed"):
            vault.get("note", "c1")
        items = TuiController(vault, author_id="op").candidate_entries()
        assert items[0]["content"].startswith("<unreadable: ")
        assert "real content" not in items[0]["content"]
    finally:
        vault.close()


# --------------------------------------------------------------------------------------------
# TUI-08: "Admitted" is reported while the entry is still a candidate (quorum not met)
# --------------------------------------------------------------------------------------------


def test_tui08_status_does_not_claim_admission_while_quorum_is_unmet(tmp_path: Path) -> None:
    """Finding TUI-08. With a quorum of 2 (the default of ``open_vault``) one account's ``a`` records
    one attestation and the entry stays a candidate. Correct behaviour: the status reports the
    progress (``1/2``) and does not say the entry was admitted. (Convention: module docstring.)"""
    vault = _vault(tmp_path, quorum=2)
    try:
        vault.remember("note", "c1", "model text", origin="model", author_id="agent")
        ctrl = TuiController(vault, author_id="op")
        ctrl.admit_selected_candidate()
        assert _state(vault, "note", "c1") == EpistemicState.CANDIDATE
        assert "Admitted" not in ctrl.status_message
    finally:
        vault.close()


def test_control_status_says_admitted_when_quorum_one_verifies_the_entry(tmp_path: Path) -> None:
    """Positive control for TUI-08. (Convention: module docstring.)"""
    vault = _vault(tmp_path, quorum=1)
    try:
        vault.remember("note", "c1", "model text", origin="model", author_id="agent")
        ctrl = TuiController(vault, author_id="op")
        assert ctrl.admit_selected_candidate() is True
        assert _state(vault, "note", "c1") == EpistemicState.VERIFIED
        assert ctrl.status_message == "Admitted default/note:c1."
    finally:
        vault.close()


def test_pass_one_account_cannot_count_twice_through_two_controllers(tmp_path: Path) -> None:
    """PASS (checklist 4, quorum part). Two controllers with different typed names, same OS account,
    do not reach a quorum of 2: the vault records the attestation for ``account_identity()`` and
    ignores the name the controller was given. (Convention: module docstring.)"""
    vault = _vault(tmp_path, quorum=2)
    try:
        vault.remember("note", "c1", "model text", origin="model", author_id="agent")
        TuiController(vault, author_id="alice").admit_selected_candidate()
        TuiController(vault, author_id="bob").admit_selected_candidate()
        entry = vault.get("note", "c1")
        assert entry.epistemic_state == EpistemicState.CANDIDATE
        assert entry.metadata.get("attestations") == [account_identity()]
        assert entry.metadata.get("verification_pending") == {"have": 1, "need": 2}
    finally:
        vault.close()


# --------------------------------------------------------------------------------------------
# TUI-09: the `tui` subcommand opens the vault without pinning the quorum
# --------------------------------------------------------------------------------------------


def _admit_through_tui_subcommand(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, db: Path) -> None:
    """Run ``python -m kibisis tui --db DB`` in-process with a terminal-like stdin; the key loop is
    replaced by one controller admission, so the vault is opened exactly the way ``_tui`` opens it."""
    monkeypatch.setenv("KIBISIS_PASSPHRASE", PASS_A)
    monkeypatch.setenv("KIBISIS_VERIFICATION_QUORUM", "2")
    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: True)
    # Since the TUI-13 and TUI-14 fixes `tui` checks stdout and the terminal type (stubbed here, as
    # in ``_run_loop``) and needs an existing vault file. This open does not pin the quorum, so the
    # file stores none before `tui` runs.
    monkeypatch.setattr(tui, "require_terminal", lambda name: None)
    created = open_vault(str(db))
    assert created.verification_quorum_stored is None
    created.close()

    def one_admission(vault: Any, *, scope: Optional[str] = None) -> int:
        vault.remember("note", "c1", "model text", origin="model", author_id="agent")
        TuiController(vault).admit_selected_candidate()
        return 0

    monkeypatch.setattr(tui, "run_tui", one_admission)
    assert cli.main(["tui", "--db", str(db)]) == 0


def test_tui09_tui_subcommand_pins_the_quorum_like_the_review_commands(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Finding TUI-09. Design 5.2: every TUI write "enforces pinned quorum (never bypasses it)".
    Correct behaviour: after a verdict through ``tui`` the vault file stores quorum 2, and a later
    process asking for quorum 1 is refused. Today nothing is stored and the lower quorum is
    accepted. (Convention: module docstring.)"""
    db = tmp_path / "v.sqlite"
    _admit_through_tui_subcommand(tmp_path, monkeypatch, db)
    monkeypatch.setenv("KIBISIS_VERIFICATION_QUORUM", "1")
    with pytest.raises(ConfigError):
        open_vault(str(db)).close()


def test_control_review_style_open_pins_the_quorum_and_refuses_a_lower_one(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Positive control for TUI-09: ``open_vault(pin_quorum=True)``, which the admission and review
    commands use, stores the quorum; a later open asking for 1 raises ConfigError. (Convention:
    module docstring.)"""
    db = tmp_path / "v.sqlite"
    monkeypatch.setenv("KIBISIS_PASSPHRASE", PASS_A)
    monkeypatch.setenv("KIBISIS_VERIFICATION_QUORUM", "2")
    vault = open_vault(str(db), pin_quorum=True)
    assert vault.verification_quorum_stored == 2
    vault.close()
    monkeypatch.setenv("KIBISIS_VERIFICATION_QUORUM", "1")
    with pytest.raises(ConfigError):
        open_vault(str(db)).close()


# --------------------------------------------------------------------------------------------
# TUI-10: redacting a journal_redaction event row breaks the audit chain for good
# --------------------------------------------------------------------------------------------


def test_tui10_redacting_twice_from_the_top_row_keeps_the_chain_valid(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Finding TUI-10. After redacting the top row, the new ``journal_redaction`` event becomes the
    top row and stays selected. Correct behaviour: a second redaction there is refused (or keeps the
    chain valid). Today it is applied, the chain reports ``redacted row N is not covered by a later
    journal_redaction event`` and stays invalid after reopening. (Convention: module docstring.)"""
    vault = _vault(tmp_path)
    try:
        for n in (1, 2, 3):
            vault.remember("note", "c%d" % n, "text %d" % n, origin="model", author_id="agent")
        screen = _KeyScreen(["3", "x", "x"], prompt_answers=["INC-1", "INC-1"])
        assert _run_loop(monkeypatch, vault, screen) == 0
        # One prompt, not two: the second x is refused before any prompt, because the screen does
        # not offer redaction for a redacted row or for a journal_redaction record.
        assert screen.prompts == 1
        assert _redacted_sequences(vault) == [3]
        assert vault.verify_audit_chain() is True
    finally:
        vault.close()


def test_tui10_vault_api_does_not_break_the_chain_when_asked_to_redact_a_redaction_event(tmp_path: Path) -> None:
    """Finding TUI-10, root cause below the TUI: the same call through the vault API. (Convention:
    module docstring.)"""
    vault = _vault(tmp_path)
    try:
        vault.remember("note", "c1", "text", origin="model", author_id="agent")
        first = vault.redact_journal_rows(incident_id="INC-1", author_id="op", sequences=[1], origin="user", cause="t")
        assert vault.verify_audit_chain() is True
        try:
            vault.redact_journal_rows(incident_id="INC-1", author_id="op", sequences=[first["event_sequence"]], origin="user", cause="t")
        except (ValueError, PermissionError):
            pass  # a refusal is a correct outcome
        assert vault.verify_audit_chain() is True
    finally:
        vault.close()


def test_control_one_redaction_from_the_top_row_keeps_the_chain_valid(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Positive control for TUI-10. (Convention: module docstring.)"""
    vault = _vault(tmp_path)
    try:
        for n in (1, 2, 3):
            vault.remember("note", "c%d" % n, "text %d" % n, origin="model", author_id="agent")
        screen = _KeyScreen(["3", "x"], prompt_answers=["INC-1"])
        assert _run_loop(monkeypatch, vault, screen) == 0
        assert _redacted_sequences(vault) == [3]
        assert vault.verify_audit_chain() is True
        assert "chain=VALID" in screen.frames[-1][-1]
    finally:
        vault.close()


# --------------------------------------------------------------------------------------------
# TUI-11: the incident id typed in the TUI is not checked against the documented format
# --------------------------------------------------------------------------------------------


def test_tui11_redaction_refuses_an_incident_id_outside_the_documented_format(tmp_path: Path) -> None:
    """Finding TUI-11. The CLI help says an incident id is "letters, digits, '.', '_' or '-'" and
    ``spill_purge`` enforces it. Correct behaviour: the TUI redaction refuses anything else. Today
    an id with a space, ``!`` and an ESC is stored as the key of the journal_redaction row and
    drawn on the Audit tab. (Convention: module docstring.)"""
    vault = _vault(tmp_path)
    try:
        vault.remember("note", "c1", "text", origin="model", author_id="agent")
        ctrl = TuiController(vault, author_id="op")
        ctrl.switch_tab(2)
        with pytest.raises(ValueError):
            ctrl.redact_selected_journal_row("bad incident!\x1b[2J")
    finally:
        vault.close()


def test_control_spill_purge_refuses_the_same_incident_id(tmp_path: Path) -> None:
    """Positive control for TUI-11: ``spill_purge`` raises ValueError for that id before doing
    anything, and the TUI redaction accepts a well-formed one. (Convention: module docstring.)"""
    vault = _vault(tmp_path)
    try:
        vault.remember("note", "c1", "text", origin="model", author_id="agent")
        with pytest.raises(ValueError, match="incident_id"):
            vault.spill_purge(incident_id="bad incident!\x1b[2J", author_id="op", entries=[], values=["zz-not-present"],
                              evidence_path=str(tmp_path / "e.json"), origin="user")
        assert not (tmp_path / "e.json").exists()
        ctrl = TuiController(vault, author_id="op")
        ctrl.switch_tab(2)
        assert ctrl.redact_selected_journal_row("INC-2026.1_a") is True
    finally:
        vault.close()


# --------------------------------------------------------------------------------------------
# Checklist 4: what the vault enforces on its own, and the terminal gate of run_tui
# --------------------------------------------------------------------------------------------


def test_pass_blank_answer_at_the_incident_prompt_cancels_the_redaction(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """PASS (checklist 3, default answer of the one prompt the TUI has): on the Audit tab ``x`` opens
    the incident prompt and an empty answer redacts nothing and appends no journal row.
    (Convention: module docstring.)"""
    vault = _vault(tmp_path)
    try:
        vault.remember("note", "c1", "text", origin="model", author_id="agent")
        before = _journal_len(vault)
        screen = _KeyScreen(["3", "x"], prompt_answers=[""])
        assert _run_loop(monkeypatch, vault, screen) == 0
        assert screen.prompts == 1
        assert _redacted_sequences(vault) == []
        assert _journal_len(vault) == before
    finally:
        vault.close()


def test_pass_refusal_texts_shown_on_the_status_row_hold_no_entry_content(tmp_path: Path) -> None:
    """PASS (checklist 7). The texts of the refusals an action can raise name the entry and a
    digest prefix, not the stored value: a tombstone refusal after a purge, and an admission
    refusal. The TUI shows ``Error: <that text>``. (Convention: module docstring.)"""
    vault = _vault(tmp_path)
    try:
        value = "VALUE-MARKER-XYZ text"
        vault.remember("note", "t1", value, origin="model", author_id="agent")
        vault.spill_purge(incident_id="INC-1", author_id="op", entries=[], values=[value],
                          evidence_path=str(tmp_path / "e.json"), origin="user")
        with pytest.raises(TombstonedValueError) as tomb:
            vault.remember("note", "t2", value, origin="model", author_id="agent")
        assert "VALUE-MARKER" not in str(tomb.value)
        vault.remember("note", "t3", "OTHER-MARKER text", origin="model", author_id="agent")
        with pytest.raises(AdmissionRefused) as refused:
            vault.admit("note", "t3", reviewer="agent", reviewer_origin="model", scope="default")
        assert "OTHER-MARKER" not in str(refused.value)
    finally:
        vault.close()


def test_pass_controller_writes_are_journaled_under_the_given_author_and_keep_the_chain_valid(tmp_path: Path) -> None:
    """PASS (checklist 4, journaling part). An admission, a conflict resolution and a journal
    redaction made through the controller each append at least one journal row, the rows of the
    last two carry the controller's author id, and the chain verifies afterwards. (Convention:
    module docstring.)"""
    va, vb = _conflicted_pair(tmp_path)
    try:
        va.remember("note", "c1", "text", origin="model", author_id="agent")
        ctrl = TuiController(va, author_id="op-tui")
        counts = [_journal_len(va)]
        assert ctrl.admit_selected_candidate() is True
        counts.append(_journal_len(va))
        ctrl.switch_tab(1)
        assert ctrl.resolve_selected_conflict("keep_local") is True
        counts.append(_journal_len(va))
        ctrl.switch_tab(2)
        # Row 1 of the tab is the merge_conflict_closed row the resolution wrote. It is a record the
        # open-conflict check reads back (second-pass review S2-07), so the screen refuses it and
        # writes nothing; the redaction is made on the next row down.
        ctrl.selected_index = 1
        assert ctrl.redact_selected_journal_row("INC-1") is False
        assert "merge_conflict_closed" in ctrl.status_message and "cannot be redacted" in ctrl.status_message
        assert _journal_len(va) == counts[2]
        ctrl.selected_index = 2
        assert ctrl.redact_selected_journal_row("INC-1") is True
        counts.append(_journal_len(va))
        assert counts[0] < counts[1] < counts[2] < counts[3]
        actions = {
            (r["action"], r["author_id"])
            for r in va._conn.execute("SELECT action, author_id FROM audit_journal WHERE sequence > ?", (counts[1],)).fetchall()
        }
        assert ("journal_redaction", "op-tui") in actions
        assert any(author == "op-tui" and action != "journal_redaction" for action, author in actions)
        assert va.verify_audit_chain() is True
    finally:
        va.close()
        vb.close()


def test_pass_run_tui_refuses_without_a_terminal_and_writes_nothing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """PASS (checklist 4). ``run_tui`` itself (not only the ``tui`` subcommand) raises
    NotInteractive when stdin is not a terminal, before any vault work. (Convention: module
    docstring.)"""
    vault = _vault(tmp_path)
    try:
        vault.remember("note", "c1", "text", origin="model", author_id="agent")
        before = _journal_len(vault)
        monkeypatch.setattr(tui.sys.stdin if hasattr(tui, "sys") else cli.sys.stdin, "isatty", lambda: False)
        with pytest.raises(NotInteractive):
            tui.run_tui(vault)
        assert _journal_len(vault) == before
    finally:
        vault.close()


def test_pass_vault_api_refuses_model_and_tool_origin_for_the_human_only_actions(tmp_path: Path) -> None:
    """PASS (checklist 4). The actions the TUI performs are refused by the vault API itself when
    the caller states origin ``model`` or ``tool``: admission, conflict resolution, journal
    redaction and merge. (Convention: module docstring.)"""
    va, vb = _conflicted_pair(tmp_path)
    try:
        va.remember("note", "c1", "text", origin="model", author_id="agent")
        conflict_id = va.list_merge_conflicts(status="open")[0]["conflict_id"]
        for origin in ("model", "tool"):
            with pytest.raises(AdmissionRefused):
                va.admit("note", "c1", reviewer="agent", reviewer_origin=origin, scope="default")
            with pytest.raises(PermissionError):
                va.resolve_merge_conflict(conflict_id, decision="take_peer", author_id="agent", origin=origin)
            with pytest.raises(PermissionError):
                va.redact_journal_rows(incident_id="INC-1", author_id="agent", sequences=[1], origin=origin, cause="t")
            with pytest.raises(PermissionError):
                va.merge_from(vb, author_id="agent", origin=origin)
        assert _state(va, "note", "c1") == EpistemicState.CANDIDATE
        assert len(va.list_merge_conflicts(status="open")) == 1
        assert _redacted_sequences(va) == []
    finally:
        va.close()
        vb.close()


def test_pass_controller_without_a_terminal_does_only_what_the_vault_api_allows_a_user_origin_caller(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """PASS with a note (checklist 4; see "Informational" TUI-16 in the notes). ``TuiController`` has
    no terminal check of its own: with stdin not a terminal it admits an entry. That is no more
    than the vault API allows the same caller, because ``vault.admit(reviewer_origin='user')`` is
    equally accepted without a terminal. The terminal check lives only in ``run_tui`` and the
    subcommands. (Convention: module docstring.)"""
    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: False)
    vault = _vault(tmp_path)
    try:
        vault.remember("note", "via-controller", "text 1", origin="model", author_id="agent")
        assert TuiController(vault, author_id="typed-name").admit_selected_candidate() is True
        assert _state(vault, "note", "via-controller") == EpistemicState.VERIFIED
        vault.remember("note", "via-api", "text 2", origin="model", author_id="agent")
        vault.admit("note", "via-api", reviewer="typed-name", reviewer_origin="user", scope="default")
        assert _state(vault, "note", "via-api") == EpistemicState.VERIFIED
        for key in ("via-controller", "via-api"):
            assert vault.get("note", key).metadata.get("attestations") == [account_identity()]
    finally:
        vault.close()
