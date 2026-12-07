"""Headless controller & TTY-gate tests for the Kibisis operator TUI."""

from __future__ import annotations

from pathlib import Path

from kibisis import __main__ as cli
from kibisis.models import EpistemicState
from kibisis.tui import TuiController
from kibisis.vault import SQLiteMemoryVault

PASS_A = "tui-alpha-passphrase-2026-secure"
PASS_B = "tui-bravo-passphrase-2026-secure"


def test_tui_cli_refuses_non_tty(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: False)
    rc = cli.main(["tui", "--db", str(tmp_path / "v.sqlite")])
    assert rc == 3


def test_tui_controller_review_conflicts_redaction_and_health(tmp_path: Path) -> None:
    va = SQLiteMemoryVault(str(tmp_path / "a.sqlite"), passphrase=PASS_A, auto_gate=False, verification_quorum=1)
    vb = SQLiteMemoryVault(str(tmp_path / "b.sqlite"), passphrase=PASS_B, auto_gate=False, verification_quorum=1)
    try:
        va.remember("note", "c1", "needs review", origin="model", author_id="agent")
        va.remember("note", "c2", "bad fact", origin="model", author_id="agent")
        va.remember("doc", "shared", "local text", origin="user", author_id="op-a")
        vb.remember("doc", "shared", "peer text", origin="user", author_id="op-b")
        va.merge_from(vb, author_id="op-a", origin="user")

        ctrl = TuiController(va, author_id="operator-1")
        # Tab 0: Review Queue — admit c1, reject c2
        ctrl.switch_tab(0)
        cands = ctrl.candidate_entries()
        keys = [c["key"] for c in cands]
        assert "c1" in keys and "c2" in keys

        # Select c1 and admit
        ctrl.selected_index = keys.index("c1")
        assert ctrl.admit_selected_candidate() is True
        assert va.get("note", "c1").epistemic_state == EpistemicState.VERIFIED

        # Select c2 and dispute
        cands2 = ctrl.candidate_entries()
        ctrl.selected_index = [c["key"] for c in cands2].index("c2")
        assert ctrl.dispute_selected_candidate() is True
        assert va.get("note", "c2").epistemic_state == EpistemicState.DISPUTED

        # Tab 1: Merge Conflicts — resolve 'shared' with take_peer
        ctrl.switch_tab(1)
        assert len(ctrl.open_conflicts()) == 1
        assert ctrl.resolve_selected_conflict("take_peer") is True
        assert ctrl.open_conflicts() == []
        assert va.get("doc", "shared").content == "peer text"

        # Tab 2: Audit & Redaction — redact top journal row under N2
        ctrl.switch_tab(2)
        rows = ctrl.recent_audit_rows()
        assert len(rows) > 0
        assert ctrl.redact_selected_journal_row("INC-TUI-1") is True
        assert va.verify_audit_chain() is True

        # Tab 3: Health & Spills
        ctrl.switch_tab(3)
        lines = ctrl.health_lines()
        assert any("Open merge conflicts: 0" in ln for ln in lines)
        assert any("Audit chain status:   VALID" in ln for ln in lines)
        ctrl.scrub_vault()
    finally:
        va.close()
        vb.close()
