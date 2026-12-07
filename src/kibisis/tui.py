"""Zero-dependency stdlib ``curses`` TUI for human-only Kibisis housekeeping.

Launch via ``python -m kibisis tui [--db PATH]``.

Enforces ``require_terminal("tui")`` so non-interactive / agent contexts cannot run it.
Provides four operator tabs covering work intentionally kept out of model reach:
  1. Review Queue      — inspect candidate entries; admit (a), dispute (d), or reject/tombstone (r)
  2. Merge Conflicts   — inspect open R8 merge conflicts (Local vs Peer vs Base); keep_local (l),
                         take_peer (p), or reject_both (x)
  3. Audit & Redaction — verify Format 4 audit chain (v), inspect recent rows, redact row under N2 (x)
  4. Health & Spills   — vault_id, encryption/FIPS state, counts, merge peers, scrub (c)
"""

from __future__ import annotations

import curses
import datetime
import re
from typing import Any, Dict, List, Optional, Tuple

from .models import EpistemicState
from .review import NotInteractive, account_identity, require_terminal

TABS: Tuple[str, ...] = (
    "1:Review Queue",
    "2:Merge Conflicts",
    "3:Audit & Redaction",
    "4:Health & Spills",
)


class TuiController:
    """Headless state & action controller for the Kibisis operator TUI.

    Separated from ``curses`` drawing so every tab and principal action is unit-testable
    without a live PTY.
    """

    def __init__(self, vault: Any, *, author_id: Optional[str] = None, scope: Optional[str] = None) -> None:
        self.vault = vault
        raw_author = author_id or account_identity()
        self.author_id = re.sub(r"[^A-Za-z0-9._:@-]", "_", raw_author)[:128] or "operator"
        self.scope = scope
        self.tab_index: int = 0
        self.selected_index: int = 0
        self.status_message: str = "Ready. Press 1-4 or Tab to switch tabs, q to quit."
        self._chain_ok: Optional[bool] = None
        self._chain_err: Optional[str] = None
        self.refresh_chain_status()

    def switch_tab(self, index: int) -> None:
        self.tab_index = index % len(TABS)
        self.selected_index = 0

    def next_tab(self) -> None:
        self.switch_tab(self.tab_index + 1)

    def move_selection(self, delta: int) -> None:
        items = self.current_items()
        if not items:
            self.selected_index = 0
            return
        self.selected_index = max(0, min(len(items) - 1, self.selected_index + delta))

    def refresh_chain_status(self) -> bool:
        ok = bool(self.vault.verify_audit_chain())
        self._chain_ok = ok
        self._chain_err = None if ok else str(getattr(self.vault, "last_chain_error", "chain invalid"))
        self.status_message = "Audit chain VALID." if ok else f"Audit chain INVALID: {self._chain_err}"
        return ok

    # --- Data loaders per tab ---

    def candidate_entries(self) -> List[Dict[str, Any]]:
        rows = self.vault._conn.execute(
            "SELECT id, scope, category, key, content, metadata_json, epistemic_state, origin, "
            "is_encrypted, encrypted_envelope_json, updated_at, tenant_sig "
            "FROM entities WHERE archived = 0 AND epistemic_state = ? ORDER BY updated_at DESC",
            (EpistemicState.CANDIDATE.value,),
        ).fetchall()
        out: List[Dict[str, Any]] = []
        for r in rows:
            if self.scope and self.scope != "*" and r["scope"] != self.scope:
                continue
            try:
                content = self.vault._open_entry(r)
            except Exception as exc:
                content = f"<unreadable: {exc}>"
            out.append(
                {
                    "scope": r["scope"],
                    "category": r["category"],
                    "key": r["key"],
                    "origin": r["origin"] or "unknown",
                    "updated_at": float(r["updated_at"]),
                    "content": content,
                }
            )
        return out

    def open_conflicts(self) -> List[Dict[str, Any]]:
        return list(self.vault.list_merge_conflicts(status="open", scope=self.scope))

    def recent_audit_rows(self, limit: int = 50) -> List[Dict[str, Any]]:
        rows = self.vault._conn.execute(
            "SELECT sequence, timestamp, action, scope, category, key, author_id, format, COALESCE(redacted, 0) AS redacted "
            "FROM audit_journal ORDER BY sequence DESC LIMIT ?",
            (limit,),
        ).fetchall()
        return [dict(r) for r in rows]

    def health_lines(self) -> List[str]:
        v = self.vault
        ent_count = v._conn.execute("SELECT COUNT(*) FROM entities WHERE archived = 0").fetchone()[0]
        cand_count = v._conn.execute(
            "SELECT COUNT(*) FROM entities WHERE archived = 0 AND epistemic_state = 'candidate'"
        ).fetchone()[0]
        tomb_count = v._conn.execute("SELECT COUNT(*) FROM rejected_value_tombstones").fetchone()[0]
        conf_count = len(self.open_conflicts())
        peer_count = v._conn.execute("SELECT COUNT(*) FROM merge_peers").fetchone()[0]
        fmt_floor = v._meta("journal_format_floor")
        return [
            f"Vault path:           {v.db_path}",
            f"Vault ID:             {v.vault_id}",
            f"Operator identity:    {self.author_id}",
            f"Encrypted at rest:    {bool(getattr(v, '_sqlcipher_active', False))} (keyed={bool(v.passphrase)})",
            f"FIPS required:        {bool(getattr(v, '_require_fips', False))}",
            f"Journal format floor: {fmt_floor}",
            f"Audit chain status:   {'VALID' if self._chain_ok else f'INVALID ({self._chain_err})'}",
            f"Active entities:      {ent_count} (candidates awaiting review: {cand_count})",
            f"Tombstones:           {tomb_count}",
            f"Open merge conflicts: {conf_count}",
            f"Known merge peers:    {peer_count}",
        ]

    def current_items(self) -> List[Any]:
        if self.tab_index == 0:
            return self.candidate_entries()
        if self.tab_index == 1:
            return self.open_conflicts()
        if self.tab_index == 2:
            return self.recent_audit_rows()
        return self.health_lines()

    def selected_item(self) -> Optional[Any]:
        items = self.current_items()
        if not items:
            return None
        idx = max(0, min(len(items) - 1, self.selected_index))
        self.selected_index = idx
        return items[idx]

    # --- Principal actions ---

    def admit_selected_candidate(self) -> bool:
        if self.tab_index != 0:
            return False
        item = self.selected_item()
        if not item:
            self.status_message = "No candidate selected."
            return False
        self.vault.admit(
            item["category"],
            item["key"],
            reviewer=self.author_id,
            reviewer_origin="user",
            scope=item["scope"],
            note="admitted via kibisis tui",
        )
        self.status_message = f"Admitted {item['scope']}/{item['category']}:{item['key']}."
        return True

    def dispute_selected_candidate(self) -> bool:
        if self.tab_index != 0:
            return False
        item = self.selected_item()
        if not item:
            self.status_message = "No candidate selected."
            return False
        self.vault.remember(
            item["category"],
            item["key"],
            item["content"],
            scope=item["scope"],
            epistemic_state=EpistemicState.DISPUTED,
            origin="user",
            author_id=self.author_id,
        )
        self.status_message = f"Marked {item['scope']}/{item['category']}:{item['key']} disputed."
        return True

    def reject_selected_candidate(self, reason: str = "rejected via kibisis tui") -> bool:
        if self.tab_index != 0:
            return False
        item = self.selected_item()
        if not item:
            self.status_message = "No candidate selected."
            return False
        self.vault.tombstone_value(
            item["category"],
            item["key"],
            item["content"],
            reason=reason,
            author_id=self.author_id,
            scope=item["scope"],
            origin="user",
        )
        self.vault.archive(item["category"], item["key"], scope=item["scope"], author_id=self.author_id)
        self.status_message = f"Rejected & tombstoned {item['scope']}/{item['category']}:{item['key']}."
        return True

    def resolve_selected_conflict(self, decision: str, *, note: str = "resolved via kibisis tui") -> bool:
        if self.tab_index != 1:
            return False
        item = self.selected_item()
        if not item:
            self.status_message = "No open merge conflict selected."
            return False
        self.vault.resolve_merge_conflict(
            item["conflict_id"],
            decision=decision,
            author_id=self.author_id,
            origin="user",
            note=note,
        )
        self.status_message = f"Resolved {item['category']}:{item['key']} with '{decision}'."
        return True

    def redact_selected_journal_row(self, incident_id: str) -> bool:
        if self.tab_index != 2:
            return False
        item = self.selected_item()
        if not item:
            self.status_message = "No journal row selected."
            return False
        if item.get("redacted"):
            self.status_message = f"Sequence {item['sequence']} is already redacted."
            return False
        res = self.vault.redact_journal_rows(
            incident_id=incident_id,
            author_id=self.author_id,
            sequences=[int(item["sequence"])],
            origin="user",
            cause="tui_redaction",
        )
        self.refresh_chain_status()
        self.status_message = (
            f"Redacted seq {item['sequence']} (event seq {res['event_sequence']}); "
            f"chain={'VALID' if self._chain_ok else 'INVALID'}."
        )
        return True

    def scrub_vault(self) -> None:
        self.vault.scrub()
        self.status_message = "Vault scrubbed (WAL checkpoint + VACUUM + FTS rebuild)."


def _prompt_line(stdscr: Any, prompt: str) -> str:
    h, w = stdscr.getmaxyx()
    curses.echo()
    try:
        stdscr.move(h - 1, 0)
        stdscr.clrtoeol()
        stdscr.addnstr(h - 1, 0, prompt, max(1, w - 1))
        stdscr.refresh()
        raw = stdscr.getstr(h - 1, min(len(prompt), max(0, w - 2)), 64)
        return raw.decode("utf-8", errors="replace").strip()
    finally:
        curses.noecho()


def _format_ts(ts: float) -> str:
    try:
        return datetime.datetime.fromtimestamp(ts, tz=datetime.timezone.utc).strftime("%Y-%m-%d %H:%M")
    except Exception:
        return str(ts)


def _draw_screen(stdscr: Any, ctrl: TuiController) -> None:
    stdscr.erase()
    h, w = stdscr.getmaxyx()
    if h < 10 or w < 40:
        stdscr.addnstr(0, 0, "Terminal too small (need >= 40x10). Press q to quit.", max(1, w - 1))
        stdscr.refresh()
        return

    # Header bar
    header = " KIBISIS OPERATOR TUI  |  " + "  ".join(
        f"[{t}]" if i == ctrl.tab_index else f" {t} " for i, t in enumerate(TABS)
    )
    stdscr.addnstr(0, 0, header, w - 1, curses.A_REVERSE)

    items = ctrl.current_items()
    body_h = h - 5
    list_h = max(3, body_h // 2) if ctrl.tab_index in (0, 1) else body_h

    if not items:
        stdscr.addnstr(2, 2, "(no items)", w - 4)
    else:
        ctrl.selected_index = max(0, min(len(items) - 1, ctrl.selected_index))
        start = max(0, ctrl.selected_index - list_h + 1)
        for row_idx, item in enumerate(items[start : start + list_h]):
            idx = start + row_idx
            attr = curses.A_REVERSE if idx == ctrl.selected_index else curses.A_NORMAL
            if ctrl.tab_index == 0:
                line = f"{item['scope']}/{item['category']}:{item['key']}  [{item['origin']}]  {_format_ts(item['updated_at'])}"
            elif ctrl.tab_index == 1:
                line = f"{item['scope']}/{item['category']}:{item['key']}  ({item['conflict_kind']})  peer={item['peer_vault_id'][:8]}"
            elif ctrl.tab_index == 2:
                tag = "[REDACTED]" if item["redacted"] else f"{item['category']}:{item['key']}"
                line = f"#{item['sequence']:>5}  fmt={item['format']}  {item['action']:<18}  {tag}  by={item['author_id'] or '-'}"
            else:
                line = str(item)
            stdscr.addnstr(2 + row_idx, 1, line, w - 2, attr)

    # Detail pane for tabs 0 and 1
    if ctrl.tab_index in (0, 1) and items:
        detail_top = 2 + list_h + 1
        stdscr.hline(detail_top - 1, 0, curses.ACS_HLINE, w)
        sel = ctrl.selected_item()
        if sel is not None:
            if ctrl.tab_index == 0:
                lines = [
                    f"Entry: {sel['scope']}/{sel['category']}:{sel['key']}  (origin={sel['origin']})",
                    f"Content: {sel['content']}",
                ]
            else:
                loc_c = (sel.get("local") or {}).get("content", "<none>")
                peer_c = (sel.get("peer") or {}).get("content", "<none>")
                base_c = (sel.get("base") or {}).get("content", "<none>")
                lines = [
                    f"Conflict {sel['conflict_id'][:12]} ({sel['conflict_kind']}) on {sel['scope']}/{sel['category']}:{sel['key']}",
                    f"LOCAL: {loc_c}",
                    f"PEER:  {peer_c}",
                    f"BASE:  {base_c}",
                ]
            for i, ln in enumerate(lines):
                if detail_top + i < h - 2:
                    stdscr.addnstr(detail_top + i, 1, ln, w - 2)

    # Footer help + status
    help_by_tab = {
        0: "Keys: [j/k] move  [a] admit  [d] dispute  [r] reject+tombstone  [1-4/Tab] tabs  [q] quit",
        1: "Keys: [j/k] move  [l] keep_local  [p] take_peer  [x] reject_both  [1-4/Tab] tabs  [q] quit",
        2: "Keys: [j/k] move  [v] verify chain  [x] redact row (N2)  [1-4/Tab] tabs  [q] quit",
        3: "Keys: [v] verify chain  [c] scrub vault  [1-4/Tab] tabs  [q] quit",
    }
    stdscr.addnstr(h - 2, 0, help_by_tab[ctrl.tab_index], w - 1, curses.A_BOLD)
    stdscr.addnstr(h - 1, 0, ctrl.status_message, w - 1)
    stdscr.refresh()


def run_tui(vault: Any, *, scope: Optional[str] = None) -> int:
    """Launch the interactive curses TUI (strictly TTY-only)."""
    require_terminal("tui")
    ctrl = TuiController(vault, scope=scope)

    def _loop(stdscr: Any) -> int:
        curses.curs_set(0)
        stdscr.keypad(True)
        while True:
            _draw_screen(stdscr, ctrl)
            ch = stdscr.getch()
            if ch in (ord("q"), ord("Q")):
                return 0
            if ch == ord("\t"):
                ctrl.next_tab()
            elif ch in (ord("1"), ord("2"), ord("3"), ord("4")):
                ctrl.switch_tab(ch - ord("1"))
            elif ch in (curses.KEY_DOWN, ord("j")):
                ctrl.move_selection(1)
            elif ch in (curses.KEY_UP, ord("k")):
                ctrl.move_selection(-1)
            elif ch == ord("v"):
                ctrl.refresh_chain_status()
            elif ctrl.tab_index == 0:
                try:
                    if ch == ord("a"):
                        ctrl.admit_selected_candidate()
                    elif ch == ord("d"):
                        ctrl.dispute_selected_candidate()
                    elif ch == ord("r"):
                        ctrl.reject_selected_candidate()
                except Exception as exc:
                    ctrl.status_message = f"Error: {exc}"
            elif ctrl.tab_index == 1:
                try:
                    if ch == ord("l"):
                        ctrl.resolve_selected_conflict("keep_local")
                    elif ch == ord("p"):
                        ctrl.resolve_selected_conflict("take_peer")
                    elif ch == ord("x"):
                        ctrl.resolve_selected_conflict("reject_both")
                except Exception as exc:
                    ctrl.status_message = f"Error: {exc}"
            elif ctrl.tab_index == 2 and ch == ord("x"):
                inc = _prompt_line(stdscr, "Incident ID to redact selected row (blank cancels): ")
                if inc:
                    try:
                        ctrl.redact_selected_journal_row(inc)
                    except Exception as exc:
                        ctrl.status_message = f"Error: {exc}"
            elif ctrl.tab_index == 3 and ch == ord("c"):
                try:
                    ctrl.scrub_vault()
                except Exception as exc:
                    ctrl.status_message = f"Error: {exc}"

    return int(curses.wrapper(_loop))
