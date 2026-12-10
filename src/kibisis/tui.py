"""Curses operator screen for the housekeeping only a person does (stdlib ``curses``, no dependency).

Start it with ``python -m kibisis tui [--db PATH]``. It needs a terminal on stdin and on stdout.

Tabs:
  1. Review Queue      candidate entries: admit (a), dispute (d), reject and block the value (r)
  2. Merge Conflicts   open R8 merge conflicts, local / peer / base: keep_local (l), take_peer (p),
                       reject_both (x)
  3. Audit & Redaction verify the audit chain (v), recent journal rows, redact a row under N2 (x)
  4. Health & Spills   vault id, encryption state, counts, merge peers, scrub (c)

Other keys: j/k or the arrows move, 1-4 or Tab switch tabs, n/b or PgDn/PgUp page a long value,
s shows or hides the content of an entry labelled confidential, ? lists the keys, q quits.

Three rules hold for every tab:

* Stored text is data. Every string goes to curses through :func:`display_text`, which shows control
  and format characters as visible escapes, and is cut by display columns, so text an agent or a
  peer vault wrote cannot move the cursor, forge a row or a label, or hide part of itself.
* An action applies to the item that was drawn. The screen remembers which item it drew and a digest
  of it; at the key press the item is read again, and when it is gone or differs nothing is done.
* An action asks first. The question names the target and the answer is the typed word ``yes``, so
  a held or repeated action key cannot answer it. Enter alone means no.
"""

from __future__ import annotations

import contextlib
import curses
import datetime
import hashlib
import json
import os
import re
import signal
import sys
import unicodedata
from typing import Any, Dict, Iterator, List, Optional, Tuple

from .models import EpistemicState
from ._operator import NotInteractive, account_identity
from ._operator import require_terminal as _require_stdin_terminal

try:  # the vault's own list of journal records it refuses to redact
    from ._vault_audit import JOURNAL_PROTECTED_ACTIONS as _PROTECTED_ACTIONS
except ImportError:  # a vault module that does not define it yet
    _PROTECTED_ACTIONS = (
        "tombstone", "tombstone_lifted", "journal_redaction", "migrate", "vault_merge",
        "merge_peer_reset", "vault_id_rotated",
    )

try:  # the rule spill_purge enforces for an incident id
    from ._vault_spill import _INCIDENT_RE
except ImportError:
    _INCIDENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")

#: Journal records the chain check depends on. The screen does not offer to redact them.
PROTECTED_JOURNAL_ACTIONS = frozenset(_PROTECTED_ACTIONS)

TABS: Tuple[str, ...] = (
    "1:Review Queue",
    "2:Merge Conflicts",
    "3:Audit & Redaction",
    "4:Health & Spills",
)

#: Ends a line that was cut at the right edge.
CUT_MARK = ">"

_HIDDEN = "(hidden: labelled confidential; press s to show)"

_KEY_LINES: Tuple[str, ...] = (
    "j / k, Down / Up     move the selection",
    "1-4, Tab             switch tabs",
    "n / b, PgDn / PgUp   page the detail pane when a value is longer than the pane",
    "s                    show or hide the content of an entry labelled confidential",
    "v                    verify the audit chain",
    "a / d / r            Review Queue: admit, dispute, reject (reject blocks the value)",
    "l / p / x            Merge Conflicts: keep_local, take_peer, reject_both",
    "x                    Audit & Redaction: redact the selected journal row",
    "c                    Health & Spills: scrub the vault",
    "q                    quit",
    "",
    "Every action asks first. Type yes and Enter to confirm; Enter alone cancels.",
    "A redaction asks for the incident id instead; Enter alone cancels.",
)


class TerminalUnusable(NotInteractive):
    """stdin and stdout are terminals, but the terminal type cannot run a full-screen program."""


def require_terminal(command: str) -> None:
    """Raise :class:`NotInteractive` unless a person's terminal can show the screen.

    stdin must be a terminal (the check every person-only command makes), stdout must be one too,
    because the screen is written there and a redirect would put entry content in a file or pipe,
    and the terminal type must be able to place the cursor (``TERM=dumb`` and an unset ``TERM``
    cannot). No environment variable lifts any of the three.
    """
    _require_stdin_terminal(command)
    out = sys.stdout
    isatty = getattr(out, "isatty", None)
    if out is None or isatty is None or not isatty():
        raise NotInteractive(
            f"{command} requires an interactive terminal (stdout is not a TTY); "
            "it draws a screen and writes nothing to a file or pipe"
        )
    try:
        curses.setupterm(fd=out.fileno())
        can_place_cursor = bool(curses.tigetstr("cup"))
    except (curses.error, OSError, ValueError) as exc:
        raise TerminalUnusable(f"{command} cannot use this terminal: {exc}") from None
    if not can_place_cursor:
        raise TerminalUnusable(
            f"{command} cannot use this terminal type (TERM={os.environ.get('TERM', '')!r} cannot place the cursor)"
        )


# --- Text that reaches the terminal ---------------------------------------------------------------

_SHORT_ESCAPES = {"\n": "\\n", "\r": "\\r", "\t": "\\t", "\\": "\\\\"}
# Control, format, surrogate, private-use and unassigned code points, and the line and paragraph
# separators: none of them has a fixed, visible, one-cell shape on a terminal.
_ESCAPED_CATEGORIES = frozenset(("Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"))
_COMBINING_CATEGORIES = frozenset(("Mn", "Me"))


def _escape(ch: str) -> str:
    code = ord(ch)
    if code < 0x100:
        return f"\\x{code:02x}"
    if code < 0x10000:
        return f"\\u{code:04x}"
    return f"\\U{code:08x}"


def display_text(value: Any) -> str:
    """Return ``value`` as text that is safe to draw: the one preparation step for every string.

    Control characters (C0, C1, DEL, NUL) and Unicode format characters (bidirectional overrides
    and isolates, zero-width characters) are shown as escapes such as ``\\n``, ``\\x1b`` or
    ``\\u202e``, so they are read instead of obeyed. A backslash is doubled, so an escape the screen
    wrote cannot be confused with the same characters in the stored text. A combining mark with
    nothing before it is escaped, so it cannot attach itself to a label.
    """
    text = value if isinstance(value, str) else str(value)
    out: List[str] = []
    for ch in text:
        short = _SHORT_ESCAPES.get(ch)
        if short is not None:
            out.append(short)
            continue
        category = unicodedata.category(ch)
        if category in _ESCAPED_CATEGORIES or (category in _COMBINING_CATEGORIES and not out):
            out.append(_escape(ch))
        else:
            out.append(ch)
    return "".join(out)


def _columns(ch: str) -> int:
    # A combining mark is counted as one column although it takes none: counting too many only
    # shortens what is shown, counting too few would let a row run into the next one.
    return 2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1


def text_width(text: str) -> int:
    """Display columns ``text`` takes (double-width characters count two)."""
    return sum(_columns(ch) for ch in text)


def clip(text: str, width: int) -> str:
    """Cut prepared ``text`` to ``width`` display columns; a cut text ends with :data:`CUT_MARK`."""
    if width <= 0:
        return ""
    if text_width(text) <= width:
        return text
    out: List[str] = []
    used = 0
    for ch in text:
        cols = _columns(ch)
        if used + cols > width - len(CUT_MARK):
            break
        out.append(ch)
        used += cols
    return "".join(out) + CUT_MARK


def wrap_columns(text: str, width: int, indent: str = "  ") -> List[str]:
    """Split prepared ``text`` into rows of at most ``width`` columns. Rows after the first start
    with ``indent``, so a wrapped value cannot look like a new labelled row."""
    width = max(len(indent) + 2, width)
    rows: List[str] = []
    current: List[str] = []
    used = 0
    for ch in text:
        cols = _columns(ch)
        if used + cols > width:
            rows.append("".join(current))
            current, used = [indent], len(indent)
        current.append(ch)
        used += cols
    rows.append("".join(current))
    return rows


def _put(stdscr: Any, y: int, x: int, text: Any, width: int, attr: int = 0, *, prepared: bool = False) -> None:
    """Draw one string. Every string the screen shows passes through here.

    A string curses refuses is drawn again in ASCII with escapes; when that fails too the row is
    left out. A row that cannot be drawn must not end the program: the status row, which says what
    an action did, is drawn after it.
    """
    if width <= 0:
        return
    shown = clip(text if prepared else display_text(text), width)
    try:
        stdscr.addnstr(y, x, shown, len(shown), attr)
        return
    except (curses.error, ValueError):
        pass
    plain = clip(shown.encode("ascii", "backslashreplace").decode("ascii"), width)
    try:
        stdscr.addnstr(y, x, plain, len(plain), attr)
    except (curses.error, ValueError):
        pass


def _digest(*parts: Any) -> str:
    return hashlib.sha256(json.dumps(parts, sort_keys=True, default=repr).encode("utf-8", "replace")).hexdigest()


def _is_confidential(metadata: Any) -> bool:
    if not isinstance(metadata, dict):
        return False
    return str(metadata.get("sensitivity", "")).strip().lower() == "confidential"


def _error_text(exc: BaseException) -> str:
    if isinstance(exc, KeyError) and exc.args:
        return str(exc.args[0])
    return str(exc) or type(exc).__name__


_ENTRY_COLUMNS = (
    "id, scope, category, key, content, metadata_json, epistemic_state, origin, "
    "is_encrypted, encrypted_envelope_json, updated_at, tenant_sig, archived"
)
_ENTRY_MARKED = (
    "id", "scope", "category", "key", "content", "metadata_json", "epistemic_state", "origin",
    "encrypted_envelope_json", "updated_at", "archived",
)


def _entry_marker(row: Any) -> str:
    """Digest of a stored entry row: differs whenever the entry was rewritten, reviewed or archived."""
    return _digest(*[row[name] for name in _ENTRY_MARKED])


class TuiController:
    """State and actions of the operator screen, without curses, so each can be tested headless.

    The action methods act at once; the question that comes first belongs to the key loop
    (:func:`run_tui`). Each one acts on the item the screen last drew (see :meth:`note_drawn`) and
    does nothing when that item is gone or was changed since.
    """

    def __init__(self, vault: Any, *, author_id: Optional[str] = None, scope: Optional[str] = None) -> None:
        self.vault = vault
        raw_author = author_id or account_identity()
        self.author_id = re.sub(r"[^A-Za-z0-9._:@-]", "_", raw_author)[:128] or "operator"
        self.scope = scope
        self.tab_index: int = 0
        self.selected_index: int = 0
        self.status_message: str = "Ready. Press 1-4 or Tab to switch tabs, q to quit."
        self.show_keys: bool = False
        self.detail_offset: int = 0
        self._detail_page: int = 1
        self._detail_total: int = 0
        self._drawn: Optional[Dict[str, Any]] = None
        self._revealed: Optional[Tuple[Any, ...]] = None
        self._chain_ok: Optional[bool] = None
        self._chain_err: Optional[str] = None
        self.refresh_chain_status()

    def switch_tab(self, index: int) -> None:
        self.tab_index = index % len(TABS)
        self.selected_index = 0
        self._forget_drawn()

    def next_tab(self) -> None:
        self.switch_tab(self.tab_index + 1)

    def move_selection(self, delta: int) -> None:
        items = self.current_items()
        self._forget_drawn()
        if not items:
            self.selected_index = 0
            return
        self.selected_index = max(0, min(len(items) - 1, self.selected_index + delta))

    def _forget_drawn(self) -> None:
        # Moving away ends what was tied to the item on screen: the action target, the page of a
        # long value, and the reveal of confidential content.
        self._drawn = None
        self._revealed = None
        self.detail_offset = 0

    def refresh_chain_status(self) -> bool:
        ok = bool(self.vault.verify_audit_chain())
        self._chain_ok = ok
        self._chain_err = None if ok else str(getattr(self.vault, "last_chain_error", "chain invalid"))
        self.status_message = "Audit chain VALID." if ok else f"Audit chain INVALID: {self._chain_err}"
        return ok

    # --- Data loaders per tab ---

    def candidate_entries(self) -> List[Dict[str, Any]]:
        rows = self.vault._conn.execute(
            f"SELECT {_ENTRY_COLUMNS} FROM entities WHERE archived = 0 AND epistemic_state = ? "
            "ORDER BY updated_at DESC, id DESC",
            (EpistemicState.CANDIDATE.value,),
        ).fetchall()
        out: List[Dict[str, Any]] = []
        for r in rows:
            if self.scope and self.scope != "*" and r["scope"] != self.scope:
                continue
            unreadable = False
            try:
                content = self.vault._open_entry(r)
            except Exception as exc:
                content = f"<unreadable: {exc}>"
                unreadable = True
            try:
                confidential = _is_confidential(json.loads(r["metadata_json"] or "{}"))
            except (TypeError, ValueError):
                confidential = True  # a label that cannot be read is treated as set
            out.append(
                {
                    "id": r["id"],
                    "scope": r["scope"],
                    "category": r["category"],
                    "key": r["key"],
                    "origin": r["origin"] or "unknown",
                    "updated_at": float(r["updated_at"]),
                    "content": content,
                    "unreadable": unreadable,
                    "confidential": confidential,
                    "marker": _entry_marker(r),
                }
            )
        return out

    def open_conflicts(self) -> List[Dict[str, Any]]:
        return list(self.vault.list_merge_conflicts(status="open", scope=self.scope))

    def recent_audit_rows(self, limit: int = 50) -> List[Dict[str, Any]]:
        rows = self.vault._conn.execute(
            "SELECT sequence, timestamp, action, scope, category, key, author_id, format, event_hash, "
            f"{self.vault._journal_redacted_sql()} AS redacted FROM audit_journal ORDER BY sequence DESC LIMIT ?",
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
        peer_count = (
            v._conn.execute("SELECT COUNT(*) FROM merge_peers").fetchone()[0] if v._merge_tables_present() else 0
        )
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

    # --- Identity of what is on screen ---

    def item_ident(self, item: Any) -> Optional[Tuple[Any, ...]]:
        """What names ``item`` across two reads of the list (``None`` for a Health line)."""
        if self.tab_index == 0:
            return ("entry", item["scope"], item["category"], item["key"])
        if self.tab_index == 1:
            return ("conflict", item["conflict_id"])
        if self.tab_index == 2:
            return ("journal", int(item["sequence"]))
        return None

    def item_marker(self, item: Any) -> str:
        """Digest that changes when ``item`` is no longer what was read."""
        if self.tab_index == 0:
            return str(item["marker"])
        if self.tab_index == 1:
            return _digest(item.get("status"), item.get("local"), item.get("peer"), item.get("base"))
        if self.tab_index == 2:
            return f"{item.get('event_hash')}:{int(item.get('redacted') or 0)}"
        return ""

    def item_label(self, item: Any) -> str:
        """The name a question or a status line uses for ``item``. Never holds entry content."""
        if self.tab_index == 0:
            return f"{item['scope']}/{item['category']}:{item['key']}"
        if self.tab_index == 1:
            return f"conflict {str(item['conflict_id'])[:12]} on {item['scope']}/{item['category']}:{item['key']}"
        if self.tab_index == 2:
            return f"journal row #{item['sequence']} ({item['action']})"
        return "this line"

    def item_confidential(self, item: Any) -> bool:
        if self.tab_index == 0:
            return bool(item.get("confidential"))
        if self.tab_index == 1:
            return any(_is_confidential((item.get(side) or {}).get("metadata")) for side in ("local", "peer", "base"))
        return False

    def note_drawn(self, item: Any, index: int) -> None:
        """Record the selected item as the screen drew it. The next action is tied to it."""
        ident = self.item_ident(item)
        if ident is None:
            self._drawn = None
            return
        self._drawn = {
            "tab": self.tab_index, "index": index, "ident": ident,
            "marker": self.item_marker(item), "label": self.item_label(item),
        }

    def follow_drawn(self, items: List[Any]) -> None:
        """Keep the selection on the item drawn last when the list gained or lost rows above it."""
        drawn = self._drawn
        if not drawn or drawn["tab"] != self.tab_index or drawn["index"] != self.selected_index:
            return
        for index, item in enumerate(items):
            if self.item_ident(item) == drawn["ident"]:
                self.selected_index = index
                drawn["index"] = index
                return

    def action_target(self) -> Tuple[Optional[Any], Optional[str]]:
        """The item an action applies to, read again now: ``(item, None)``, or ``(None, reason)``
        when the item on screen is gone or changed, or ``(None, None)`` when the list is empty.

        With nothing drawn (a caller that uses the controller without the screen) the target is
        the item at ``selected_index`` in the list as it is now.
        """
        items = self.current_items()
        drawn = self._drawn
        if drawn and drawn["tab"] == self.tab_index and drawn["index"] == self.selected_index:
            for item in items:
                if self.item_ident(item) == drawn["ident"]:
                    if self.item_marker(item) != drawn["marker"]:
                        return None, f"{drawn['label']} changed after it was drawn; nothing was done. Read it again."
                    return item, None
            return None, f"{drawn['label']} is no longer in this list; nothing was done."
        if not items:
            return None, None
        idx = max(0, min(len(items) - 1, self.selected_index))
        self.selected_index = idx
        return items[idx], None

    def toggle_reveal(self) -> None:
        """Show or hide the content of the selected entry when it is labelled confidential."""
        if self.tab_index not in (0, 1):
            return
        item, problem = self.action_target()
        if item is None:
            self.status_message = problem or "Nothing selected."
            return
        if not self.item_confidential(item):
            self.status_message = "This entry is not labelled confidential; its content is shown."
            return
        ident = self.item_ident(item)
        self._revealed = None if self._revealed == ident else ident
        self.status_message = (
            "Content shown until you move to another entry." if self._revealed else "Content hidden."
        )

    def is_revealed(self, item: Any) -> bool:
        return self._revealed is not None and self._revealed == self.item_ident(item)

    def page_detail(self, delta: int) -> None:
        last = max(0, self._detail_total - self._detail_page)
        self.detail_offset = max(0, min(last, self.detail_offset + delta * self._detail_page))

    # --- Principal actions ---

    @contextlib.contextmanager
    def _write_lock(self) -> Iterator[None]:
        """Hold the vault's write lock, so reading an entry again and recording the verdict on it
        are one step that no other connection can write between."""
        begin = getattr(self.vault, "_write_tx", None)
        if begin is None:
            yield
            return
        with begin():
            yield

    def _entry_unchanged(self, item: Dict[str, Any]) -> bool:
        row = self.vault._conn.execute(f"SELECT {_ENTRY_COLUMNS} FROM entities WHERE id = ?", (item["id"],)).fetchone()
        return row is not None and _entry_marker(row) == item["marker"]

    def _candidate_target(self) -> Optional[Dict[str, Any]]:
        """The candidate a verdict applies to, or ``None`` with the reason in the status line."""
        item, problem = self.action_target()
        if item is None:
            self.status_message = problem or "No candidate selected."
            return None
        if item.get("unreadable"):
            # A verdict on text nobody could read is not a review, and writing the entry again
            # would replace the damaged record that the integrity check reports.
            self.status_message = f"{self.item_label(item)} cannot be read; nothing was done."
            return None
        return item

    def _changed(self, item: Dict[str, Any]) -> bool:
        self.status_message = f"{self.item_label(item)} changed after it was drawn; nothing was done. Read it again."
        return False

    def admit_selected_candidate(self) -> bool:
        if self.tab_index != 0:
            return False
        item = self._candidate_target()
        if item is None:
            return False
        with self._write_lock():
            if not self._entry_unchanged(item):
                return self._changed(item)
            entity = self.vault.admit(
                item["category"],
                item["key"],
                reviewer=self.author_id,
                reviewer_origin="user",
                scope=item["scope"],
                note="admitted via kibisis tui",
            )
        # Report the state the vault returned: under a quorum one review leaves a candidate.
        label = self.item_label(item)
        state = getattr(entity, "epistemic_state", None)
        if state == EpistemicState.VERIFIED:
            self.status_message = f"Admitted {label}."
        else:
            pending = (getattr(entity, "metadata", None) or {}).get("verification_pending") or {}
            have, need = pending.get("have"), pending.get("need")
            progress = f"{have} of {need}, " if have is not None and need is not None else ""
            self.status_message = f"Review recorded for {label}: {progress}still {getattr(state, 'value', state)}."
        return True

    def dispute_selected_candidate(self) -> bool:
        if self.tab_index != 0:
            return False
        item = self._candidate_target()
        if item is None:
            return False
        with self._write_lock():
            if not self._entry_unchanged(item):
                return self._changed(item)
            # A review verdict, not a rewrite: the entry keeps its origin, author and metadata.
            self.vault.review_entity(
                category=item["category"],
                key=item["key"],
                verdict=EpistemicState.DISPUTED.value,
                scope=item["scope"],
                reviewer_id=self.author_id,
                notes="disputed via kibisis tui",
            )
        self.status_message = f"Marked {self.item_label(item)} disputed."
        return True

    def reject_selected_candidate(self, reason: str = "rejected via kibisis tui") -> bool:
        if self.tab_index != 0:
            return False
        item = self._candidate_target()
        if item is None:
            return False
        label = self.item_label(item)
        with self._write_lock():
            if not self._entry_unchanged(item):
                return self._changed(item)
            # What ``kibisis.review reject`` does: a revoked verdict blocks the value in its scope.
            self.vault.review_entity(
                category=item["category"],
                key=item["key"],
                verdict=EpistemicState.REVOKED.value,
                scope=item["scope"],
                reviewer_id=self.author_id,
                notes=reason,
            )
        self.status_message = f"Rejected {label}: it left the queue and its value is blocked."
        try:
            self.vault.scrub()  # after the verdict is committed: a scrub cannot run inside a transaction
        except Exception as exc:
            self.status_message = (
                f"Rejected {label}: its value is blocked. The scrub after it did not finish "
                f"({type(exc).__name__}); run scrub on the Health tab."
            )
        return True

    def resolve_selected_conflict(self, decision: str, *, note: str = "resolved via kibisis tui") -> bool:
        if self.tab_index != 1:
            return False
        item, problem = self.action_target()
        if item is None:
            self.status_message = problem or "No open merge conflict selected."
            return False
        # The vault reads the conflict again in its own transaction and refuses a closed one, or one
        # whose local entry is no longer the entry the conflict recorded.
        self.vault.resolve_merge_conflict(
            item["conflict_id"],
            decision=decision,
            author_id=self.author_id,
            origin="user",
            note=note,
        )
        self.status_message = f"Resolved {item['scope']}/{item['category']}:{item['key']} with '{decision}'."
        return True

    def redaction_obstacle(self, item: Dict[str, Any]) -> Optional[str]:
        """Why the journal row ``item`` is not offered for redaction, or ``None`` when it is."""
        if item.get("redacted"):
            return f"Sequence {item['sequence']} is already redacted."
        if item.get("action") in PROTECTED_JOURNAL_ACTIONS:
            return (
                f"Journal row #{item['sequence']} ({item['action']}) is a record the chain check needs; "
                "it cannot be redacted."
            )
        return None

    def redact_selected_journal_row(self, incident_id: str) -> bool:
        if self.tab_index != 2:
            return False
        if not isinstance(incident_id, str) or not _INCIDENT_RE.fullmatch(incident_id):
            raise ValueError(
                "incident id must be 1 to 64 characters: letters, digits, '.', '_' or '-', "
                "starting with a letter or digit"
            )
        item, problem = self.action_target()
        if item is None:
            self.status_message = problem or "No journal row selected."
            return False
        obstacle = self.redaction_obstacle(item)
        if obstacle:
            self.status_message = obstacle
            return False
        try:
            res = self.vault.redact_journal_rows(
                incident_id=incident_id,
                author_id=self.author_id,
                sequences=[int(item["sequence"])],
                origin="user",
                cause="tui_redaction",
            )
        except ValueError as exc:
            self.status_message = f"Redaction refused: {_error_text(exc)}"
            return False
        self.refresh_chain_status()
        self.status_message = (
            f"Redacted seq {item['sequence']} (event seq {res['event_sequence']}); "
            f"chain={'VALID' if self._chain_ok else 'INVALID'}."
        )
        return True

    def scrub_vault(self) -> None:
        self.vault.scrub()
        self.status_message = "Vault scrubbed (WAL checkpoint + VACUUM + FTS rebuild)."

    def error_status(self, exc: BaseException) -> str:
        """The status line for an action that raised: ``Error: <the refusal>``.

        The text of a refusal names keys and rules. Should one quote stored text of an item in the
        current list, only the error type is shown: the status line stays on screen after the
        operator moved away from an entry labelled confidential.
        """
        message = _error_text(exc)
        try:
            stored: List[str] = []
            for item in self.current_items() if self.tab_index in (0, 1) else []:
                if self.tab_index == 0:
                    stored.append(str(item.get("content") or ""))
                else:
                    stored.extend(str((item.get(side) or {}).get("content") or "") for side in ("local", "peer", "base"))
            quoted = any(len(text) >= 4 and text in message for text in stored)
        except Exception:
            quoted = True  # the list cannot be read, so the message cannot be checked
        return f"Error: {type(exc).__name__}" if quoted else f"Error: {message}"


# --- Prompts --------------------------------------------------------------------------------------


def _prompt_line(stdscr: Any, question: str, lead: str = "> ") -> str:
    """Show ``question`` on the row above the bottom one and read a typed line after ``lead``."""
    h, w = stdscr.getmaxyx()
    try:
        curses.flushinp()  # keys typed before the question was on screen do not answer it
    except curses.error:
        pass
    lead_shown = clip(display_text(lead), max(1, w - 12))
    column = min(text_width(lead_shown), max(0, w - 2))
    curses.echo()
    try:
        for row, text in ((h - 2, question), (h - 1, None)):
            try:
                stdscr.move(row, 0)
                stdscr.clrtoeol()
            except curses.error:
                pass
            if text is not None:
                _put(stdscr, row, 0, text, w - 1, curses.A_BOLD)
        _put(stdscr, h - 1, 0, lead_shown, w - 1, prepared=True)
        stdscr.refresh()
        raw = stdscr.getstr(h - 1, column, max(1, min(64, w - 2 - column)))
        return raw.decode("utf-8", errors="replace").strip()
    finally:
        curses.noecho()


def _confirm(stdscr: Any, question: str) -> bool:
    """Ask ``question``; only the typed word ``yes`` confirms. An action key cannot answer it."""
    _, w = stdscr.getmaxyx()
    lead = "Type yes and Enter to confirm (Enter alone cancels): " if w >= 72 else "yes + Enter confirms: "
    return _prompt_line(stdscr, question, lead).lower() == "yes"


def _format_ts(ts: float) -> str:
    try:
        return datetime.datetime.fromtimestamp(ts, tz=datetime.timezone.utc).strftime("%Y-%m-%d %H:%M")
    except Exception:
        return str(ts)


# --- Drawing --------------------------------------------------------------------------------------


def _list_line(ctrl: TuiController, item: Any) -> str:
    if ctrl.tab_index == 0:
        return f"{item['scope']}/{item['category']}:{item['key']}  [{item['origin']}]  {_format_ts(item['updated_at'])}"
    if ctrl.tab_index == 1:
        peer = str(item.get("peer_vault_id") or "")[:8]
        return f"{item['scope']}/{item['category']}:{item['key']}  ({item['conflict_kind']})  peer={peer}"
    if ctrl.tab_index == 2:
        tag = "[REDACTED]" if item["redacted"] else f"{item['category']}:{item['key']}"
        return f"#{item['sequence']:>5}  fmt={item['format']}  {item['action']:<18}  {tag}  by={item['author_id'] or '-'}"
    return str(item)


def _detail_fields(ctrl: TuiController, sel: Any) -> List[Tuple[str, Any]]:
    """(label, value) pairs of the detail pane. The label is the screen's, the value is stored text."""
    hidden = ctrl.item_confidential(sel) and not ctrl.is_revealed(sel)
    if ctrl.tab_index == 0:
        return [
            ("Entry: ", f"{sel['scope']}/{sel['category']}:{sel['key']}  (origin={sel['origin']})"),
            ("Content: ", _HIDDEN if hidden else sel["content"]),
        ]
    sides = []
    for label, side in (("LOCAL: ", "local"), ("PEER:  ", "peer"), ("BASE:  ", "base")):
        snapshot = sel.get(side) or {}
        sides.append((label, _HIDDEN if hidden and snapshot else snapshot.get("content", "<none>")))
    head = f"Conflict {str(sel['conflict_id'])[:12]} ({sel['conflict_kind']}) on {sel['scope']}/{sel['category']}:{sel['key']}"
    return [("", head)] + sides


def _help_line(ctrl: TuiController, sel: Any, width: int) -> str:
    if ctrl.tab_index == 0:
        text = "Keys: [j/k] move  [a] admit  [d] dispute  [r] reject+tombstone"
    elif ctrl.tab_index == 1:
        text = "Keys: [j/k] move  [l] keep_local  [p] take_peer  [x] reject_both"
    elif ctrl.tab_index == 2:
        # No offer to redact a row the vault refuses to redact.
        offer = "(this row cannot be redacted)" if sel is not None and ctrl.redaction_obstacle(sel) else "[x] redact row (N2)"
        text = f"Keys: [j/k] move  [v] verify chain  {offer}"
    else:
        text = "Keys: [v] verify chain  [c] scrub vault"
    text += "  [?] all keys"
    rest = "  [1-4/Tab] tabs  [q] quit"
    return text + rest if len(text) + len(rest) <= width else text


def _draw_frame(stdscr: Any, ctrl: TuiController) -> None:
    stdscr.erase()
    h, w = stdscr.getmaxyx()
    if h < 10 or w < 40:
        _put(stdscr, 0, 0, "Terminal too small (need >= 40x10). Press q to quit.", max(1, w - 1))
        if h > 1:
            _put(stdscr, h - 1, 0, ctrl.status_message, max(1, w - 1))
        stdscr.refresh()
        return

    header = " KIBISIS OPERATOR TUI  |  " + "  ".join(
        f"[{t}]" if i == ctrl.tab_index else f" {t} " for i, t in enumerate(TABS)
    )
    _put(stdscr, 0, 0, header, w - 1, curses.A_REVERSE)

    if ctrl.show_keys:
        for i, line in enumerate(_KEY_LINES[: h - 5]):
            _put(stdscr, 2 + i, 1, line, w - 2)
        _put(stdscr, h - 2, 0, "Press any key to go back.", w - 1, curses.A_BOLD)
        _put(stdscr, h - 1, 0, ctrl.status_message, w - 1)
        stdscr.refresh()
        return

    notice = None
    try:
        items = ctrl.current_items()
    except Exception as exc:
        # The type only: the message of a read error is not known to be free of entry text.
        items = []
        notice = f"(this list could not be read: {type(exc).__name__}; q quits)"
    body_h = h - 5
    list_h = max(3, body_h // 2) if ctrl.tab_index in (0, 1) else body_h

    sel = None
    if not items:
        ctrl._drawn = None
        _put(stdscr, 2, 2, notice or "(no items)", w - 4)
    else:
        ctrl.follow_drawn(items)
        ctrl.selected_index = max(0, min(len(items) - 1, ctrl.selected_index))
        sel = items[ctrl.selected_index]
        previous = ctrl._drawn["ident"] if ctrl._drawn else None
        ctrl.note_drawn(sel, ctrl.selected_index)
        if previous != ctrl.item_ident(sel):
            # Another item is selected now: confidential content is hidden again, page one again.
            ctrl._revealed = None
            ctrl.detail_offset = 0
        start = max(0, ctrl.selected_index - list_h + 1)
        for row_idx, item in enumerate(items[start : start + list_h]):
            attr = curses.A_REVERSE if start + row_idx == ctrl.selected_index else curses.A_NORMAL
            _put(stdscr, 2 + row_idx, 1, _list_line(ctrl, item), w - 2, attr)

    if ctrl.tab_index in (0, 1) and sel is not None:
        detail_top = 2 + list_h + 1
        try:
            stdscr.hline(detail_top - 1, 0, curses.ACS_HLINE, w)
        except curses.error:
            pass
        rows: List[str] = []
        for label, value in _detail_fields(ctrl, sel):
            rows.extend(wrap_columns(label + display_text(value), w - 2))
        pane = max(1, (h - 2) - detail_top)
        if len(rows) <= pane:
            ctrl.detail_offset, ctrl._detail_page, ctrl._detail_total = 0, pane, len(rows)
            shown, more = rows, None
        else:
            # The whole value can be read before a decision: the pane pages through it.
            page = max(1, pane - 1)
            ctrl._detail_page, ctrl._detail_total = page, len(rows)
            ctrl.detail_offset = max(0, min(len(rows) - page, ctrl.detail_offset))
            shown = rows[ctrl.detail_offset : ctrl.detail_offset + page]
            more = (
                f"-- more: rows {ctrl.detail_offset + 1}-{ctrl.detail_offset + len(shown)} of {len(rows)}; "
                "[n] next page  [b] page back --"
            )
        for i, row in enumerate(shown):
            _put(stdscr, detail_top + i, 1, row, w - 2, prepared=True)
        if more:
            _put(stdscr, detail_top + len(shown), 1, more, w - 2, curses.A_BOLD)

    _put(stdscr, h - 2, 0, _help_line(ctrl, sel if ctrl.tab_index == 2 else None, w - 1), w - 1, curses.A_BOLD)
    _put(stdscr, h - 1, 0, ctrl.status_message, w - 1)
    stdscr.refresh()


def _draw_screen(stdscr: Any, ctrl: TuiController) -> None:
    """Draw the current tab. Never raises for something the terminal or stored text did.

    When the frame cannot be drawn, a short frame with the status line is drawn in its place: the
    status line is how the operator learns what an action that is already committed did.
    """
    try:
        _draw_frame(stdscr, ctrl)
    except (curses.error, ValueError) as exc:
        try:
            h, w = stdscr.getmaxyx()
            stdscr.erase()
            _put(stdscr, 0, 0, f" KIBISIS OPERATOR TUI  |  this view could not be drawn ({type(exc).__name__}); q quits", w - 1)
            if h > 1:
                _put(stdscr, h - 1, 0, ctrl.status_message, w - 1)
            stdscr.refresh()
        except (curses.error, ValueError):
            pass


# --- Key loop -------------------------------------------------------------------------------------


def _candidate_key(stdscr: Any, ctrl: TuiController, ch: int) -> None:
    item, problem = ctrl.action_target()
    if item is None:
        ctrl.status_message = problem or "No candidate selected."
        return
    label = ctrl.item_label(item)
    if ch == ord("a"):
        question, action = f"Admit {label} (origin={item['origin']}) as verified?", ctrl.admit_selected_candidate
    elif ch == ord("d"):
        question, action = f"Mark {label} disputed?", ctrl.dispute_selected_candidate
    else:
        question, action = f"Reject {label} and block its value?", ctrl.reject_selected_candidate
    if _confirm(stdscr, question):
        action()
    else:
        ctrl.status_message = f"Not confirmed; nothing was done to {label}."


def _conflict_key(stdscr: Any, ctrl: TuiController, ch: int) -> None:
    item, problem = ctrl.action_target()
    if item is None:
        ctrl.status_message = problem or "No open merge conflict selected."
        return
    decision = {ord("l"): "keep_local", ord("p"): "take_peer", ord("x"): "reject_both"}[ch]
    label = ctrl.item_label(item)
    if _confirm(stdscr, f"Resolve {label} with {decision}?"):
        ctrl.resolve_selected_conflict(decision)
    else:
        ctrl.status_message = f"Not confirmed; {label} stays open."


def _redact_key(stdscr: Any, ctrl: TuiController) -> None:
    item, problem = ctrl.action_target()
    if item is None:
        ctrl.status_message = problem or "No journal row selected."
        return
    obstacle = ctrl.redaction_obstacle(item)
    if obstacle:
        ctrl.status_message = obstacle
        return
    label = ctrl.item_label(item)
    # The typed incident id is the confirmation: no action key can produce one.
    incident = _prompt_line(stdscr, f"Redact {label}?", "Incident id (Enter alone cancels): ")
    if incident:
        ctrl.redact_selected_journal_row(incident)
    else:
        ctrl.status_message = f"Not confirmed; {label} was not redacted."


def _handle_key(stdscr: Any, ctrl: TuiController, ch: int) -> None:
    if ctrl.show_keys:
        ctrl.show_keys = False  # any key leaves the key list
        return
    if ch == ord("?"):
        ctrl.show_keys = True
    elif ch == ord("\t"):
        ctrl.next_tab()
    elif ch in (ord("1"), ord("2"), ord("3"), ord("4")):
        ctrl.switch_tab(ch - ord("1"))
    elif ch in (curses.KEY_DOWN, ord("j")):
        ctrl.move_selection(1)
    elif ch in (curses.KEY_UP, ord("k")):
        ctrl.move_selection(-1)
    elif ch in (curses.KEY_NPAGE, ord("n")):
        ctrl.page_detail(1)
    elif ch in (curses.KEY_PPAGE, ord("b")):
        ctrl.page_detail(-1)
    elif ch == ord("s"):
        ctrl.toggle_reveal()
    elif ch == ord("v"):
        ctrl.refresh_chain_status()
    elif ctrl.tab_index == 0 and ch in (ord("a"), ord("d"), ord("r")):
        _candidate_key(stdscr, ctrl, ch)
    elif ctrl.tab_index == 1 and ch in (ord("l"), ord("p"), ord("x")):
        _conflict_key(stdscr, ctrl, ch)
    elif ctrl.tab_index == 2 and ch == ord("x"):
        _redact_key(stdscr, ctrl)
    elif ctrl.tab_index == 3 and ch == ord("c"):
        path = getattr(ctrl.vault, "db_path", "this vault")
        if _confirm(stdscr, f"Scrub the vault at {path} (checkpoint, VACUUM, index rebuild)?"):
            ctrl.scrub_vault()
        else:
            ctrl.status_message = "Not confirmed; the vault was not scrubbed."


def _stop_on_signal(signum: int, frame: Any) -> None:
    # Leave through the normal exits: curses.wrapper puts the terminal back, the caller closes the
    # vault, and the process ends with the usual 128 + signal status and no traceback.
    raise SystemExit(128 + signum)


def run_tui(vault: Any, *, scope: Optional[str] = None) -> int:
    """Run the operator screen on the terminal. Raises :class:`NotInteractive` without one."""
    require_terminal("tui")
    ctrl = TuiController(vault, scope=scope)

    def _loop(stdscr: Any) -> int:
        try:
            curses.curs_set(0)
        except curses.error:
            pass  # a terminal that cannot hide the cursor can still show the screen
        stdscr.keypad(True)
        silent = 0
        while True:
            _draw_screen(stdscr, ctrl)
            ch = stdscr.getch()
            if ch == -1:
                # No key: a signal arrived, or the terminal is gone. Do not spin on a dead terminal.
                silent += 1
                if silent >= 100:
                    return 1
                continue
            silent = 0
            if ch in (ord("q"), ord("Q")) and not ctrl.show_keys:
                return 0
            try:
                _handle_key(stdscr, ctrl, ch)
            except Exception as exc:
                ctrl.status_message = ctrl.error_status(exc)

    previous: Dict[int, Any] = {}
    for name in ("SIGTERM", "SIGHUP"):
        signum = getattr(signal, name, None)
        if signum is None:
            continue
        try:
            previous[signum] = signal.signal(signum, _stop_on_signal)
        except (ValueError, OSError):
            pass  # not the main thread: the default action stays
    try:
        return int(curses.wrapper(_loop))
    except curses.error as exc:
        raise TerminalUnusable(f"tui could not start the screen on this terminal: {exc}") from None
    finally:
        for signum, handler in previous.items():
            try:
                signal.signal(signum, handler)
            except (ValueError, OSError, TypeError):
                pass
