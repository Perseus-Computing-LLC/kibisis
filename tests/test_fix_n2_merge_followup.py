"""A follow-up the N2 repair left for the owner of ``_vault_merge.py``, now made.

The merge step that carries a spill purge to the other vault picked journal rows by name and digest
and handed them to ``_redact_journal_rows_in_tx`` without leaving the protected actions out
(``JOURNAL_PROTECTED_ACTIONS``). The redaction refuses such a row, so the whole merge was refused.
Before the N2 repair the same merge blanked the tombstone event instead.

The merge now leaves those rows out as ``spill_purge`` does and counts them
(``journal_protected_rows``). The finding test states that behaviour; the control shows the vault
API still refuses the row when it is named directly. Values are synthetic test strings.
"""
from __future__ import annotations

from pathlib import Path
from typing import Tuple

import pytest

from kibisis import TombstonedValueError
from kibisis._vault_merge import merge_vaults
from kibisis.vault import SQLiteMemoryVault

PASS_A = "fix-n2-alpha-passphrase-000000000001"
PASS_B = "fix-n2-bravo-passphrase-000000000002"
VALUE = "FOLLOWUP-VALUE-EEE-555"


def _pair(tmp_path: Path) -> Tuple[SQLiteMemoryVault, SQLiteMemoryVault]:
    """Vault A, and vault B forked from A's snapshot under another passphrase, merged once."""
    va = SQLiteMemoryVault(str(tmp_path / "a.sqlite"), passphrase=PASS_A, auto_gate=False)
    va.remember("doc", "seed", "seed text", origin="user", author_id="op")
    va.export_snapshot(tmp_path / "s0.json", scope="*")
    vb = SQLiteMemoryVault(str(tmp_path / "b.sqlite"), passphrase=PASS_B, auto_gate=False)
    vb.import_snapshot(tmp_path / "s0.json")
    merge_vaults(va, vb, author_id="op", origin="user")
    return va, vb


def _purged_on_a_tombstoned_on_b(tmp_path: Path) -> Tuple[SQLiteMemoryVault, SQLiteMemoryVault]:
    va, vb = _pair(tmp_path)
    va.remember("doc", "exact", VALUE, origin="user", author_id="op")
    vb.remember("doc", "other", VALUE, origin="user", author_id="op")
    vb.tombstone("doc", "other", reason="revocation", author_id="op", content=VALUE, origin="user")
    va.spill_purge(incident_id="INC-FOLLOWUP", author_id="op", values=[VALUE], origin="user")
    return va, vb


def test_pass_control_the_vault_api_still_refuses_to_redact_the_tombstone_event(tmp_path: Path) -> None:
    """The second line of defence stays: naming the protected ``tombstone`` event directly is refused
    and nothing is redacted. (Before the merge step left such rows out, this refusal stopped the
    whole merge.)"""
    va, vb = _purged_on_a_tombstoned_on_b(tmp_path)
    seq = vb._conn.execute("SELECT sequence FROM audit_journal WHERE action = 'tombstone'").fetchone()[0]
    with pytest.raises(ValueError, match="records a tombstone event, which is never redacted"):
        vb.redact_journal_rows(incident_id="INC-CONTROL", author_id="op", sequences=[seq], origin="user")
    assert vb._conn.execute("SELECT count(*) FROM audit_journal WHERE redacted != 0").fetchone()[0] == 0
    assert va.verify_audit_chain() and vb.verify_audit_chain()
    va.close(), vb.close()


def test_finding_a_merge_that_carries_a_spill_purge_leaves_protected_rows_out(tmp_path: Path) -> None:
    """Correct: the merge completes, B's ordinary tombstone event stays clear, and the value stays
    refused on B after a reopen."""
    va, vb = _purged_on_a_tombstoned_on_b(tmp_path)
    merge_vaults(va, vb, author_id="op", origin="user")
    flags = [r[0] for r in vb._conn.execute("SELECT redacted FROM audit_journal WHERE action = 'tombstone'")]
    assert flags and not any(flags)
    assert va.verify_audit_chain() and vb.verify_audit_chain()
    with pytest.raises(TombstonedValueError):
        vb.remember("doc", "again", VALUE, origin="user", author_id="op")
    va.close(), vb.close()
