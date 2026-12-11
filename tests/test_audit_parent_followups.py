"""Follow-ups made by the audit's integrating pass, after the three repair branches were merged.

Each test states the correct behaviour. Values are synthetic test strings.
"""
from __future__ import annotations

from pathlib import Path

import pytest

from kibisis._vault_merge import merge_vaults
from kibisis.vault import SQLiteMemoryVault

PASS_A = "audit-parent-alpha-passphrase-0000001"
PASS_B = "audit-parent-bravo-passphrase-0000002"
VALUE = "PARENT-FOLLOWUP-VALUE-777"


def _vault(path: Path, passphrase: str = PASS_A, **kw) -> SQLiteMemoryVault:
    return SQLiteMemoryVault(str(path), passphrase=passphrase, auto_gate=False, **kw)


@pytest.mark.parametrize("bad", ["", "INC 1", "INC-1\n", "-INC", "x" * 65, "INC:" + VALUE, None, 7])
def test_redact_journal_rows_refuses_an_incident_id_that_is_not_a_short_identifier(tmp_path: Path, bad) -> None:
    """The incident id is stored in clear in a journal event that is never redacted, so it takes the
    same rule as ``spill_purge``: free text is refused and nothing is redacted."""
    v = _vault(tmp_path / "v.sqlite")
    v.remember("doc", "k", VALUE, origin="user", author_id="op")
    seq = v._conn.execute("SELECT max(sequence) FROM audit_journal").fetchone()[0]
    with pytest.raises(ValueError, match="incident_id"):
        v.redact_journal_rows(incident_id=bad, author_id="op", sequences=[seq], origin="user")
    assert v._conn.execute("SELECT count(*) FROM audit_journal WHERE redacted != 0").fetchone()[0] == 0
    assert v.verify_audit_chain()
    v.close()


def test_control_a_short_identifier_is_accepted(tmp_path: Path) -> None:
    v = _vault(tmp_path / "v.sqlite")
    v.remember("doc", "k", VALUE, origin="user", author_id="op")
    seq = v._conn.execute("SELECT max(sequence) FROM audit_journal").fetchone()[0]
    res = v.redact_journal_rows(incident_id="INC-2026.12_a", author_id="op", sequences=[seq], origin="user")
    assert res["redacted_sequences"] == [seq]
    assert v.verify_audit_chain()
    v.close()


@pytest.mark.parametrize("bad", ["INC-1\n", "INC 1"])
def test_spill_purge_refuses_an_incident_id_with_a_trailing_newline(tmp_path: Path, bad) -> None:
    v = _vault(tmp_path / "v.sqlite")
    v.remember("doc", "k", VALUE, origin="user", author_id="op")
    with pytest.raises(ValueError, match="incident_id"):
        v.spill_purge(incident_id=bad, author_id="op", values=[VALUE], origin="user")
    assert v.get("doc", "k") is not None
    v.close()


def test_a_merge_that_carries_a_spill_purge_counts_the_protected_rows_it_left_clear(tmp_path: Path) -> None:
    """The merge result and the ``vault_merge`` event both carry ``journal_protected_rows``."""
    import json

    va = _vault(tmp_path / "a.sqlite")
    va.remember("doc", "seed", "seed text", origin="user", author_id="op")
    va.export_snapshot(tmp_path / "s0.json", scope="*")
    vb = _vault(tmp_path / "b.sqlite", PASS_B)
    vb.import_snapshot(tmp_path / "s0.json")
    merge_vaults(va, vb, author_id="op", origin="user")
    va.remember("doc", "exact", VALUE, origin="user", author_id="op")
    vb.remember("doc", "other", VALUE, origin="user", author_id="op")
    vb.tombstone("doc", "other", reason="revocation", author_id="op", content=VALUE, origin="user")
    va.spill_purge(incident_id="INC-PARENT", author_id="op", values=[VALUE], origin="user")
    report = merge_vaults(va, vb, author_id="op", origin="user")
    rep_a, rep_b = report
    assert rep_a["journal_protected_rows"] == 0 and rep_b["journal_protected_rows"] >= 1
    meta = vb._conn.execute(
        "SELECT metadata_json FROM audit_journal WHERE action = 'vault_merge' ORDER BY sequence DESC LIMIT 1"
    ).fetchone()[0]
    assert json.loads(meta)["journal_protected_rows"] >= 1
    assert va.verify_audit_chain() and vb.verify_audit_chain()
    va.close(), vb.close()


def test_a_read_only_open_under_a_legacy_meta_mac_reports_no_vault_id(tmp_path: Path) -> None:
    """Under a MAC that verifies only over the legacy key set the stored id is not signed: a
    read-only open (which cannot re-sign) reports 'unassigned', not the unsigned id."""
    from kibisis.crypto import VAULT_META_BOUND_KEYS_V1, vault_meta_mac

    path = tmp_path / "v.sqlite"
    v = _vault(path)
    real_id = v.vault_id
    fields = v._meta_mac_fields()
    legacy = vault_meta_mac(v._signing_key, fields, VAULT_META_BOUND_KEYS_V1)
    with v._write_tx() as cursor:
        cursor.execute("DELETE FROM vault_meta WHERE key = 'verification_quorum'")
        cursor.execute("UPDATE vault_meta SET value = ? WHERE key = 'meta_mac'", (legacy,))
    v._conn.close()
    ro = _vault(path, read_only=True)
    assert ro._meta_mac_legacy is True  # control: the legacy path was taken
    assert ro._meta("vault_id") == real_id  # control: the row is still in the file
    assert ro.vault_id == "unassigned"
    ro.close()
