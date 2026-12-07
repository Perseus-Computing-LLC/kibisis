"""Red-first acceptance tests for R8: Symmetric 3-Way Vault Merge & Conflict Resolution."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Dict, Set, Tuple

import pytest

from kibisis import TombstonedValueError
from kibisis.models import EpistemicState
from kibisis.vault import SQLiteMemoryVault

PASS_A = "vault-alpha-passphrase-2026-secure-key"
PASS_B = "vault-bravo-passphrase-2026-distinct-key"


def _fork_pair(tmp_path: Path, *, seed_fn) -> Tuple[Path, Path]:
    """Create Vault A with initial state, export snapshot S0, import into Vault B under a DIFFERENT passphrase."""
    tmp_path.mkdir(parents=True, exist_ok=True)
    path_a = tmp_path / "vault_a.sqlite"
    path_b = tmp_path / "vault_b.sqlite"
    snap = tmp_path / "s0.json"

    va = SQLiteMemoryVault(str(path_a), passphrase=PASS_A, auto_gate=False)
    try:
        seed_fn(va)
        va.export_snapshot(snap, scope="*")
    finally:
        va.close()

    vb = SQLiteMemoryVault(str(path_b), passphrase=PASS_B, auto_gate=False)
    try:
        vb.import_snapshot(snap)
    finally:
        vb.close()

    return path_a, path_b


def _live_map(vault: SQLiteMemoryVault) -> Dict[Tuple[str, str, str], Tuple[str, bool, str]]:
    """Return {(scope, category, key): (content, archived, epistemic_state)} for all entities."""
    rows = vault._conn.execute(
        "SELECT scope, category, key, content, archived, epistemic_state, is_encrypted, "
        "encrypted_envelope_json, metadata_json, version, created_at, updated_at, valid_from, valid_until, tenant_sig, origin "
        "FROM entities ORDER BY scope, category, key"
    ).fetchall()
    out: Dict[Tuple[str, str, str], Tuple[str, bool, str]] = {}
    for r in rows:
        content = vault._open_entry(r)
        out[(r["scope"], r["category"], r["key"])] = (content, bool(r["archived"]), r["epistemic_state"])
    return out


def test_r8_symmetric_bidirectional_merge_with_distinct_passphrases_and_spill_propagation(tmp_path: Path) -> None:
    """Two vaults forked from S0 with DIFFERENT passphrases diverge:
    - A adds k1, edits k2, spill_purges k3 (secret!), edits k4 to 'A-version'
    - B adds k5, edits k4 to 'B-version', keeps k3 alive, archives k6
    Bidirectional merge_vaults(A, B) AND merge_vaults(B, A) (on a second copy) must:
    - Converge to identical live entities (k1, k2, k5 present; k6 archived; k3 purged on BOTH sides!)
    - Redact k3 from BOTH journals and block re-inserting k3's value on BOTH sides
    - Hold k4 in merge_conflicts on BOTH sides (never silently overwriting)
    - Leave both vaults' independent Format 4 audit chains valid under Python and Rust verifiers.
    """
    from kibisis._vault_merge import merge_vaults

    spilled_secret = "TOP-SECRET-SPILL-R8-99182736"

    def seed(v: SQLiteMemoryVault) -> None:
        v.remember("doc", "k2", "k2-initial", origin="user", author_id="op")
        v.remember("secret", "k3", spilled_secret, origin="user", author_id="op")
        v.remember("doc", "k4", "k4-initial", origin="user", author_id="op")
        v.remember("doc", "k6", "k6-initial", origin="user", author_id="op")

    # Run 1: merge_vaults(A, B)
    def run_scenario(sub: Path, reverse: bool):
        path_a, path_b = _fork_pair(sub, seed_fn=seed)
        va = SQLiteMemoryVault(str(path_a), passphrase=PASS_A, auto_gate=False)
        vb = SQLiteMemoryVault(str(path_b), passphrase=PASS_B, auto_gate=False)
        try:
            # First establish common baseline via initial clean sync right after fork
            merge_vaults(va, vb, author_id="op", origin="user")
            assert va.list_merge_conflicts() == []
            assert vb.list_merge_conflicts() == []

            # Now diverge offline!
            va.remember("doc", "k1", "added-on-A", origin="user", author_id="op-a")
            va.remember("doc", "k2", "k2-edited-by-A", origin="user", author_id="op-a")
            va.spill_purge(
                incident_id="INC-R8-SPILL",
                author_id="op-a",
                entries=[("secret", "k3", "default")],
                origin="user",
            )
            va.remember("doc", "k4", "k4-edited-by-A", origin="user", author_id="op-a")

            vb.remember("doc", "k5", "added-on-B", origin="user", author_id="op-b")
            vb.remember("doc", "k4", "k4-edited-by-B", origin="user", author_id="op-b")
            vb.archive("doc", "k6", scope="default", author_id="op-b")

            # Merge!
            if reverse:
                rep_b, rep_a = merge_vaults(vb, va, author_id="op-merge", origin="user")
            else:
                rep_a, rep_b = merge_vaults(va, vb, author_id="op-merge", origin="user")

            assert va.verify_audit_chain(), va.last_chain_error
            assert vb.verify_audit_chain(), vb.last_chain_error

            live_a = _live_map(va)
            live_b = _live_map(vb)

            # k1, k2, k5 converged identically on BOTH sides; k6 archived on BOTH sides
            for live in (live_a, live_b):
                assert live[("default", "doc", "k1")][0] == "added-on-A"
                assert live[("default", "doc", "k2")][0] == "k2-edited-by-A"
                assert live[("default", "doc", "k5")][0] == "added-on-B"
                assert live[("default", "doc", "k6")][1] is True
                # k3 purged on BOTH sides!
                assert ("default", "secret", "k3") not in live

            # k3's spilled secret is blocked by propagated tombstone on BOTH sides!
            for v in (va, vb):
                with pytest.raises(TombstonedValueError):
                    v.remember("doc", "reinsert", spilled_secret, origin="user", author_id="op")

            # k3 clear text is absent from B's journal too (propagated N2 redaction)!
            b_journal_rows = vb._conn.execute(
                "SELECT category, key FROM audit_journal WHERE category = 'secret' AND key = 'k3'"
            ).fetchall()
            assert b_journal_rows == []

            # k4 is held in merge_conflicts on BOTH sides (neither silently overwritten)
            assert live_a[("default", "doc", "k4")][0] == "k4-edited-by-A"
            assert live_b[("default", "doc", "k4")][0] == "k4-edited-by-B"
            ca = va.list_merge_conflicts()
            cb = vb.list_merge_conflicts()
            assert len(ca) == 1 and ca[0]["key"] == "k4" and ca[0]["conflict_kind"] == "edit_edit"
            assert len(cb) == 1 and cb[0]["key"] == "k4" and cb[0]["conflict_kind"] == "edit_edit"

            # Resolve k4 on A with edit_merged (principal only)
            with pytest.raises(PermissionError):
                va.resolve_merge_conflict(ca[0]["conflict_id"], decision="keep_local", author_id="agent", origin="model")
            va.resolve_merge_conflict(
                ca[0]["conflict_id"],
                decision="edit_merged",
                merged_content="k4-combined-A-and-B",
                author_id="op-merge",
                origin="user",
                note="reconciled both field updates",
            )
            assert va.list_merge_conflicts() == []
            assert va.get("doc", "k4").content == "k4-combined-A-and-B"
            assert va.verify_audit_chain(), va.last_chain_error

            return {k: v for k, v in live_a.items() if k[2] != "k4"}
        finally:
            va.close()
            vb.close()

    res_ab = run_scenario(tmp_path / "ab", reverse=False)
    res_ba = run_scenario(tmp_path / "ba", reverse=True)
    # Commutative convergence!
    assert res_ab == res_ba


def test_r8_preflight_refuses_tampered_chain_self_merge_and_non_principal(tmp_path: Path) -> None:
    """Fail-closed preflight checks:
    - Refuses non-principal (model/agent) merge
    - Refuses same-file self-merge
    - Refuses merge if either vault fails verify_audit_chain()
    """
    from kibisis._vault_crypto import VaultIntegrityError

    va = SQLiteMemoryVault(str(tmp_path / "a.sqlite"), passphrase=PASS_A, auto_gate=False)
    vb = SQLiteMemoryVault(str(tmp_path / "b.sqlite"), passphrase=PASS_B, auto_gate=False)
    try:
        va.remember("cat", "k1", "v1", origin="user", author_id="op")
        vb.remember("cat", "k2", "v2", origin="user", author_id="op")

        # Non-principal refused
        with pytest.raises(PermissionError):
            va.merge_from(vb, author_id="agent", origin="model")

        # Self-merge refused
        with pytest.raises(ValueError, match="self-merge|same vault"):
            va.merge_from(va, author_id="op", origin="user")

        # Tampered peer audit chain refused before touching A
        vb._conn.execute("UPDATE audit_journal SET key = 'tampered' WHERE sequence = 1")
        vb._conn.commit()
        with pytest.raises(VaultIntegrityError):
            va.merge_from(vb, author_id="op", origin="user")
        assert va.get("cat", "k2") is None
    finally:
        va.close()
        vb.close()


def test_r8_epistemic_divergence_and_model_origin_preserved(tmp_path: Path) -> None:
    """Model-origin entries remain candidate when merged; verified vs disputed holds epistemic_divergence."""
    va = SQLiteMemoryVault(str(tmp_path / "a.sqlite"), passphrase=PASS_A, auto_gate=False, verification_quorum=1)
    vb = SQLiteMemoryVault(str(tmp_path / "b.sqlite"), passphrase=PASS_B, auto_gate=False, verification_quorum=1)
    try:
        # B has a model-origin candidate entry
        vb.remember("note", "agent_fact", "observed on edge", origin="model", author_id="edge-agent")
        # Both A and B have identical content for 'policy' but A verified it and B disputed it!
        va.remember("note", "policy", "same text", origin="user", author_id="op-a")
        va.admit("note", "policy", reviewer="op-a", reviewer_origin="user")
        vb.remember("note", "policy", "same text", epistemic_state=EpistemicState.DISPUTED, origin="user", author_id="op-b")
        assert va.get("note", "policy").epistemic_state == EpistemicState.VERIFIED
        assert vb.get("note", "policy").epistemic_state == EpistemicState.DISPUTED

        rep = va.merge_from(vb, author_id="op", origin="user")
        # Agent entry imported as candidate, NEVER auto-promoted!
        imported = va.get("note", "agent_fact")
        assert imported is not None
        assert imported.epistemic_state == EpistemicState.CANDIDATE

        # Verified vs disputed held as epistemic_divergence conflict!
        conflicts = va.list_merge_conflicts()
        assert len(conflicts) == 1
        assert conflicts[0]["key"] == "policy"
        assert conflicts[0]["conflict_kind"] == "epistemic_divergence"
        assert rep["conflicts_opened"] == 1
        assert va.verify_audit_chain(), va.last_chain_error
    finally:
        va.close()
        vb.close()


def test_r8_merge_dry_run_makes_no_writes_and_cli_refuses_non_tty(tmp_path: Path, monkeypatch) -> None:
    """dry_run returns an accurate report without mutating A; CLI merge refuses non-TTY for non-dry-run."""
    from kibisis import __main__ as cli

    va = SQLiteMemoryVault(str(tmp_path / "a.sqlite"), passphrase=PASS_A, auto_gate=False)
    vb = SQLiteMemoryVault(str(tmp_path / "b.sqlite"), passphrase=PASS_B, auto_gate=False)
    try:
        vb.remember("note", "from_b", "hello", origin="user", author_id="op")
        rep = va.merge_from(vb, author_id="op", origin="user", dry_run=True)
        assert rep["dry_run"] is True
        assert rep["applied_count"] == 1
        assert va.get("note", "from_b") is None  # untouched!
    finally:
        va.close()
        vb.close()

    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: False)
    rc = cli.main(["merge", "--target", str(tmp_path / "a.sqlite"), "--source", str(tmp_path / "b.sqlite")])
    assert rc == 3
